using System.Linq.Expressions;
using System.Text;
using Kainor.TenantKeep.Feedback;
using Microsoft.Extensions.Logging;

namespace Kainor.TenantKeep.Feedback.Tests;

/// <summary>
/// A query's filter as the in-memory tables run it: Azure Tables compares keys ordinally, so a
/// string's CompareTo in the filter, which the table client sends as ge, gt, le or lt, is run
/// as an ordinal comparison here and not by the test machine's culture.
/// </summary>
static class TableFilter
{
    public static Func<T, bool> Compile<T>(Expression<Func<T, bool>> filter) =>
        ((Expression<Func<T, bool>>)new Ordinal().Visit(filter)).Compile();

    sealed class Ordinal : ExpressionVisitor
    {
        static readonly System.Reflection.MethodInfo CompareOrdinal = typeof(string).GetMethod(nameof(string.CompareOrdinal), [typeof(string), typeof(string)])!;

        protected override Expression VisitMethodCall(MethodCallExpression node) =>
            node.Method.Name == nameof(string.CompareTo) && node.Object?.Type == typeof(string) && node.Arguments is [{ Type: var argument }] && argument == typeof(string)
                ? Expression.Call(CompareOrdinal, Visit(node.Object), Visit(node.Arguments[0]))
                : base.VisitMethodCall(node);
    }
}

/// <summary>
/// App Attest's seam, answering as the test says. A genuine call's key is the key ID it
/// named, so the rate limit counts each named key apart.
/// </summary>
sealed class Attest(bool genuine) : IAppAttest
{
    public List<AttestInput> Asked { get; } = [];
    public Task<AttestVerdict> VerifyAsync(AttestInput input, CancellationToken cancel)
    {
        Asked.Add(input);
        return Task.FromResult(genuine ? new AttestVerdict(true, input.KeyId) : new AttestVerdict(false));
    }
    public Task<string> NewChallengeAsync(CancellationToken cancel) => Task.FromResult("challenge");
    public Task<AttestationOutcome> AttestAsync(AttestationInput input, CancellationToken cancel) =>
        Task.FromResult(genuine ? AttestationOutcome.Attested : AttestationOutcome.NotGenuine);
}

/// <summary>The table in memory.</summary>
sealed class MemoryStore : IFeedbackStore, IRetentionState, IRecoveryStore, IWebhookDeliveries
{
    public Dictionary<string, FeedbackRecord> Rows { get; } = [];
    public Exception? AddFails { get; set; }
    /// <summary>Another send with the same token is stored between the handler's check and its write.</summary>
    public bool AddTaken { get; set; }
    /// <summary>
    /// The table client retried an add whose first answer was lost: the first try stored the
    /// row, and the retry is answered 409.
    /// </summary>
    public bool AddRetried { get; set; }

    /// <summary>A copy with its ETag, as the table reads it, so a change the caller makes is stored only by a write.</summary>
    public Task<FeedbackRecord?> FindAsync(string tokenHash, CancellationToken cancel)
    {
        if (FindFails is { } e) throw e;
        return Task.FromResult(Rows.TryGetValue(tokenHash, out var r) ? Copy(r) : null);
    }

    public Exception? FindFails { get; set; }
    int _version;

    /// <summary>As the table does with the record's ETag: written only if nobody wrote it since it was read.</summary>
    public Task<bool> ReplaceAsync(FeedbackRecord record, CancellationToken cancel)
    {
        cancel.ThrowIfCancellationRequested();
        if (ReplaceFails is { } e) throw e;
        BeforeReplace?.Invoke();
        if (!Rows.TryGetValue(record.RowKey, out var held) || held.ETag != record.ETag) return Task.FromResult(false);
        var stored = Copy(record);
        stored.ETag = new Azure.ETag((++_version).ToString());
        Rows[record.RowKey] = stored;
        Replaced++;
        return Task.FromResult(true);
    }

    /// <summary>How often a record was written with its ETag.</summary>
    public int Replaced { get; private set; }
    public Exception? ReplaceFails { get; set; }
    /// <summary>Runs before each write with an ETag is decided: a test writes the record here, as another writer would meanwhile.</summary>
    public Action? BeforeReplace { get; set; }

    /// <summary>As the table client does, a cancelled token stops the write.</summary>
    public Task<bool> AddAsync(FeedbackRecord record, CancellationToken cancel)
    {
        cancel.ThrowIfCancellationRequested();
        if (AddFails is { } e) throw e;
        if (AddTaken) return Task.FromResult(false);
        if (AddRetried)
        {
            Rows.TryAdd(record.RowKey, record);
            return Task.FromResult(false);
        }
        return Task.FromResult(Rows.TryAdd(record.RowKey, record));
    }

    public Exception? DeleteFails { get; set; }

    /// <summary>Copies, as the table reads them, so a change the caller makes is stored only by a write.</summary>
    public Task<IReadOnlyList<FeedbackRecord>> AllAsync(CancellationToken cancel) =>
        Task.FromResult<IReadOnlyList<FeedbackRecord>>([.. Rows.Values.Select(Copy)]);

    static FeedbackRecord Copy(FeedbackRecord r) => new()
    {
        RowKey = r.RowKey, IssueNumber = r.IssueNumber, Reference = r.Reference,
        EmailHmac = r.EmailHmac, Created = r.Created, MissingSince = r.MissingSince,
        ReplyClaims = r.ReplyClaims, PushToken = r.PushToken, PushEnvironment = r.PushEnvironment,
        ETag = r.ETag,
    };

    public Exception? ByIssueFails { get; set; }

    public Task<IReadOnlyList<FeedbackRecord>> ByIssueAsync(int issue, CancellationToken cancel)
    {
        if (ByIssueFails is { } e) throw e;
        return Task.FromResult<IReadOnlyList<FeedbackRecord>>([.. Rows.Values.Where(r => r.IssueNumber == issue).Select(Copy)]);
    }

    // The webhook's deliveries (IWebhookDeliveries, loop F7a): each delivery ID and when it was seen.

    public Dictionary<string, DateTimeOffset> Deliveries { get; } = [];
    public Exception? ClaimFails { get; set; }

    public Task<bool> TryClaimAsync(string deliveryId, DateTimeOffset now, CancellationToken cancel)
    {
        if (ClaimFails is { } e) throw e;
        return Task.FromResult(Deliveries.TryAdd(deliveryId, now));
    }

    public Task<int> DeleteDeliveriesAsync(DateTimeOffset before, CancellationToken cancel)
    {
        var old = Deliveries.Where(d => d.Value <= before).Select(d => d.Key).ToList();
        foreach (var key in old) Deliveries.Remove(key);
        return Task.FromResult(old.Count);
    }

    public Task DeleteAsync(string tokenHash, CancellationToken cancel)
    {
        if (DeleteFails is { } e) throw e;
        Rows.Remove(tokenHash);
        return Task.CompletedTask;
    }

    // What Retention keeps beside the records (IRetentionState).

    /// <summary>The stored cursor.</summary>
    public string? Cursor { get; set; }
    public Exception? CursorFails { get; set; }

    public Task<string?> CursorAsync(CancellationToken cancel) =>
        CursorFails is { } e ? throw e : Task.FromResult(Cursor);

    public Task SaveCursorAsync(string after, CancellationToken cancel)
    {
        if (CursorFails is { } e) throw e;
        Cursor = after;
        return Task.CompletedTask;
    }

    // What recovery by email keeps beside the records (IRecoveryStore, loop F5).

    /// <summary>Each address's recovery row, by email HMAC.</summary>
    public Dictionary<string, RecoveryCode> Codes { get; } = [];
    public Exception? ByEmailFails { get; set; }
    public Exception? RotateFails { get; set; }
    /// <summary>Runs before each move to a new token is decided: a test writes or deletes the record here, as another writer would meanwhile.</summary>
    public Action<FeedbackRecord>? BeforeRotate { get; set; }
    /// <summary>How many moves to a new token were refused because the record had changed or gone.</summary>
    public int RotateRefused { get; private set; }

    public Task<IReadOnlyList<FeedbackRecord>> ByEmailAsync(string emailHmac, CancellationToken cancel)
    {
        if (ByEmailFails is { } e) throw e;
        return Task.FromResult<IReadOnlyList<FeedbackRecord>>([.. Rows.Values.Where(r => r.EmailHmac == emailHmac).Select(Copy)]);
    }

    /// <summary>As the table's transaction does: both steps or neither, the delete only over the record as read.</summary>
    public Task<bool> RotateAsync(FeedbackRecord current, FeedbackRecord replacement, CancellationToken cancel)
    {
        if (RotateFails is { } e) throw e;
        BeforeRotate?.Invoke(current);
        if (!Rows.TryGetValue(current.RowKey, out var held) || held.ETag != current.ETag || Rows.ContainsKey(replacement.RowKey))
        {
            RotateRefused++;
            return Task.FromResult(false);
        }
        Rows.Remove(current.RowKey);
        var stored = Copy(replacement);
        stored.ETag = new Azure.ETag((++_version).ToString());
        Rows[replacement.RowKey] = stored;
        return Task.FromResult(true);
    }

    public Exception? FindCodeFails { get; set; }

    public Task<RecoveryCode?> FindCodeAsync(string emailHmac, CancellationToken cancel)
    {
        if (FindCodeFails is { } e) throw e;
        return Task.FromResult(Codes.TryGetValue(emailHmac, out var c) ? CopyCode(c) : null);
    }

    public Exception? AddCodeFails { get; set; }

    /// <summary>As the table does: added only when no row for the address is there, and the caller's copy then carries its ETag.</summary>
    public Task<bool> AddCodeAsync(RecoveryCode code, CancellationToken cancel)
    {
        if (AddCodeFails is { } e) throw e;
        if (Codes.ContainsKey(code.RowKey)) return Task.FromResult(false);
        var stored = CopyCode(code);
        stored.ETag = new Azure.ETag((++_version).ToString());
        Codes[code.RowKey] = stored;
        code.ETag = stored.ETag;
        return Task.FromResult(true);
    }

    /// <summary>Runs before each write of a code with its ETag is decided: a test writes the code here, as another try would meanwhile.</summary>
    public Action? BeforeReplaceCode { get; set; }

    /// <summary>As the table does: written only over the code as read, and the caller's copy then carries the new ETag.</summary>
    public Task<bool> ReplaceCodeAsync(RecoveryCode code, CancellationToken cancel)
    {
        BeforeReplaceCode?.Invoke();
        if (!Codes.TryGetValue(code.RowKey, out var held) || held.ETag != code.ETag) return Task.FromResult(false);
        var stored = CopyCode(code);
        stored.ETag = new Azure.ETag((++_version).ToString());
        Codes[code.RowKey] = stored;
        code.ETag = stored.ETag;
        return Task.FromResult(true);
    }

    public Task<int> DeleteExpiredCodesAsync(DateTimeOffset now, CancellationToken cancel)
    {
        var expired = Codes.Values.Where(c => c.KeptUntil() <= now).Select(c => c.RowKey).ToList();
        foreach (var key in expired) Codes.Remove(key);
        return Task.FromResult(expired.Count);
    }

    static RecoveryCode CopyCode(RecoveryCode c) => new()
    {
        RowKey = c.RowKey, CodeHash = c.CodeHash, Expires = c.Expires, Tries = c.Tries, Day = c.Day, Started = c.Started, Wrong = c.Wrong, ETag = c.ETag,
    };
}


sealed class EmailKey : IEmailKey
{
    public static readonly byte[] Bytes = Enumerable.Range(1, 32).Select(i => (byte)i).ToArray();
    public Task<byte[]> ReadAsync(CancellationToken cancel) => Task.FromResult(Bytes);
}

/// <summary>
/// The private repository in memory: issues with their labels and state, and comments with
/// who wrote them. A failure the test sets is thrown with a message that quotes what was
/// sent, so a test can show such a message never reaches the log.
/// </summary>
sealed class FakeGitHub : IGitHub, IGitHubRepository
{
    public const long OurApp = 9001;
    public long AppId => OurApp;

    public sealed class Issue
    {
        public required string Title { get; init; }
        public required string Body { get; init; }
        public required List<string> Labels { get; init; }
        public bool Closed { get; set; }
        public DateTimeOffset? ClosedAt { get; set; }
        public string? StateReason { get; set; }
        public bool Locked { get; set; }
        public List<GitHubComment> Comments { get; } = [];
    }

    public Dictionary<int, Issue> Issues { get; } = [];
    public int Opened { get; private set; }
    public int NextNumber { get; set; } = 142;
    public Func<string, Exception?> Fails { get; set; } = _ => null;
    /// <summary>Runs once GitHub has the issue: a test cancels the request here, as a dropped connection would.</summary>
    public Action AfterCreate { get; set; } = () => { };
    /// <summary>
    /// Awaited before a step goes on ("comments" for a read of an issue's comments, "comment"
    /// for a post, "get" for a read of an issue), so a test can hold GitHub at that step as a slow GitHub would.
    /// </summary>
    public Func<string, Task> Pause { get; set; } = _ => Task.CompletedTask;

    public Task<IGitHubRepository> OpenAsync(CancellationToken cancel)
    {
        Opened++;
        if (Fails("open") is { } e) throw e;
        return Task.FromResult<IGitHubRepository>(this);
    }

    public Task<int> CreateIssueAsync(string title, string body, IReadOnlyList<string> labels, CancellationToken cancel)
    {
        if (Fails("create") is { } e) throw e;
        var number = NextNumber++;
        Issues[number] = new Issue { Title = title, Body = body, Labels = [.. labels] };
        AfterCreate();
        return Task.FromResult(number);
    }

    public async Task AddCommentAsync(int issue, string body, CancellationToken cancel)
    {
        await Pause("comment");
        cancel.ThrowIfCancellationRequested();
        if (Fails("comment") is { } e) throw e;
        if (!Issues.TryGetValue(issue, out var found)) throw new GitHubException(404, "not there");
        found.Comments.Add(new GitHubComment(body, DateTimeOffset.UnixEpoch, "NONE", OurApp));
        if (FailsAfterComment is { } after) throw after;
    }

    /// <summary>Thrown once GitHub has taken a comment: its answer was lost or could not be read.</summary>
    public Exception? FailsAfterComment { get; set; }

    /// <summary>Every issue asked for, in order.</summary>
    public List<int> Asked { get; } = [];
    /// <summary>A failure for one issue's read only.</summary>
    public Func<int, Exception?> GetFails { get; set; } = _ => null;

    /// <summary>The status GitHub gives for an issue it does not have: 404 unless a test sets 410 or 301.</summary>
    public Dictionary<int, int> Missing { get; } = [];
    /// <summary>The repository's has_issues; and how often it was asked.</summary>
    public bool IssuesOn { get; set; } = true;
    public int RepositoryAsked { get; private set; }

    public async Task<GitHubIssue?> GetIssueAsync(int issue, CancellationToken cancel) =>
        (await ReadIssueAsync(issue, cancel)).Issue;

    public async Task<IssueRead> ReadIssueAsync(int issue, CancellationToken cancel)
    {
        Asked.Add(issue);
        await Pause("get");
        if (Fails("get") is { } e) throw e;
        if (GetFails(issue) is { } one) throw one;
        return Issues.TryGetValue(issue, out var i)
            ? new IssueRead(new GitHubIssue(issue, i.Closed, i.StateReason, i.Labels, i.ClosedAt, i.Locked), 200)
            : new IssueRead(null, Missing.GetValueOrDefault(issue, 404));
    }

    public Task<bool> IssuesEnabledAsync(CancellationToken cancel)
    {
        RepositoryAsked++;
        if (Fails("repository") is { } e) throw e;
        return Task.FromResult(IssuesOn);
    }

    /// <summary>As GitHub's client does, an issue it does not have reads as no comments.</summary>
    public async Task<IReadOnlyList<GitHubComment>> CommentsAsync(int issue, CancellationToken cancel)
    {
        await Pause("comments");
        if (Fails("comments") is { } e) throw e;
        return Issues.TryGetValue(issue, out var found) ? [.. found.Comments] : [];
    }
}

/// <summary>Every line the handler logs, written out with its values as a log sink would.</summary>
sealed class CapturedLog : ILogger<FeedbackHandler>, ILogger<Retention>, ILogger<RecoveryHandler>, ILogger<PushHandler>, ILogger<WebhookHandler>
{
    public List<string> Lines { get; } = [];
    public string All => string.Join("\n", Lines);
    public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;
    public bool IsEnabled(LogLevel logLevel) => true;
    public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter)
    {
        var line = new StringBuilder(formatter(state, exception));
        if (state is IEnumerable<KeyValuePair<string, object?>> values)
            foreach (var (key, value) in values) line.Append(" | ").Append(key).Append('=').Append(value);
        if (exception is not null) line.Append(" | ").Append(exception);
        Lines.Add(line.ToString());
    }
}

/// <summary>The mail sender's stand-in: each code it was asked to send, and to whom.</summary>
sealed class Mail(bool configured = true) : IRecoveryMail
{
    public List<(string To, string Code)> Sent { get; } = [];
    public Exception? Fails { get; set; }
    public bool Configured => configured;
    public Task SendCodeAsync(string to, string code, CancellationToken cancel)
    {
        if (Fails is { } e) throw e;
        Sent.Add((to, code));
        return Task.CompletedTask;
    }
}

sealed class Clock(DateTimeOffset now) : TimeProvider
{
    public DateTimeOffset Now { get; set; } = now;
    public override DateTimeOffset GetUtcNow() => Now;
}

/// <summary>APNs' stand-in: each push it was asked to send, answering as the test says.</summary>
sealed class Apns(bool configured = true) : IApnsSender
{
    public List<(string DeviceToken, string Environment, string Reference)> Sent { get; } = [];
    public Func<string, ApnsResult> Answer { get; set; } = _ => new ApnsResult(200, null);
    public Exception? Fails { get; set; }
    /// <summary>Runs before each push is answered: a test changes the record here, as the phone would meanwhile.</summary>
    public Action? Before { get; set; }
    public bool Configured => configured;
    public Task<ApnsResult> SendAsync(string deviceToken, string environment, string reference, CancellationToken cancel)
    {
        if (Fails is { } e) throw e;
        Sent.Add((deviceToken, environment, reference));
        Before?.Invoke();
        return Task.FromResult(Answer(deviceToken));
    }
}

/// <summary>The webhook secret's stand-in.</summary>
sealed class WebhookSecret(string? secret) : IWebhookSecret
{
    public bool Configured => secret is not null;
    public int Reads { get; private set; }
    public Task<byte[]> ReadAsync(CancellationToken cancel)
    {
        Reads++;
        return Task.FromResult(Encoding.UTF8.GetBytes(secret!));
    }
}
