using System.Text;
using Kainor.TenantKeep.Feedback;
using Microsoft.Extensions.Logging;

namespace Kainor.TenantKeep.Feedback.Tests;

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
sealed class MemoryStore : IFeedbackStore, IRetentionState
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
        if (!Rows.TryGetValue(record.RowKey, out var held) || held.ETag != record.ETag) return Task.FromResult(false);
        var stored = Copy(record);
        stored.ETag = new Azure.ETag((++_version).ToString());
        Rows[record.RowKey] = stored;
        Replaced++;
        return Task.FromResult(true);
    }

    /// <summary>How often a record was written with its ETag.</summary>
    public int Replaced { get; private set; }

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

    /// <summary>Copies, as the table reads them, so a change the caller makes is stored only by UpdateAsync.</summary>
    public Task<IReadOnlyList<FeedbackRecord>> AllAsync(CancellationToken cancel) =>
        Task.FromResult<IReadOnlyList<FeedbackRecord>>([.. Rows.Values.Select(Copy)]);

    static FeedbackRecord Copy(FeedbackRecord r) => new()
    {
        RowKey = r.RowKey, IssueNumber = r.IssueNumber, Reference = r.Reference,
        EmailHmac = r.EmailHmac, Created = r.Created, MissingSince = r.MissingSince,
        ReplyClaim = r.ReplyClaim, ReplyTry = r.ReplyTry, ReplyClaimed = r.ReplyClaimed, ReplyPosted = r.ReplyPosted,
        ETag = r.ETag,
    };

    public Task DeleteAsync(string tokenHash, CancellationToken cancel)
    {
        if (DeleteFails is { } e) throw e;
        Rows.Remove(tokenHash);
        return Task.CompletedTask;
    }

    // What Retention keeps beside the records (IRetentionState).

    /// <summary>The stored cursor; and how often a record was written back.</summary>
    public string? Cursor { get; set; }
    public int Updated { get; private set; }
    public Exception? UpdateFails { get; set; }
    public Exception? CursorFails { get; set; }

    /// <summary>Stores a copy, as the table does, so a test sees only what was written.</summary>
    public Task UpdateAsync(FeedbackRecord record, CancellationToken cancel)
    {
        if (UpdateFails is { } e) throw e;
        if (!Rows.ContainsKey(record.RowKey)) throw new Azure.RequestFailedException(404, "not there");
        // Written whatever was stored, as the table does with ETag.All.
        var stored = Copy(record);
        stored.ETag = new Azure.ETag((++_version).ToString());
        Rows[record.RowKey] = stored;
        Updated++;
        return Task.CompletedTask;
    }

    public Task<string?> CursorAsync(CancellationToken cancel) =>
        CursorFails is { } e ? throw e : Task.FromResult(Cursor);

    public Task SaveCursorAsync(string after, CancellationToken cancel)
    {
        if (CursorFails is { } e) throw e;
        Cursor = after;
        return Task.CompletedTask;
    }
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
    /// for a post), so a test can hold GitHub at that step as a slow GitHub would.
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

    public Task<IssueRead> ReadIssueAsync(int issue, CancellationToken cancel)
    {
        Asked.Add(issue);
        if (Fails("get") is { } e) throw e;
        if (GetFails(issue) is { } one) throw one;
        return Task.FromResult(Issues.TryGetValue(issue, out var i)
            ? new IssueRead(new GitHubIssue(issue, i.Closed, i.StateReason, i.Labels, i.ClosedAt, i.Locked), 200)
            : new IssueRead(null, Missing.GetValueOrDefault(issue, 404)));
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
sealed class CapturedLog : ILogger<FeedbackHandler>, ILogger<Retention>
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

sealed class Clock(DateTimeOffset now) : TimeProvider
{
    public DateTimeOffset Now { get; set; } = now;
    public override DateTimeOffset GetUtcNow() => Now;
}
