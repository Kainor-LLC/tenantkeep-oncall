using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.Extensions.Logging;

namespace Kainor.TenantKeep.Feedback;

/// <summary>
/// The service's whole job, outside the Functions runtime so it can be tested. In order, for
/// each endpoint: the body's size, the address's rate limit, App Attest's assertion, the
/// attested key's rate limit, the request's own checks, then the table and GitHub. Before
/// those, an install attests its key once: POST /feedback/attest/challenge, then
/// POST /feedback/attest.
///
/// What it logs is a failure's kind and GitHub's status, never anything a request carried:
/// not the text, the report, the email, a token or its hash. An exception's message is never
/// logged either, because the client libraries can quote what was sent in theirs.
/// </summary>
public sealed class FeedbackHandler
{
    readonly IAppAttest _attest;
    readonly RateLimiter _limiter;
    readonly IFeedbackStore _store;
    readonly IGitHub _github;
    readonly IEmailKey _emailKey;
    readonly TimeProvider _time;
    readonly ILogger _log;
    readonly Admission _admission;

    public FeedbackHandler(IAppAttest attest, RateLimiter limiter, IFeedbackStore store, IGitHub github, IEmailKey emailKey, TimeProvider time, ILogger<FeedbackHandler> log)
    {
        _attest = attest;
        _limiter = limiter;
        _store = store;
        _github = github;
        _emailKey = emailKey;
        _time = time;
        _log = log;
        _admission = new Admission(attest, limiter, log);
    }

    /// <summary>The caller as the function saw it: its address, and App Attest's two headers.</summary>
    public sealed record Caller(string? Address, string? AttestKeyId, string? Assertion);

    public sealed record Answer(int Status, string Body, int? RetryAfter = null);

    internal static Answer Error(int status, string code, string message, int? retryAfter = null) =>
        new(status, JsonSerializer.Serialize(new { error = code, message }), retryAfter);

    internal static Answer Json(int status, object value) => new(status, JsonSerializer.Serialize(value));

    internal static readonly Answer Unavailable = Error(503, "unavailable", "The feedback service could not finish just now. Try again shortly.");

    /// <summary>POST /feedback.</summary>
    public async Task<Answer> SendAsync(byte[] body, Caller caller, CancellationToken cancel)
    {
        if (await Admit(RateLimiter.Kind.Send, "POST /feedback", body, body, caller, cancel) is { } refused) return refused;
        var (request, problem) = FeedbackRequest.ParseSend(body);
        if (request is null) return Problem(problem);

        var hash = FeedbackRequest.TokenHash(request.Token);
        string emailHmac;
        try
        {
            if (await _store.FindAsync(hash, cancel) is not null) return Error(409, "token_used", "This reply token is already in use. Make a new one.");
            emailHmac = request.Email is null ? "" : FeedbackRequest.EmailHmac(await _emailKey.ReadAsync(cancel), request.Email);
        }
        catch (Exception e) when (e is not OperationCanceledException)
        {
            _log.LogWarning("Send stopped before GitHub: {Failure}.", e.GetType().Name);
            return Unavailable;
        }

        IGitHubRepository repository;
        int issue;
        try
        {
            repository = await _github.OpenAsync(cancel);
            var labels = new[] { FeedbackRequest.KindLabel(request.Kind) };
            issue = await repository.CreateIssueAsync(FeedbackRequest.Title(request), FeedbackRequest.IssueBody(request), labels, cancel);
        }
        catch (Exception e) when (e is not OperationCanceledException)
        {
            // Not retried: a write is never retried on its own, and a retry that GitHub had in
            // fact taken would open the issue twice.
            _log.LogWarning("Creating an issue failed: {Failure}, GitHub status {Status}.", e.GetType().Name, (e as GitHubException)?.Status);
            return Unavailable;
        }

        // From here the issue exists, so the steps go on whether or not the caller is still
        // there: a phone that lost its connection must not leave an issue nobody holds a token
        // for. None of them takes the request's cancellation.
        var reference = FeedbackRequest.Reference(issue);
        try
        {
            var record = new FeedbackRecord { RowKey = hash, IssueNumber = issue, Reference = reference, EmailHmac = emailHmac, Created = _time.GetUtcNow() };
            if (!await _store.AddAsync(record, CancellationToken.None))
            {
                // The table client retries a write whose answer was lost, and the retry then
                // finds the row its own first try stored. So the row is read back: only one
                // for another issue means the token was taken meanwhile.
                FeedbackRecord? held;
                try
                {
                    held = await _store.FindAsync(hash, CancellationToken.None);
                }
                catch (Exception e)
                {
                    _log.LogWarning("The record for {Reference} could not be read back: {Failure}.", reference, e.GetType().Name);
                    return Unavailable;
                }
                if (held?.IssueNumber != issue)
                {
                    _log.LogWarning("The record for {Reference} was not stored: its token was taken meanwhile.", reference);
                    await MarkOrphan(repository, issue, reference, FeedbackRequest.OrphanTokenTaken);
                    return Error(409, "token_used", "This reply token is already in use. Make a new one.");
                }
            }
        }
        catch (Exception e)
        {
            _log.LogWarning("The record for {Reference} was not stored: {Failure}.", reference, e.GetType().Name);
            await MarkOrphan(repository, issue, reference, FeedbackRequest.OrphanNotStored);
            return Unavailable;
        }

        var attached = (bool?)null;
        if (request.Report is not null)
        {
            attached = true;
            try
            {
                foreach (var part in FeedbackRequest.ReportComments(request.Report)) await repository.AddCommentAsync(issue, part, CancellationToken.None);
            }
            catch (Exception e)
            {
                attached = false;
                _log.LogWarning("The report for {Reference} was not attached: {Failure}, GitHub status {Status}.", reference, e.GetType().Name, (e as GitHubException)?.Status);
            }
        }
        return Json(201, new { reference, reportAttached = attached });
    }

    /// <summary>
    /// Says on the issue, where Connor reads it, that nobody holds its reply token. Best
    /// effort: when this fails too, the log's line with the reference is what is left.
    /// </summary>
    async Task MarkOrphan(IGitHubRepository repository, int issue, string reference, string comment)
    {
        try
        {
            await repository.AddCommentAsync(issue, comment, CancellationToken.None);
        }
        catch (Exception e)
        {
            _log.LogWarning("{Reference} could not be marked as held by nobody: {Failure}, GitHub status {Status}.", reference, e.GetType().Name, (e as GitHubException)?.Status);
        }
    }

    /// <summary>
    /// GET /feedback/threads, for the tokens in the X-Feedback-Tokens header. Each thread says
    /// whether the record holds a push address (<c>push</c>, loop F7e), never the address, so a
    /// phone whose address was deleted (Apple's BadDeviceToken or 410) sends it again.
    /// </summary>
    public async Task<Answer> ThreadsAsync(string? tokensHeader, Caller caller, CancellationToken cancel)
    {
        var signed = Encoding.UTF8.GetBytes(tokensHeader ?? "");
        if (await Admit(RateLimiter.Kind.Threads, "GET /feedback/threads", [], signed, caller, cancel) is { } refused) return refused;
        var tokens = FeedbackRequest.ParseTokens(tokensHeader);
        if (tokens is null) return Error(400, "bad_request", $"Send from 1 to {FeedbackRequest.MaxTokens} reply tokens in X-Feedback-Tokens, separated by commas.");

        var threads = new List<object>();
        try
        {
            var records = new List<FeedbackRecord>();
            foreach (var token in tokens)
                if (await _store.FindAsync(FeedbackRequest.TokenHash(token), cancel) is { } record) records.Add(record);
            if (records.Count > 0)
            {
                var repository = await _github.OpenAsync(cancel);
                foreach (var record in records)
                {
                    var issue = await repository.GetIssueAsync(record.IssueNumber, cancel);
                    if (issue is null)
                    {
                        threads.Add(new { reference = record.Reference, status = "unavailable", locked = false, push = record.PushToken.Length > 0, replies = Array.Empty<object>() });
                        continue;
                    }
                    var comments = await repository.CommentsAsync(record.IssueNumber, cancel);
                    threads.Add(new { reference = record.Reference, status = Status(issue), locked = issue.Locked, push = record.PushToken.Length > 0, replies = Replies(comments) });
                }
            }
        }
        catch (Exception e) when (e is not OperationCanceledException)
        {
            _log.LogWarning("Reading threads failed: {Failure}, GitHub status {Status}.", e.GetType().Name, (e as GitHubException)?.Status);
            return Unavailable;
        }
        return Json(200, new { threads });
    }

    /// <summary>POST /feedback/threads/{ref}/reply.</summary>
    public async Task<Answer> ReplyAsync(string reference, byte[] body, Caller caller, CancellationToken cancel)
    {
        if (await Admit(RateLimiter.Kind.Reply, "POST /feedback/threads/" + reference + "/reply", body, body, caller, cancel) is { } refused) return refused;
        if (FeedbackRequest.IssueFromReference(reference) is null) return NotFound();
        var (request, problem) = FeedbackRequest.ParseReply(body);
        if (request is null) return Problem(problem);

        FeedbackRecord? record;
        try
        {
            record = await _store.FindAsync(FeedbackRequest.TokenHash(request.Token), cancel);
        }
        catch (Exception e) when (e is not OperationCanceledException)
        {
            _log.LogWarning("Reply stopped before GitHub: {Failure}.", e.GetType().Name);
            return Unavailable;
        }
        // An unknown token and a token for another report get the same answer.
        if (record is null || !string.Equals(record.Reference, reference, StringComparison.OrdinalIgnoreCase)) return NotFound();

        // The answer is claimed on the request's record before anything is posted, so a second
        // try of it cannot post while the first is still on its way to GitHub: the phone gives
        // up after 30 seconds, and with GitHub slow the first try may still be running when the
        // person taps again (review note R1-1 of F4b).
        var replyHash = FeedbackRequest.TokenHash(request.ReplyId);
        var tryId = Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(16));
        var claimed = _time.GetUtcNow();
        ReplyClaim claim;
        try
        {
            claim = await ClaimReplyAsync(record, replyHash, tryId, claimed, cancel);
        }
        catch (Exception e) when (e is not OperationCanceledException)
        {
            _log.LogWarning("A reply to {Reference} could not be claimed: {Failure}.", record.Reference, e.GetType().Name);
            return Unavailable;
        }
        switch (claim)
        {
            case ReplyClaim.Posted: return ReplyUsed;
            case ReplyClaim.Held: return Unavailable;
            case ReplyClaim.NoRecord: return NotFound();
        }

        // Whether the comment is there, and whether that is known. Only a post GitHub may have
        // taken without saying so leaves it unknown; the claim then stays until ReplyHeld is up.
        var posted = false;
        var known = true;
        try
        {
            var repository = await _github.OpenAsync(cancel);
            // A try of the same answer after a first whose claim ran out: the comment may be
            // there, so it is not posted again.
            if (FeedbackRequest.ReplyPosted(await repository.CommentsAsync(record.IssueNumber, cancel), _github.AppId, request.ReplyId))
            {
                posted = true;
                return ReplyUsed;
            }
            // Past this, a try whose claim may run out before its post ends does not post.
            if (_time.GetUtcNow() - claimed >= ReplyPostBy)
            {
                _log.LogWarning("A reply to {Reference} was not posted: it took too long to get there.", record.Reference);
                return Unavailable;
            }
            try
            {
                await repository.AddCommentAsync(record.IssueNumber, FeedbackRequest.ReplyBody(request.Text, request.ReplyId), cancel);
                posted = true;
            }
            catch (GitHubException e) when (e.Status == 403)
            {
                // Only the post's own 403: one on a read is GitHub refusing or limiting the
                // read, not the issue refusing a comment (review note R1-3 of F4b).
                _log.LogWarning("A reply to {Reference} was refused: GitHub status 403.", record.Reference);
                return Error(409, "thread_closed", "This request no longer takes replies.");
            }
            catch (Exception e) when (e is not GitHubException { Status: 301 or (>= 400 and < 500) })
            {
                // No answer, a server error, a cancelled call or an answer that could not be
                // read: GitHub may have taken the comment.
                known = false;
                throw;
            }
        }
        catch (GitHubException e) when (e.Status is 301 or 404 or 410)
        {
            return Error(410, "thread_gone", "This request is no longer kept.");
        }
        catch (Exception e) when (e is not OperationCanceledException)
        {
            _log.LogWarning("A reply to {Reference} failed: {Failure}, GitHub status {Status}.", record.Reference, e.GetType().Name, (e as GitHubException)?.Status);
            return Unavailable;
        }
        finally
        {
            if (known) await SettleReplyAsync(record.RowKey, record.Reference, replyHash, tryId, posted);
        }
        return Json(201, new { reference = record.Reference });
    }

    static readonly Answer ReplyUsed = Error(409, "reply_used", "This answer is already posted.");

    /// <summary>
    /// How long a try's claim on an answer keeps other tries of it out. Longer than a try can
    /// take to post: it does not start its post after <see cref="ReplyPostBy"/>, and GitHub's
    /// client gives up on a call after 15 seconds. After it, a try reads the comments first.
    /// </summary>
    public static readonly TimeSpan ReplyHeld = TimeSpan.FromMinutes(5);
    public static readonly TimeSpan ReplyPostBy = TimeSpan.FromMinutes(2);

    /// <summary>
    /// How many posted answers a record keeps claims for, the newest by claim time, so the
    /// record stays small. An older answer tried again reads the comments, which still answer
    /// reply_used.
    /// </summary>
    public const int PostedClaimsKept = 20;

    enum ReplyClaim { Ours, Posted, Held, NoRecord }

    /// <summary>
    /// Claims the answer on the request's record, written only if nobody wrote the record since
    /// it was read. Each answer has a claim of its own, by its replyId's hash, so a different
    /// answer never takes over this one's (review note R1-4 of F4c). Posted when this answer
    /// was posted; Held when another try of it claimed it less than <see cref="ReplyHeld"/>
    /// ago; NoRecord when the record went meanwhile. Claims that ran out and were never marked
    /// posted are dropped as it writes, and posted ones beyond <see cref="PostedClaimsKept"/>.
    /// </summary>
    async Task<ReplyClaim> ClaimReplyAsync(FeedbackRecord record, string replyHash, string tryId, DateTimeOffset now, CancellationToken cancel)
    {
        for (var attempt = 0; attempt < 3; attempt++)
        {
            var claims = record.ReadClaims();
            if (claims.Find(c => c.Reply == replyHash) is { } held)
            {
                // The table client retries a write whose answer was lost, and the retry is
                // refused because the first try's write changed the record: the claim is ours.
                if (held.Try == tryId) return ReplyClaim.Ours;
                if (held.Posted) return ReplyClaim.Posted;
                if (now - held.Claimed < ReplyHeld) return ReplyClaim.Held;
            }
            var kept = claims.Where(c => c.Reply != replyHash && !c.Posted && now - c.Claimed < ReplyHeld)
                .Concat(claims.Where(c => c.Reply != replyHash && c.Posted).OrderByDescending(c => c.Claimed).Take(PostedClaimsKept - 1))
                .ToList();
            kept.Add(new ReplyClaimEntry(replyHash, tryId, now, false));
            record.WriteClaims(kept);
            if (await _store.ReplaceAsync(record, cancel)) return ReplyClaim.Ours;
            if (await _store.FindAsync(record.RowKey, cancel) is not { } again) return ReplyClaim.NoRecord;
            record = again;
        }
        return ReplyClaim.Held;
    }

    /// <summary>
    /// Marks the claimed answer posted, or lets the claim go when it was not, so the next try
    /// goes at once. Only while this try still holds the claim, and leaving every other
    /// answer's claim as it is; a record written meanwhile is read again. Best effort: a claim
    /// left behind keeps other tries out until <see cref="ReplyHeld"/> is up, and they then
    /// read the comments first.
    /// </summary>
    async Task SettleReplyAsync(string rowKey, string reference, string replyHash, string tryId, bool posted)
    {
        try
        {
            for (var attempt = 0; attempt < 3; attempt++)
            {
                if (await _store.FindAsync(rowKey, CancellationToken.None) is not { } held) return;
                var claims = held.ReadClaims();
                var index = claims.FindIndex(c => c.Reply == replyHash && c.Try == tryId);
                if (index < 0) return;
                if (posted) claims[index] = claims[index] with { Posted = true };
                else claims.RemoveAt(index);
                held.WriteClaims(claims);
                if (await _store.ReplaceAsync(held, CancellationToken.None)) return;
            }
            _log.LogWarning("The claim on a reply to {Reference} could not be settled: the record kept changing.", reference);
        }
        catch (Exception e)
        {
            _log.LogWarning("The claim on a reply to {Reference} could not be settled: {Failure}.", reference, e.GetType().Name);
        }
    }

    /// <summary>POST /feedback/attest/challenge: a challenge for the attestation that follows.</summary>
    public async Task<Answer> ChallengeAsync(Caller caller, CancellationToken cancel)
    {
        if (!_limiter.TryAcquireAddress(RateLimiter.Kind.Challenge, caller.Address)) return RateLimited();
        try
        {
            return Json(200, new { challenge = await _attest.NewChallengeAsync(cancel), expiresIn = AppAttestService.ChallengeSeconds });
        }
        catch (Exception e) when (e is not OperationCanceledException)
        {
            _log.LogWarning("A challenge could not be made: {Failure}.", e.GetType().Name);
            return Unavailable;
        }
    }

    /// <summary>POST /feedback/attest: an install's one-time attestation of its App Attest key.</summary>
    public async Task<Answer> AttestAsync(byte[] body, Caller caller, CancellationToken cancel)
    {
        if (body.Length > FeedbackRequest.BodyLimit) return Error(413, "too_large", "The request is over 1 MB.");
        if (!_limiter.TryAcquireAddress(RateLimiter.Kind.Attest, caller.Address) || !_limiter.TryAcquireServiceAttest()) return RateLimited();
        if (FeedbackRequest.ParseAttest(body) is not { } input) return Error(400, "bad_request", "The request is not one this service takes.");
        AttestationOutcome outcome;
        try
        {
            outcome = await _attest.AttestAsync(input, cancel);
        }
        catch (Exception e) when (e is not OperationCanceledException)
        {
            _log.LogWarning("An attestation could not be checked: {Failure}.", e.GetType().Name);
            return Unavailable;
        }
        return outcome switch
        {
            AttestationOutcome.Attested => Json(201, new { attested = true }),
            AttestationOutcome.ChallengeRefused => Error(401, "challenge_refused", "The challenge has expired or was used. Ask for a new one."),
            _ => NotGenuine,
        };
    }

    internal static readonly Answer NotGenuine = Error(401, "not_genuine", "This service takes requests from the TenantKeep apps only.");

    Task<Answer?> Admit(RateLimiter.Kind kind, string request, byte[] body, byte[] signed, Caller caller, CancellationToken cancel) =>
        _admission.AdmitAsync(kind, request, body, signed, caller, cancel);

    Answer RateLimited() => RateLimitedBy(_limiter);

    internal static Answer RateLimitedBy(RateLimiter limiter) => Error(429, "rate_limited", "Too many requests. Try again later.", limiter.SecondsUntilNextWindow);

    static Answer Problem(string? problem) => problem switch
    {
        "text_too_long" => Error(413, problem, $"The text is over {FeedbackRequest.TextCharacters:N0} characters."),
        "report_too_large" => Error(413, problem, "The diagnostic report is over 200 KB."),
        "bad_email" => Error(400, problem, "The reply email is not an email address."),
        _ => Error(400, "bad_request", "The request is not one this service takes."),
    };

    static Answer NotFound() => Error(404, "not_found", "No request matches this reference and reply token.");

    /// <summary>
    /// What the app shows: from the issue's state first, then the status labels the private
    /// repository uses (status:planned, status:in-progress, status:done, status:wont-do).
    /// </summary>
    internal static string Status(GitHubIssue issue)
    {
        bool Has(string label) => issue.Labels.Any(l => string.Equals(l, label, StringComparison.OrdinalIgnoreCase));
        if (issue.Closed) return issue.StateReason == "not_planned" || Has("status:wont-do") ? "wontDo" : "done";
        if (Has("status:done")) return "done";
        if (Has("status:wont-do")) return "wontDo";
        if (Has("status:in-progress")) return "inProgress";
        if (Has("status:planned")) return "planned";
        return "received";
    }

    /// <summary>
    /// The comments a person sees: those of the organization's owners and members, except one
    /// that starts with a slash (an instruction to the repository's automation, such as
    /// /public), and the person's own replies, which the service posted through the App.
    /// Nothing else: not the report, not the automation's comments, not anyone outside
    /// Kainor-LLC.
    /// </summary>
    internal object[] Replies(IReadOnlyList<GitHubComment> comments)
    {
        var replies = new List<object>();
        foreach (var c in comments)
        {
            if (c.ViaAppId is { } app && app == _github.AppId && FeedbackRequest.ReplyText(c.Body) is { } mine)
                replies.Add(new { from = "you", text = mine, at = c.Created });
            else if (IsKainorReply(c.ViaAppId, c.Association, c.Body))
                replies.Add(new { from = "kainor", text = c.Body, at = c.Created });
        }
        return [.. replies];
    }

    /// <summary>
    /// A comment the app shows as Kainor's: by an owner or member of the organization, not
    /// posted through an app, and not an instruction to the repository's automation (a body
    /// that starts with a slash). The threads read and the webhook's push (loop F7a) both ask this.
    /// </summary>
    internal static bool IsKainorReply(long? viaAppId, string? association, string body) =>
        viaAppId is null && association is "OWNER" or "MEMBER" && !body.TrimStart().StartsWith('/');
}

/// <summary>
/// What every call made with an attested key passes before its own checks, in order: the
/// body's size, the address's rate limit, App Attest's assertion over the route and what is
/// signed, the attested key's rate limit, and for a send the service's ceiling. Shared by
/// FeedbackHandler and RecoveryHandler, so both admit a call the same way.
/// </summary>
internal sealed class Admission(IAppAttest attest, RateLimiter limiter, ILogger log)
{
    public async Task<FeedbackHandler.Answer?> AdmitAsync(RateLimiter.Kind kind, string request, byte[] body, byte[] signed, FeedbackHandler.Caller caller, CancellationToken cancel)
    {
        if (body.Length > FeedbackRequest.BodyLimit) return FeedbackHandler.Error(413, "too_large", "The request is over 1 MB.");
        if (!limiter.TryAcquireAddress(kind, caller.Address)) return FeedbackHandler.RateLimitedBy(limiter);
        AttestVerdict verdict;
        try
        {
            verdict = await attest.VerifyAsync(new AttestInput(caller.AttestKeyId, caller.Assertion, request, signed), cancel);
        }
        catch (Exception e) when (e is not OperationCanceledException)
        {
            log.LogWarning("App Attest could not be checked: {Failure}.", e.GetType().Name);
            return FeedbackHandler.Unavailable;
        }
        if (!verdict.Genuine || verdict.CallerKey is null) return FeedbackHandler.NotGenuine;
        if (!limiter.TryAcquireKey(kind, verdict.CallerKey)) return FeedbackHandler.RateLimitedBy(limiter);
        // The service's ceiling protects the repository from issues, so it counts only sends
        // that would open one: within their key's and address's budgets and genuine.
        if (kind == RateLimiter.Kind.Send && !limiter.TryAcquireServiceSend()) return FeedbackHandler.RateLimitedBy(limiter);
        return null;
    }
}
