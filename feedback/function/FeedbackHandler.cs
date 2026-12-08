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

    public FeedbackHandler(IAppAttest attest, RateLimiter limiter, IFeedbackStore store, IGitHub github, IEmailKey emailKey, TimeProvider time, ILogger<FeedbackHandler> log)
    {
        _attest = attest;
        _limiter = limiter;
        _store = store;
        _github = github;
        _emailKey = emailKey;
        _time = time;
        _log = log;
    }

    /// <summary>The caller as the function saw it: its address, and App Attest's two headers.</summary>
    public sealed record Caller(string? Address, string? AttestKeyId, string? Assertion);

    public sealed record Answer(int Status, string Body, int? RetryAfter = null);

    static Answer Error(int status, string code, string message, int? retryAfter = null) =>
        new(status, JsonSerializer.Serialize(new { error = code, message }), retryAfter);

    static Answer Json(int status, object value) => new(status, JsonSerializer.Serialize(value));

    static readonly Answer Unavailable = Error(503, "unavailable", "The feedback service could not finish just now. Try again shortly.");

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

    /// <summary>GET /feedback/threads, for the tokens in the X-Feedback-Tokens header.</summary>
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
                        threads.Add(new { reference = record.Reference, status = "unavailable", replies = Array.Empty<object>() });
                        continue;
                    }
                    var comments = await repository.CommentsAsync(record.IssueNumber, cancel);
                    threads.Add(new { reference = record.Reference, status = Status(issue), replies = Replies(comments) });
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

        try
        {
            var repository = await _github.OpenAsync(cancel);
            // A second try of the same answer, after a first whose answer the phone lost: the
            // comment is already there, so it is not posted again. The phone sends one call at
            // a time, so two tries do not arrive together.
            if (FeedbackRequest.ReplyPosted(await repository.CommentsAsync(record.IssueNumber, cancel), _github.AppId, request.ReplyId))
                return Error(409, "reply_used", "This answer is already posted.");
            await repository.AddCommentAsync(record.IssueNumber, FeedbackRequest.ReplyBody(request.Text, request.ReplyId), cancel);
        }
        catch (GitHubException e) when (e.Status is 301 or 404 or 410)
        {
            return Error(410, "thread_gone", "This request is no longer kept.");
        }
        catch (GitHubException e) when (e.Status == 403)
        {
            _log.LogWarning("A reply to {Reference} was refused: GitHub status 403.", record.Reference);
            return Error(409, "thread_closed", "This request no longer takes replies.");
        }
        catch (Exception e) when (e is not OperationCanceledException)
        {
            _log.LogWarning("A reply to {Reference} failed: {Failure}, GitHub status {Status}.", record.Reference, e.GetType().Name, (e as GitHubException)?.Status);
            return Unavailable;
        }
        return Json(201, new { reference = record.Reference });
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

    static readonly Answer NotGenuine = Error(401, "not_genuine", "This service takes requests from the TenantKeep apps only.");

    async Task<Answer?> Admit(RateLimiter.Kind kind, string request, byte[] body, byte[] signed, Caller caller, CancellationToken cancel)
    {
        if (body.Length > FeedbackRequest.BodyLimit) return Error(413, "too_large", "The request is over 1 MB.");
        if (!_limiter.TryAcquireAddress(kind, caller.Address)) return RateLimited();
        AttestVerdict verdict;
        try
        {
            verdict = await _attest.VerifyAsync(new AttestInput(caller.AttestKeyId, caller.Assertion, request, signed), cancel);
        }
        catch (Exception e) when (e is not OperationCanceledException)
        {
            _log.LogWarning("App Attest could not be checked: {Failure}.", e.GetType().Name);
            return Unavailable;
        }
        if (!verdict.Genuine || verdict.CallerKey is null) return NotGenuine;
        if (!_limiter.TryAcquireKey(kind, verdict.CallerKey)) return RateLimited();
        // The service's ceiling protects the repository from issues, so it counts only sends
        // that would open one: within their key's and address's budgets and genuine.
        if (kind == RateLimiter.Kind.Send && !_limiter.TryAcquireServiceSend()) return RateLimited();
        return null;
    }

    Answer RateLimited() => Error(429, "rate_limited", "Too many requests. Try again later.", _limiter.SecondsUntilNextWindow);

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
            else if (c.ViaAppId is null && c.Association is "OWNER" or "MEMBER" && !c.Body.TrimStart().StartsWith('/'))
                replies.Add(new { from = "kainor", text = c.Body, at = c.Created });
        }
        return [.. replies];
    }
}
