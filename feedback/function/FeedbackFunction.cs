using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Azure.Functions.Worker;

namespace Kainor.TenantKeep.Feedback;

/// <summary>
/// POST /feedback/attest/challenge, POST /feedback/attest, POST /feedback, GET /feedback/threads,
/// POST /feedback/threads/{ref}/reply, and POST /feedback/recover/start and /finish. Each reads
/// the body, hands it to FeedbackHandler or RecoveryHandler, writes the answer. No logger here: nothing about a
/// request is written down, and the body is never logged.
/// </summary>
public sealed class FeedbackFunction
{
    public const string TokensHeader = "X-Feedback-Tokens";
    public const string AttestKeyHeader = "X-Attest-Key-Id";
    public const string AssertionHeader = "X-Attest-Assertion";

    readonly FeedbackHandler _handler;
    readonly RecoveryHandler _recovery;

    public FeedbackFunction(FeedbackHandler handler, RecoveryHandler recovery)
    {
        _handler = handler;
        _recovery = recovery;
    }

    [Function("Send")]
    public async Task<IActionResult> Send([HttpTrigger(AuthorizationLevel.Anonymous, "post", Route = "feedback")] HttpRequest request, CancellationToken cancel) =>
        Write(request, await _handler.SendAsync(await ReadAsync(request, cancel), CallerOf(request), cancel));

    [Function("Challenge")]
    public async Task<IActionResult> Challenge([HttpTrigger(AuthorizationLevel.Anonymous, "post", Route = "feedback/attest/challenge")] HttpRequest request, CancellationToken cancel) =>
        Write(request, await _handler.ChallengeAsync(CallerOf(request), cancel));

    [Function("Attest")]
    public async Task<IActionResult> Attest([HttpTrigger(AuthorizationLevel.Anonymous, "post", Route = "feedback/attest")] HttpRequest request, CancellationToken cancel) =>
        Write(request, await _handler.AttestAsync(await ReadAsync(request, cancel), CallerOf(request), cancel));

    [Function("Threads")]
    public async Task<IActionResult> Threads([HttpTrigger(AuthorizationLevel.Anonymous, "get", Route = "feedback/threads")] HttpRequest request, CancellationToken cancel) =>
        Write(request, await _handler.ThreadsAsync(request.Headers[TokensHeader].ToString(), CallerOf(request), cancel));

    [Function("Reply")]
    public async Task<IActionResult> Reply([HttpTrigger(AuthorizationLevel.Anonymous, "post", Route = "feedback/threads/{reference}/reply")] HttpRequest request, string reference, CancellationToken cancel) =>
        Write(request, await _handler.ReplyAsync(reference, await ReadAsync(request, cancel), CallerOf(request), cancel));

    [Function("RecoverStart")]
    public async Task<IActionResult> RecoverStart([HttpTrigger(AuthorizationLevel.Anonymous, "post", Route = "feedback/recover/start")] HttpRequest request, CancellationToken cancel) =>
        Write(request, await _recovery.StartAsync(await ReadAsync(request, cancel), CallerOf(request), cancel));

    [Function("RecoverFinish")]
    public async Task<IActionResult> RecoverFinish([HttpTrigger(AuthorizationLevel.Anonymous, "post", Route = "feedback/recover/finish")] HttpRequest request, CancellationToken cancel) =>
        Write(request, await _recovery.FinishAsync(await ReadAsync(request, cancel), CallerOf(request), cancel));

    static FeedbackHandler.Caller CallerOf(HttpRequest request) => new(
        request.HttpContext.Connection.RemoteIpAddress?.ToString(),
        request.Headers[AttestKeyHeader].ToString() is { Length: > 0 } key ? key : null,
        request.Headers[AssertionHeader].ToString() is { Length: > 0 } assertion ? assertion : null);

    /// One byte past the limit at most, so an oversized body is refused without being held.
    static async Task<byte[]> ReadAsync(HttpRequest request, CancellationToken cancel)
    {
        using var buffer = new MemoryStream();
        var limit = FeedbackRequest.BodyLimit + 1;
        var chunk = new byte[8192];
        int read;
        while ((read = await request.Body.ReadAsync(chunk, cancel)) > 0)
        {
            buffer.Write(chunk, 0, read);
            if (buffer.Length > limit) break;
        }
        return buffer.ToArray();
    }

    static ContentResult Write(HttpRequest request, FeedbackHandler.Answer answer)
    {
        if (answer.RetryAfter is int seconds) request.HttpContext.Response.Headers.RetryAfter = seconds.ToString();
        return new ContentResult { StatusCode = answer.Status, Content = answer.Body, ContentType = "application/json; charset=utf-8" };
    }
}
