using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Azure.Functions.Worker;

namespace Kainor.TenantKeep.Feedback;

/// <summary>
/// POST /feedback/attest/challenge, POST /feedback/attest, POST /feedback, GET /feedback/threads,
/// POST /feedback/threads/{ref}/reply, POST /feedback/recover/start and /finish, POST
/// /feedback/push and POST /github/webhook. Each reads the body, hands it to FeedbackHandler,
/// RecoveryHandler, PushHandler or WebhookHandler, writes the answer. No logger here: nothing about a
/// request is written down, and the body is never logged.
/// </summary>
public sealed class FeedbackFunction
{
    public const string TokensHeader = "X-Feedback-Tokens";
    public const string AttestKeyHeader = "X-Attest-Key-Id";
    public const string AssertionHeader = "X-Attest-Assertion";

    readonly FeedbackHandler _handler;
    readonly RecoveryHandler _recovery;
    readonly PushHandler _push;
    readonly WebhookHandler _webhook;

    public FeedbackFunction(FeedbackHandler handler, RecoveryHandler recovery, PushHandler push, WebhookHandler webhook)
    {
        _handler = handler;
        _recovery = recovery;
        _push = push;
        _webhook = webhook;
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

    [Function("Push")]
    public async Task<IActionResult> Push([HttpTrigger(AuthorizationLevel.Anonymous, "post", Route = "feedback/push")] HttpRequest request, CancellationToken cancel) =>
        Write(request, await _push.SetAsync(await ReadAsync(request, cancel), CallerOf(request), cancel));

    [Function("GitHubWebhook")]
    public async Task<IActionResult> GitHubWebhook([HttpTrigger(AuthorizationLevel.Anonymous, "post", Route = "github/webhook")] HttpRequest request, CancellationToken cancel) =>
        Write(request, await _webhook.HandleAsync(await ReadAsync(request, cancel),
            request.Headers[WebhookHandler.SignatureHeader].ToString(),
            request.Headers[WebhookHandler.EventHeader].ToString(),
            request.Headers[WebhookHandler.DeliveryHeader].ToString(),
            cancel));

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

    static IActionResult Write(HttpRequest request, FeedbackHandler.Answer answer)
    {
        if (answer.Status == 204) return new NoContentResult();
        if (answer.RetryAfter is int seconds) request.HttpContext.Response.Headers.RetryAfter = seconds.ToString();
        return new ContentResult { StatusCode = answer.Status, Content = answer.Body, ContentType = "application/json; charset=utf-8" };
    }
}
