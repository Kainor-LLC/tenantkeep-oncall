using System.Text.Json;
using Microsoft.Extensions.Logging;

namespace Kainor.TenantKeep.Feedback;

/// <summary>
/// POST /feedback/push, as parsed and checked: the request's reply token, and either an APNs
/// device token with its environment (push on) or neither (push off).
/// </summary>
public sealed record PushRequest(string Token, bool On, string? DeviceToken, string? Environment)
{
    public const string Sandbox = "sandbox";
    public const string Production = "production";

    /// <summary>
    /// <c>{"token":"...","on":true,"deviceToken":"...","environment":"production"}</c> or
    /// <c>{"token":"...","on":false}</c>. The device token is hex, 64 to 200 characters
    /// (Apple's are 32 bytes today and Apple says they may grow), kept lowercase. Null when
    /// the body is not one of the two; anything else in it is ignored.
    /// </summary>
    public static PushRequest? Parse(byte[] body)
    {
        try
        {
            using var document = JsonDocument.Parse(body);
            var root = document.RootElement;
            if (root.ValueKind != JsonValueKind.Object) return null;
            var token = root.TryGetProperty("token", out var t) && t.ValueKind == JsonValueKind.String ? t.GetString() : null;
            if (!FeedbackRequest.ValidToken(token)) return null;
            if (!root.TryGetProperty("on", out var on) || on.ValueKind is not (JsonValueKind.True or JsonValueKind.False)) return null;
            if (on.ValueKind == JsonValueKind.False) return new PushRequest(token!, false, null, null);
            var device = root.TryGetProperty("deviceToken", out var d) && d.ValueKind == JsonValueKind.String ? d.GetString() : null;
            var environment = root.TryGetProperty("environment", out var e) && e.ValueKind == JsonValueKind.String ? e.GetString() : null;
            if (device is null || device.Length is < 64 or > 200 || device.Length % 2 != 0 || !device.All(char.IsAsciiHexDigit)) return null;
            if (environment is not (Sandbox or Production)) return null;
            return new PushRequest(token!, true, device.ToLowerInvariant(), environment);
        }
        catch (Exception e) when (e is JsonException or InvalidOperationException)
        {
            return null;
        }
    }
}

/// <summary>
/// POST /feedback/push (loop F7a): turns notifications of Kainor's replies on for one request,
/// with the phone's APNs device token and its environment, or off. The address is stored on
/// that request's record and nowhere else, and off deletes it. Nothing else is taken: no
/// tenant, account or device identifier beyond the push address.
///
/// Admitted as every call is (Admission): the body's size, the address's rate limit, App
/// Attest's assertion over "POST /feedback/push", a line feed and the body, the key's rate
/// limit. Before that, with no APNs key configured, turning push on answers 503 unavailable;
/// turning it off is still taken, so an address stored while a key was configured can always
/// be deleted by the phone that stored it.
///
/// Logged: a failure's kind and a reference only, never a token, its hash or the push address.
/// </summary>
public sealed class PushHandler
{
    public const string Route = "POST /feedback/push";

    readonly Admission _admission;
    readonly IFeedbackStore _store;
    readonly IApnsSender _apns;
    readonly ILogger _log;

    public PushHandler(IAppAttest attest, RateLimiter limiter, IFeedbackStore store, IApnsSender apns, ILogger<PushHandler> log)
    {
        _admission = new Admission(attest, limiter, log);
        _store = store;
        _apns = apns;
        _log = log;
    }

    /// <summary>No APNs key is configured, so no notification could be sent.</summary>
    internal static readonly FeedbackHandler.Answer NotAvailable =
        FeedbackHandler.Error(503, "unavailable", "Notifications of replies are not available yet.");

    public async Task<FeedbackHandler.Answer> SetAsync(byte[] body, FeedbackHandler.Caller caller, CancellationToken cancel)
    {
        if (!_apns.Configured && PushRequest.Parse(body) is not { On: false }) return NotAvailable;
        if (await _admission.AdmitAsync(RateLimiter.Kind.Push, Route, body, body, caller, cancel) is { } refused) return refused;
        if (PushRequest.Parse(body) is not { } request) return FeedbackHandler.Error(400, "bad_request", "The request is not one this service takes.");

        var hash = FeedbackRequest.TokenHash(request.Token);
        try
        {
            for (var attempt = 0; attempt < 3; attempt++)
            {
                if (await _store.FindAsync(hash, cancel) is not { } record)
                    return FeedbackHandler.Error(404, "not_found", "No request matches this reply token.");
                var token = request.DeviceToken ?? "";
                var environment = request.Environment ?? "";
                if (record.PushToken == token && record.PushEnvironment == environment) return Done(record.Reference, request.On);
                record.PushToken = token;
                record.PushEnvironment = environment;
                // Only over the record as read, so an answer's claim written meanwhile is kept.
                if (await _store.ReplaceAsync(record, cancel)) return Done(record.Reference, request.On);
            }
        }
        catch (Exception e) when (e is not OperationCanceledException)
        {
            _log.LogWarning("Push could not be set: {Failure}.", e.GetType().Name);
            return FeedbackHandler.Unavailable;
        }
        _log.LogWarning("Push could not be set: the record kept changing.");
        return FeedbackHandler.Unavailable;
    }

    static FeedbackHandler.Answer Done(string reference, bool on) => FeedbackHandler.Json(200, new { reference, push = on });
}
