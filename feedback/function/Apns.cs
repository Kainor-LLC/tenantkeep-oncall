using System.Globalization;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace Kainor.TenantKeep.Feedback;

/// <summary>What Apple answered for one push, reduced to what the service acts on.</summary>
public sealed record ApnsResult(int Status, string? Reason)
{
    /// <summary>Apple took the push.</summary>
    public bool Sent => Status == 200;

    /// <summary>
    /// The address is no longer good: 400 BadDeviceToken (an address that does not belong to
    /// this environment or topic) or 410 (Unregistered, the app is gone from the phone or has
    /// stopped taking pushes). The stored address is deleted at once, as the watcher does
    /// (TenantWatch.DeadAddress). Apple's 410 also carries the time it last knew the address was
    /// gone; it is not read, as the watcher does not read it: a reinstalled app is given a new
    /// address, so one Apple called gone is not taken back.
    /// </summary>
    public bool AddressGone => (Status == 400 && Reason == "BadDeviceToken") || Status == 410;

    /// <summary>
    /// 400 DeviceTokenNotForTopic: an address that belongs to another app, such as the Mac menu
    /// bar app's. Every address would get this if the topic were wrong, so, as the watcher does
    /// (TenantWatch.AddressForAnotherApp), it is deleted only once Apple has taken a push under
    /// the same topic (WebhookHandler).
    /// </summary>
    public bool ForAnotherApp => Status == 400 && Reason == "DeviceTokenNotForTopic";

    /// <summary>No answer at all: Apple could not be reached, or did not answer in time.</summary>
    public static readonly ApnsResult NoAnswer = new(0, null);
}

/// <summary>Sends one reply notification to Apple (loop F7a).</summary>
public interface IApnsSender
{
    /// <summary>Whether an APNs key is configured. When it is not, POST /feedback/push answers 503 unavailable.</summary>
    bool Configured { get; }
    /// <summary>
    /// The notification that Kainor replied to <paramref name="reference"/>, to the device
    /// token in the given environment, sandbox or production. Never throws for Apple's answer
    /// or a network failure; those come back as the result.
    /// </summary>
    Task<ApnsResult> SendAsync(string deviceToken, string environment, string reference, CancellationToken cancel);
}

/// <summary>No APNs key configured (APNS_KEY_SECRET_URI, APNS_KEY_ID and APNS_TEAM_ID unset), as the service is set up today.</summary>
public sealed class NoApnsSender : IApnsSender
{
    public bool Configured => false;
    public Task<ApnsResult> SendAsync(string deviceToken, string environment, string reference, CancellationToken cancel) =>
        throw new InvalidOperationException("No APNs key is configured.");
}

/// <summary>
/// Pushes straight to Apple, never through the Instant alerts relay (decided by Connor
/// 2026-12-08): token-based authentication with the feedback service's own APNs key, a .p8
/// file kept as a Key Vault secret, read through the function's managed identity and used to
/// sign the provider token here. HTTP/2 to api.push.apple.com, or api.sandbox.push.apple.com
/// for an address from an Xcode build.
///
/// The provider token is reused for 40 minutes, as Apple asks (between 20 and 60). A token
/// Apple refuses as expired or invalid is signed again and the push sent once more, but only
/// when the refused token is at least 20 minutes old, as Apple accepts a new one no more often
/// than that: a token refused sooner points at a wrong key or clock, which signing again does
/// not cure. When another push has already put a newer token in its place, the push is sent
/// once more with that one and nothing is signed. Each instance of the function signs its own
/// token; whether Apple counts updates per key across instances is not known (verify).
///
/// The payload is the request's reference and a generic alert, "Kainor replied to your
/// request.", and nothing else: never the reply's text (<see cref="Payload"/>).
/// </summary>
public sealed class ApnsSender : IApnsSender
{
    public const string ProductionHost = "https://api.push.apple.com";
    public const string SandboxHost = "https://api.sandbox.push.apple.com";
    public const string AlertText = "Kainor replied to your request.";

    /// <summary>Apple's two answers for a provider token it will not accept.</summary>
    public static readonly string[] RefusedTokenReasons = ["ExpiredProviderToken", "InvalidProviderToken"];
    public static readonly TimeSpan TokenReused = TimeSpan.FromMinutes(40);
    public static readonly TimeSpan ForcedRefreshInterval = TimeSpan.FromMinutes(20);
    /// <summary>How long Apple holds the notification for a phone it cannot reach. A reply waits in the thread anyway.</summary>
    public static readonly TimeSpan Hold = TimeSpan.FromDays(1);

    readonly HttpClient _http;
    readonly IPrivateKeySource _key;
    readonly string _keyId;
    readonly string _teamId;
    readonly TimeProvider _time;
    readonly SemaphoreSlim _lock = new(1, 1);
    string? _token;
    DateTimeOffset _tokenAt;

    public ApnsSender(HttpClient http, IPrivateKeySource key, string keyId, string teamId, TimeProvider time)
    {
        _http = http;
        _key = key;
        _keyId = keyId;
        _teamId = teamId;
        _time = time;
    }

    public bool Configured => true;

    /// <summary>A client that speaks HTTP/2 only, follows no redirect and gives up on a call after 15 seconds.</summary>
    public static HttpClient NewHttpClient() =>
        new(new SocketsHttpHandler { AllowAutoRedirect = false }) { Timeout = TimeSpan.FromSeconds(15) };

    /// <summary>The whole payload: a generic alert and the reference. Nothing about the reply.</summary>
    public static string Payload(string reference) => JsonSerializer.Serialize(new Dictionary<string, object>
    {
        ["aps"] = new Dictionary<string, object>
        {
            ["alert"] = new Dictionary<string, string> { ["body"] = AlertText },
        },
        ["reference"] = reference,
    });

    public async Task<ApnsResult> SendAsync(string deviceToken, string environment, string reference, CancellationToken cancel)
    {
        var token = await ProviderTokenAsync(cancel);
        var result = await SendOnceAsync(token, deviceToken, environment, reference, cancel);
        if (result.Status == 403 && RefusedTokenReasons.Contains(result.Reason) && await TryForceRefreshAsync(token, cancel))
            result = await SendOnceAsync(await ProviderTokenAsync(cancel), deviceToken, environment, reference, cancel);
        return result;
    }

    async Task<ApnsResult> SendOnceAsync(string providerToken, string deviceToken, string environment, string reference, CancellationToken cancel)
    {
        var host = environment == PushRequest.Sandbox ? SandboxHost : ProductionHost;
        using var request = new HttpRequestMessage(HttpMethod.Post, host + "/3/device/" + deviceToken)
        {
            Version = HttpVersion.Version20,
            VersionPolicy = HttpVersionPolicy.RequestVersionExact,
            Content = new StringContent(Payload(reference), Encoding.UTF8, "application/json"),
        };
        request.Headers.TryAddWithoutValidation("authorization", "bearer " + providerToken);
        request.Headers.TryAddWithoutValidation("apns-topic", FeedbackOptions.ApnsTopic);
        request.Headers.TryAddWithoutValidation("apns-push-type", "alert");
        request.Headers.TryAddWithoutValidation("apns-priority", "10");
        request.Headers.TryAddWithoutValidation("apns-expiration", (_time.GetUtcNow() + Hold).ToUnixTimeSeconds().ToString(CultureInfo.InvariantCulture));
        try
        {
            using var response = await _http.SendAsync(request, cancel);
            string? reason = null;
            if (!response.IsSuccessStatusCode)
            {
                try
                {
                    using var document = JsonDocument.Parse(await response.Content.ReadAsStringAsync(cancel));
                    reason = document.RootElement.TryGetProperty("reason", out var r) && r.ValueKind == JsonValueKind.String ? PlainReason(r.GetString()) : null;
                }
                catch (JsonException) { }
            }
            return new ApnsResult((int)response.StatusCode, reason);
        }
        catch (Exception e) when (e is HttpRequestException or TaskCanceledException && !cancel.IsCancellationRequested)
        {
            return ApnsResult.NoAnswer;
        }
    }

    /// <summary>
    /// Apple's reason as logged and acted on: an identifier of letters, at most 64 of them, as
    /// Apple documents every reason. Anything else is taken as no reason, so what reaches the
    /// log is held to that shape by this code and not by what Apple sends.
    /// </summary>
    internal static string? PlainReason(string? reason) =>
        reason is { Length: > 0 and <= 64 } && reason.All(char.IsAsciiLetter) ? reason : null;

    /// <summary>
    /// After Apple refused <paramref name="refused"/>: true when the push should be sent once
    /// more. A newer token already held is used as it is. Otherwise the held one is dropped so
    /// the next push signs a new one, but only when it is at least 20 minutes old.
    /// </summary>
    async Task<bool> TryForceRefreshAsync(string refused, CancellationToken cancel)
    {
        await _lock.WaitAsync(cancel);
        try
        {
            if (_token is null || _token != refused) return true;
            if (_time.GetUtcNow() - _tokenAt < ForcedRefreshInterval) return false;
            _token = null;
            return true;
        }
        finally { _lock.Release(); }
    }

    /// <summary>
    /// The provider token: a JWT, ES256, with the key ID as kid, the team ID as iss and the
    /// time it was made as iat, signed with the APNs key. The key is read from Key Vault each
    /// time a token is made, so a key replaced in the vault is used from the next token on.
    /// </summary>
    async Task<string> ProviderTokenAsync(CancellationToken cancel)
    {
        await _lock.WaitAsync(cancel);
        try
        {
            var now = _time.GetUtcNow();
            if (_token is not null && now - _tokenAt < TokenReused) return _token;
            static string B64(byte[] b) => Convert.ToBase64String(b).TrimEnd('=').Replace('+', '-').Replace('/', '_');
            var header = B64(JsonSerializer.SerializeToUtf8Bytes(new { alg = "ES256", kid = _keyId }));
            var claims = B64(JsonSerializer.SerializeToUtf8Bytes(new { iss = _teamId, iat = now.ToUnixTimeSeconds() }));
            using var key = ECDsa.Create();
            key.ImportFromPem(await _key.ReadPemAsync(cancel));
            // JWS wants the signature as r then s, 32 bytes each, which is .NET's default form.
            var signature = key.SignData(Encoding.ASCII.GetBytes(header + "." + claims), HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
            _token = header + "." + claims + "." + B64(signature);
            _tokenAt = now;
            return _token;
        }
        finally { _lock.Release(); }
    }
}
