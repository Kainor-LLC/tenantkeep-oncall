using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Azure.Security.KeyVault.Secrets;
using Microsoft.Extensions.Logging;

namespace Kainor.TenantKeep.Feedback;

/// <summary>The GitHub webhook's secret, which GitHub signs every delivery with.</summary>
public interface IWebhookSecret
{
    /// <summary>Whether one is configured. When it is not, POST /github/webhook answers 503 unavailable.</summary>
    bool Configured { get; }
    /// <summary>The secret as GitHub uses it: the UTF-8 of the text typed into the webhook's settings.</summary>
    Task<byte[]> ReadAsync(CancellationToken cancel);
}

/// <summary>No webhook secret configured (GITHUB_WEBHOOK_SECRET_URI unset), as the service is set up today.</summary>
public sealed class NoWebhookSecret : IWebhookSecret
{
    public bool Configured => false;
    public Task<byte[]> ReadAsync(CancellationToken cancel) => throw new InvalidOperationException("No webhook secret is configured.");
}

/// <summary>
/// The webhook's secret, read from Key Vault once per process, so a flood of unsigned
/// deliveries does not become a flood of reads of the vault. A secret replaced in the vault is
/// used once the function restarts. A read that fails, or a secret under 16 characters, is
/// held as a failure for five seconds, so that flood reaches the vault at most once in five
/// seconds. Not longer (loop F7c, review note F7a R2-1): GitHub does not send a failed delivery
/// again on its own, so every signed delivery refused while a failure is held is a reply
/// nobody is told of until Redeliver.
/// </summary>
public sealed class KeyVaultWebhookSecret(SecretClient client, string name, TimeProvider? time = null) : IWebhookSecret
{
    public static readonly TimeSpan FailureHeld = TimeSpan.FromSeconds(5);

    readonly SemaphoreSlim _gate = new(1, 1);
    readonly TimeProvider _time = time ?? TimeProvider.System;
    byte[]? _secret;
    DateTimeOffset? _failedAt;

    public bool Configured => true;

    public async Task<byte[]> ReadAsync(CancellationToken cancel)
    {
        if (Volatile.Read(ref _secret) is { } held) return held;
        await _gate.WaitAsync(cancel);
        try
        {
            if (_secret is null)
            {
                if (_failedAt is { } at && _time.GetUtcNow() - at < FailureHeld)
                    throw new InvalidOperationException("The webhook secret could not be read a moment ago.");
                try
                {
                    var secret = Encoding.UTF8.GetBytes((await client.GetSecretAsync(name, cancellationToken: cancel)).Value.Value.Trim());
                    if (secret.Length < 16) throw new InvalidOperationException("The webhook secret in Key Vault is shorter than 16 characters.");
                    Volatile.Write(ref _secret, secret);
                }
                catch (Exception e) when (e is not OperationCanceledException)
                {
                    _failedAt = _time.GetUtcNow();
                    throw;
                }
            }
            return _secret!;
        }
        finally
        {
            _gate.Release();
        }
    }
}

/// <summary>
/// POST /github/webhook (loop F7a): GitHub tells the service of a new comment on an issue in
/// the private repository, and when the comment is Kainor's reply on a request whose record
/// has push on, the phone is notified through APNs.
///
/// In order: the signature in X-Hub-Signature-256, HMAC-SHA256 of the body under the webhook
/// secret, compared in constant time (a missing or wrong one is 401); then the delivery must be
/// an issue_comment created on an issue of the configured repository, by an owner or member,
/// not through an app and not starting with a slash (the same rule as the replies the app
/// shows, FeedbackHandler.IsKainorReply); then a record for that issue with push on; then
/// GitHub's delivery ID, X-GitHub-Delivery, recorded once in the table, so a delivery sent
/// again sends nothing. Anything that is not such a comment answers 204 and does nothing.
///
/// GitHub is answered once the delivery is taken and its pushes have finished, or after
/// PushBudget, whichever is first; pushes still going then carry on after the answer. Apple
/// answering BadDeviceToken or Unregistered deletes the stored address, and
/// DeviceTokenNotForTopic deletes it once Apple has taken a push from this instance, as the
/// watcher's rules have it. Logged: a failure's kind, Apple's status and reason, and a
/// reference, never the address, a token, the comment or anything else the delivery carried;
/// and for each delivery that pushed, its counts.
/// </summary>
public sealed class WebhookHandler
{
    public const string SignatureHeader = "X-Hub-Signature-256";
    public const string EventHeader = "X-GitHub-Event";
    public const string DeliveryHeader = "X-GitHub-Delivery";

    readonly IWebhookSecret _secret;
    readonly IFeedbackStore _store;
    readonly IWebhookDeliveries _deliveries;
    readonly IApnsSender _apns;
    readonly string _repository;
    readonly TimeProvider _time;
    readonly ILogger _log;

    public WebhookHandler(IWebhookSecret secret, IFeedbackStore store, IWebhookDeliveries deliveries, IApnsSender apns, FeedbackOptions options,
        TimeProvider time, ILogger<WebhookHandler> log)
    {
        _secret = secret;
        _store = store;
        _deliveries = deliveries;
        _apns = apns;
        _repository = options.GitHubOwner + "/" + options.GitHubRepository;
        _time = time;
        _log = log;
    }

    internal static readonly FeedbackHandler.Answer Nothing = new(204, "");
    internal static readonly FeedbackHandler.Answer NotAvailable = FeedbackHandler.Error(503, "unavailable", "The webhook is not set up.");
    internal static readonly FeedbackHandler.Answer BadSignature = FeedbackHandler.Error(401, "bad_signature", "The signature does not match.");

    public async Task<FeedbackHandler.Answer> HandleAsync(byte[] body, string? signature, string? eventName, string? deliveryId, CancellationToken cancel)
    {
        if (!_secret.Configured) return NotAvailable;
        if (body.Length > FeedbackRequest.BodyLimit) return FeedbackHandler.Error(413, "too_large", "The request is over 1 MB.");
        byte[] secret;
        try
        {
            secret = await _secret.ReadAsync(cancel);
        }
        catch (Exception e) when (e is not OperationCanceledException)
        {
            _log.LogWarning("The webhook secret could not be read: {Failure}.", e.GetType().Name);
            return FeedbackHandler.Unavailable;
        }
        if (!SignatureMatches(secret, body, signature)) return BadSignature;

        if (eventName != "issue_comment" || KainorComment(body) is not { } issue) return Nothing;

        IReadOnlyList<FeedbackRecord> pushed;
        try
        {
            pushed = [.. (await _store.ByIssueAsync(issue, cancel)).Where(r => r.PushToken.Length > 0)];
        }
        catch (Exception e) when (e is not OperationCanceledException)
        {
            _log.LogWarning("The webhook could not read the table: {Failure}.", e.GetType().Name);
            return FeedbackHandler.Unavailable;
        }
        if (pushed.Count == 0) return Nothing;
        if (!_apns.Configured)
        {
            // Addresses stored while a key was configured, and no key now: nothing can be sent,
            // so the delivery is not taken either.
            _log.LogWarning("A comment on {Reference} was not pushed: no APNs key is configured.", pushed[0].Reference);
            return Nothing;
        }

        if (!ValidDelivery(deliveryId))
        {
            _log.LogWarning("A signed comment on {Reference} came without a delivery ID, so nothing was sent.", pushed[0].Reference);
            return Nothing;
        }
        try
        {
            if (!await _deliveries.TryClaimAsync(deliveryId!, _time.GetUtcNow(), cancel)) return Nothing;
        }
        catch (Exception e) when (e is not OperationCanceledException)
        {
            _log.LogWarning("The webhook could not record its delivery, so nothing was sent: {Failure}.", e.GetType().Name);
            return FeedbackHandler.Unavailable;
        }

        // From here the delivery is taken, so a delivery sent again finds it taken and sends
        // nothing. The pushes are waited for at most PushBudget, then GitHub is answered and any
        // still going carry on after the answer (loop F7c, review note F7a R1-8; loop FS4).
        // Their warnings and count line reach Application Insights only when written before the
        // answer: the Functions host drops a line that arrives after its function's run has
        // ended. A push still going at the budget is not lost, but its lines may be.
        var pushes = Task.Run(() => PushAllAsync(pushed));
        lock (_sendingGate) _sending = _sending.IsCompleted ? pushes : Task.WhenAll(_sending, pushes);
        using (var stop = CancellationTokenSource.CreateLinkedTokenSource(cancel))
        {
            await Task.WhenAny(pushes, Task.Delay(PushBudget, _time, stop.Token));
            stop.Cancel();
        }
        return Nothing;
    }

    /// <summary>
    /// How long a delivery waits for its pushes before GitHub is answered (loop FS4). GitHub
    /// gives a delivery 10 seconds and counts a slower answer as failed; the reads of the secret,
    /// the table and the delivery come first, so 5 seconds leaves room for them. One push to an
    /// answering Apple takes well under it, so the normal case, one reply and one push, is
    /// logged in full during the run. Each push may take 15 seconds, so a slow Apple outlasts it.
    /// </summary>
    public static readonly TimeSpan PushBudget = TimeSpan.FromSeconds(5);

    readonly object _sendingGate = new();
    Task _sending = Task.CompletedTask;
    int _topicTaken;

    /// <summary>
    /// The pushes of deliveries not yet finished, including those that outlasted PushBudget
    /// after GitHub was answered. Nothing in the service waits for it; a test does, to read
    /// what the pushes did.
    /// </summary>
    internal Task Sending
    {
        get { lock (_sendingGate) return _sending; }
    }

    sealed class Outcome
    {
        public int Sent, Refused, Failed, Dropped;
        public readonly List<FeedbackRecord> ForAnotherApp = [];
    }

    /// <summary>
    /// Sends one delivery's pushes one after another, then logs how they went, as counts only.
    /// An address Apple called another app's is deleted only after them all, and only once
    /// Apple has taken a push from this instance (ApnsResult.ForAnotherApp says why). The
    /// watcher asks that of one run; here a delivery normally carries one push, and the topic is
    /// the same fixed one for every push an instance sends, so a push Apple took at any time
    /// shows the topic is right.
    /// </summary>
    async Task PushAllAsync(IReadOnlyList<FeedbackRecord> pushed)
    {
        var outcome = new Outcome();
        try
        {
            foreach (var record in pushed) await PushAsync(record, outcome);
            if (outcome.ForAnotherApp.Count > 0)
            {
                if (Volatile.Read(ref _topicTaken) == 1)
                {
                    foreach (var record in outcome.ForAnotherApp)
                        if (await ForgetAddressAsync(record)) outcome.Dropped++;
                }
                else
                {
                    _log.LogWarning("{Count} push addresses Apple called another app's were kept: Apple has not yet taken a push from this instance.",
                        outcome.ForAnotherApp.Count);
                }
            }
        }
        catch (Exception e)
        {
            _log.LogWarning("A delivery's pushes stopped: {Failure}.", e.GetType().Name);
        }
        _log.LogInformation("Webhook pushes sent={Sent} refused={Refused} failed={Failed} dropped={Dropped}",
            outcome.Sent, outcome.Refused, outcome.Failed, outcome.Dropped);
    }

    async Task PushAsync(FeedbackRecord record, Outcome outcome)
    {
        ApnsResult result;
        try
        {
            result = await _apns.SendAsync(record.PushToken, record.PushEnvironment, record.Reference, CancellationToken.None);
        }
        catch (Exception e)
        {
            outcome.Failed++;
            _log.LogWarning("The push for {Reference} was not sent: {Failure}.", record.Reference, e.GetType().Name);
            return;
        }
        if (result.Sent)
        {
            outcome.Sent++;
            Volatile.Write(ref _topicTaken, 1);
            return;
        }
        if (result.Status == 0) outcome.Failed++;
        else outcome.Refused++;
        _log.LogWarning("Apple refused the push for {Reference}: status {Status}, {Reason}.", record.Reference, result.Status, result.Reason ?? "no reason");
        if (result.AddressGone)
        {
            if (await ForgetAddressAsync(record)) outcome.Dropped++;
        }
        else if (result.ForAnotherApp)
        {
            outcome.ForAnotherApp.Add(record);
        }
    }

    /// <summary>
    /// Deletes the address Apple refused, only while the record still holds that one, and only
    /// over the record as read, so a claim on an answer, or an address the phone turned on
    /// again meanwhile, is kept. Best effort: the next push to it is refused the same way.
    /// True when it was deleted.
    /// </summary>
    async Task<bool> ForgetAddressAsync(FeedbackRecord record)
    {
        var address = record.PushToken;
        try
        {
            var current = record;
            for (var attempt = 0; attempt < 3; attempt++)
            {
                if (current.PushToken != address) return false;
                current.PushToken = "";
                current.PushEnvironment = "";
                if (await _store.ReplaceAsync(current, CancellationToken.None)) return true;
                if (await _store.FindAsync(record.RowKey, CancellationToken.None) is not { } again) return false;
                current = again;
            }
            _log.LogWarning("The push address for {Reference} was not deleted: the record kept changing.", record.Reference);
        }
        catch (Exception e)
        {
            _log.LogWarning("The push address for {Reference} was not deleted: {Failure}.", record.Reference, e.GetType().Name);
        }
        return false;
    }

    /// <summary>
    /// GitHub's X-Hub-Signature-256: "sha256=" and the lowercase hex HMAC-SHA256 of the body
    /// under the secret. Compared in constant time over the whole header value.
    /// </summary>
    internal static bool SignatureMatches(byte[] secret, byte[] body, string? signature)
    {
        if (string.IsNullOrEmpty(signature)) return false;
        var expected = Encoding.ASCII.GetBytes("sha256=" + Convert.ToHexStringLower(HMACSHA256.HashData(secret, body)));
        return CryptographicOperations.FixedTimeEquals(expected, Encoding.UTF8.GetBytes(signature));
    }

    /// <summary>
    /// The issue's number when the delivery is a comment created on an issue (not a pull
    /// request) of the configured repository, written by Kainor as the app shows replies;
    /// null for anything else.
    /// </summary>
    internal int? KainorComment(byte[] body)
    {
        try
        {
            using var document = JsonDocument.Parse(body);
            var root = document.RootElement;
            if (root.ValueKind != JsonValueKind.Object) return null;
            if (Str(root, "action") != "created") return null;
            if (!root.TryGetProperty("repository", out var repository) || repository.ValueKind != JsonValueKind.Object) return null;
            if (!string.Equals(Str(repository, "full_name"), _repository, StringComparison.OrdinalIgnoreCase)) return null;
            if (!root.TryGetProperty("issue", out var issue) || issue.ValueKind != JsonValueKind.Object) return null;
            if (issue.TryGetProperty("pull_request", out var pull) && pull.ValueKind != JsonValueKind.Null) return null;
            if (!issue.TryGetProperty("number", out var number) || !number.TryGetInt32(out var n) || n <= 0) return null;
            if (!root.TryGetProperty("comment", out var comment) || comment.ValueKind != JsonValueKind.Object) return null;
            long? viaApp = comment.TryGetProperty("performed_via_github_app", out var app) && app.ValueKind == JsonValueKind.Object
                && app.TryGetProperty("id", out var id) && id.TryGetInt64(out var appId) ? appId : null;
            // An app's comment with an ID that cannot be read is still an app's comment.
            if (viaApp is null && comment.TryGetProperty("performed_via_github_app", out var other) && other.ValueKind != JsonValueKind.Null) return null;
            if (Str(comment, "body") is not { } text) return null;
            return FeedbackHandler.IsKainorReply(viaApp, Str(comment, "author_association"), text) ? n : null;
        }
        catch (Exception e) when (e is JsonException or InvalidOperationException or FormatException)
        {
            return null;
        }
    }

    static string? Str(JsonElement element, string name) =>
        element.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.String ? value.GetString() : null;

    /// <summary>GitHub's delivery ID is a GUID; anything else is not taken as one, so the table key is always plain.</summary>
    internal static bool ValidDelivery(string? deliveryId) =>
        deliveryId is { Length: > 0 and <= 64 } && deliveryId.All(c => char.IsAsciiLetterOrDigit(c) || c == '-');
}
