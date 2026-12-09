using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Extensions.Logging;

namespace Kainor.TenantKeep.Feedback;

/// <summary>
/// Recovery by email (FEEDBACK-PLAN.md, loop F5): a person on a new phone, or one that lost the
/// app, gets back the requests they gave this address for. The service keeps only an HMAC of
/// a reply email and only the SHA-256 of a reply token, so a token cannot be handed back:
/// recovery issues new ones, and the old phone's tokens stop working.
///
/// POST /feedback/recover/start takes the address. When any record carries its HMAC, a
/// six-digit code is mailed to it; the answer is the same either way, so nobody learns from it
/// whether an address has requests. The code is kept only as an HMAC, with its expiry and a
/// try count, keyed by the address's HMAC (RecoveryCode).
///
/// POST /feedback/recover/finish takes the address and the code. A right code gives every
/// record with that HMAC a new reply token, deletes the code, and answers with each request's
/// reference, when it was sent and its new token. A wrong, expired, used up or never sent
/// code all get the same answer, again so that nothing is learnt about the address.
///
/// Logged: a failure's kind only, never the address, its HMAC, the code or a token.
/// </summary>
public sealed class RecoveryHandler
{
    public const int CodeDigits = 6;
    public const int MaxTries = 5;
    public static readonly TimeSpan CodeLifetime = TimeSpan.FromMinutes(10);

    readonly Admission _admission;
    readonly RateLimiter _limiter;
    readonly IFeedbackStore _reports;
    readonly IRecoveryStore _store;
    readonly IRecoveryMail _mail;
    readonly IEmailKey _emailKey;
    readonly TimeProvider _time;
    readonly ILogger _log;

    public RecoveryHandler(IAppAttest attest, RateLimiter limiter, IFeedbackStore reports, IRecoveryStore store, IRecoveryMail mail, IEmailKey emailKey,
        TimeProvider time, ILogger<RecoveryHandler> log)
    {
        _admission = new Admission(attest, limiter, log);
        _limiter = limiter;
        _reports = reports;
        _store = store;
        _mail = mail;
        _emailKey = emailKey;
        _time = time;
        _log = log;
    }

    public const string StartRoute = "POST /feedback/recover/start";
    public const string FinishRoute = "POST /feedback/recover/finish";

    /// <summary>No mail sender is configured: the app says finding requests by email is not available yet.</summary>
    internal static readonly FeedbackHandler.Answer NotAvailable =
        FeedbackHandler.Error(503, "recovery_unavailable", "Finding requests by email is not available yet.");

    /// <summary>The one answer to a start that was taken, whether or not any record matched.</summary>
    internal static readonly FeedbackHandler.Answer Accepted = FeedbackHandler.Json(202, new { accepted = true });

    /// <summary>The one answer to a code that is wrong, expired, used up or was never sent.</summary>
    internal static readonly FeedbackHandler.Answer CodeRefused =
        FeedbackHandler.Error(403, "code_refused", "The code is not right, or it has expired. Ask for a new one.");

    /// <summary>POST /feedback/recover/start.</summary>
    public async Task<FeedbackHandler.Answer> StartAsync(byte[] body, FeedbackHandler.Caller caller, CancellationToken cancel)
    {
        if (!_mail.Configured) return NotAvailable;
        if (await _admission.AdmitAsync(RateLimiter.Kind.RecoverStart, StartRoute, body, body, caller, cancel) is { } refused) return refused;
        var (email, problem) = FeedbackRequest.ParseRecoverStart(body);
        if (email is null) return Problem(problem);

        byte[] key;
        string hmac;
        try
        {
            key = await _emailKey.ReadAsync(cancel);
            hmac = FeedbackRequest.EmailHmac(key, email);
        }
        catch (Exception e) when (e is not OperationCanceledException)
        {
            _log.LogWarning("A recovery start stopped before the table: {Failure}.", e.GetType().Name);
            return FeedbackHandler.Unavailable;
        }
        if (!_limiter.TryAcquireEmail(RateLimiter.Kind.RecoverStart, hmac)) return FeedbackHandler.RateLimitedBy(_limiter);

        // From the lookup on, every start taken is answered at the same moment, StartHold after
        // the lookup began, whether or not a record matched: storing and mailing a code run
        // beside the hold and are not waited for, so the time an answer takes says nothing
        // about the address either (review finding R1-1).
        var began = _time.GetTimestamp();
        IReadOnlyList<FeedbackRecord> records;
        try
        {
            records = await _store.ByEmailAsync(hmac, cancel);
        }
        catch (Exception e) when (e is not OperationCanceledException)
        {
            _log.LogWarning("A recovery start could not read the table: {Failure}.", e.GetType().Name);
            return FeedbackHandler.Unavailable;
        }
        var sending = records.Count > 0 ? SendCodeAsync(key, hmac, email) : Task.CompletedTask;
        var left = StartHold - _time.GetElapsedTime(began);
        if (left > TimeSpan.Zero) await Task.Delay(left, _time, CancellationToken.None);
        if (!sending.IsCompleted) _log.LogWarning("A recovery code was still being stored or mailed when the start was answered.");
        return Accepted;
    }

    /// <summary>
    /// How long after its lookup began every start taken is answered: longer than storing a code
    /// and handing it to Azure's mail service take, so a match and a miss answer together. A
    /// code still being sent then is not waited for; it goes on, and is logged by kind if it fails.
    /// </summary>
    public static readonly TimeSpan DefaultStartHold = TimeSpan.FromSeconds(3);

    /// <summary>The hold in use: DefaultStartHold, shorter only in tests.</summary>
    internal TimeSpan StartHold { get; init; } = DefaultStartHold;

    /// <summary>
    /// Stores a new code for the address, replacing any waiting, then mails it. A failure here
    /// is logged by kind and the caller is still answered as if the code went: answering it
    /// otherwise would say the address has requests. The person asks again.
    /// </summary>
    async Task SendCodeAsync(byte[] key, string hmac, string email)
    {
        var code = RandomNumberGenerator.GetInt32(0, 1_000_000).ToString("D6", CultureInfo.InvariantCulture);
        try
        {
            await _store.SaveCodeAsync(new RecoveryCode { RowKey = hmac, CodeHash = CodeHash(key, hmac, code), Expires = _time.GetUtcNow() + CodeLifetime, Tries = 0 },
                CancellationToken.None);
        }
        catch (Exception e)
        {
            _log.LogWarning("A recovery code was not stored, so none was sent: {Failure}.", e.GetType().Name);
            return;
        }
        try
        {
            await _mail.SendCodeAsync(email, code, CancellationToken.None);
        }
        catch (Exception e)
        {
            _log.LogWarning("A recovery code could not be mailed: {Failure}.", e.GetType().Name);
        }
    }

    enum CodeCheck { Right, Refused, Busy }

    /// <summary>POST /feedback/recover/finish.</summary>
    public async Task<FeedbackHandler.Answer> FinishAsync(byte[] body, FeedbackHandler.Caller caller, CancellationToken cancel)
    {
        if (!_mail.Configured) return NotAvailable;
        if (await _admission.AdmitAsync(RateLimiter.Kind.RecoverFinish, FinishRoute, body, body, caller, cancel) is { } refused) return refused;
        var (email, entered, problem) = FeedbackRequest.ParseRecoverFinish(body);
        if (email is null || entered is null) return Problem(problem);

        byte[] key;
        string hmac;
        try
        {
            key = await _emailKey.ReadAsync(cancel);
            hmac = FeedbackRequest.EmailHmac(key, email);
        }
        catch (Exception e) when (e is not OperationCanceledException)
        {
            _log.LogWarning("A recovery finish stopped before the table: {Failure}.", e.GetType().Name);
            return FeedbackHandler.Unavailable;
        }
        if (!_limiter.TryAcquireEmail(RateLimiter.Kind.RecoverFinish, hmac)) return FeedbackHandler.RateLimitedBy(_limiter);

        RecoveryCode? code;
        CodeCheck check;
        try
        {
            (check, code) = await CheckCodeAsync(key, hmac, entered, cancel);
        }
        catch (Exception e) when (e is not OperationCanceledException)
        {
            _log.LogWarning("A recovery code could not be checked: {Failure}.", e.GetType().Name);
            return FeedbackHandler.Unavailable;
        }
        if (check == CodeCheck.Busy) return FeedbackHandler.Unavailable;
        if (check == CodeCheck.Refused || code is null) return CodeRefused;

        // From here the code was right, so the steps go on whether or not the caller is still
        // there: a record half moved helps nobody. The code is deleted only once every record
        // has its new token, so a failure part way lets the same code be tried again, which
        // gives every record a token again.
        var recovered = new List<object>();
        try
        {
            foreach (var record in await _store.ByEmailAsync(hmac, CancellationToken.None))
                if (await RotateAsync(record, hmac) is { } moved) recovered.Add(new { reference = moved.Reference, token = moved.Token, sent = moved.Sent });
        }
        catch (Exception e)
        {
            _log.LogWarning("Recovery stopped while giving requests new tokens: {Failure}.", e.GetType().Name);
            return FeedbackHandler.Unavailable;
        }
        try
        {
            await _store.DeleteCodeAsync(code, CancellationToken.None);
        }
        catch (Exception e)
        {
            _log.LogWarning("A used recovery code could not be deleted: {Failure}.", e.GetType().Name);
        }
        return FeedbackHandler.Json(200, new { requests = recovered });
    }

    /// <summary>
    /// Counts the try on the code before comparing it, written only over the code as read, so
    /// tries made at the same moment cannot share one count. An expired or used up code is
    /// deleted; a wrong code at its last try is deleted. Busy when the code kept changing.
    /// </summary>
    async Task<(CodeCheck, RecoveryCode?)> CheckCodeAsync(byte[] key, string hmac, string entered, CancellationToken cancel)
    {
        for (var attempt = 0; attempt < 3; attempt++)
        {
            if (await _store.FindCodeAsync(hmac, cancel) is not { } code) return (CodeCheck.Refused, null);
            if (_time.GetUtcNow() >= code.Expires || code.Tries >= MaxTries)
            {
                await _store.DeleteCodeAsync(code, CancellationToken.None);
                return (CodeCheck.Refused, null);
            }
            code.Tries++;
            if (!await _store.ReplaceCodeAsync(code, cancel)) continue;
            var right = CryptographicOperations.FixedTimeEquals(Encoding.ASCII.GetBytes(code.CodeHash), Encoding.ASCII.GetBytes(CodeHash(key, hmac, entered)));
            if (right) return (CodeCheck.Right, code);
            if (code.Tries >= MaxTries) await _store.DeleteCodeAsync(code, CancellationToken.None);
            return (CodeCheck.Refused, null);
        }
        return (CodeCheck.Busy, null);
    }

    sealed record Moved(string Reference, string Token, DateTimeOffset Sent);

    /// <summary>
    /// Moves the record to a new token's hash, keeping everything else it holds (the claims on
    /// answers being posted among them, F4c and F4d) except the push address, only over the
    /// record as read. When it was written meanwhile it is read again and moved as it now
    /// stands; a record deleted meanwhile is left gone. Null when it was not moved.
    ///
    /// The push address (F7a) belongs to the phone that turned push on, which after a recovery
    /// no longer holds the request and could not turn it off: its token no longer matches. So
    /// the address is emptied, and the phone that recovered the request turns push on itself.
    /// </summary>
    async Task<Moved?> RotateAsync(FeedbackRecord record, string hmac)
    {
        var current = record;
        for (var attempt = 0; attempt < 3; attempt++)
        {
            var token = NewToken();
            var moved = current.WithTokenHash(FeedbackRequest.TokenHash(token));
            moved.PushToken = "";
            moved.PushEnvironment = "";
            if (await _store.RotateAsync(current, moved, CancellationToken.None))
                return new Moved(current.Reference, token, current.Created);
            if (await _reports.FindAsync(current.RowKey, CancellationToken.None) is not { } again || again.EmailHmac != hmac) return null;
            current = again;
        }
        _log.LogWarning("{Reference} was not given a new token: its record kept changing.", record.Reference);
        return null;
    }

    /// <summary>A new reply token: 32 random bytes, base64url without padding, as the phone makes them.</summary>
    internal static string NewToken() =>
        Convert.ToBase64String(RandomNumberGenerator.GetBytes(32)).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    /// <summary>
    /// What is stored for a code: HMAC-SHA256 under the service's email key of the purpose, the
    /// address's HMAC and the code, lowercase hex. A plain hash of six digits would be read back
    /// from a copy of the table at once; this one needs the key, which only Key Vault holds.
    /// </summary>
    internal static string CodeHash(byte[] key, string emailHmac, string code) =>
        Convert.ToHexStringLower(HMACSHA256.HashData(key, Encoding.UTF8.GetBytes("tenantkeep-feedback-recovery-code\n" + emailHmac + "\n" + code)));

    static FeedbackHandler.Answer Problem(string? problem) => problem switch
    {
        "bad_email" => FeedbackHandler.Error(400, "bad_email", "The email is not an email address."),
        _ => FeedbackHandler.Error(400, "bad_request", "The request is not one this service takes."),
    };
}

/// <summary>Sends a recovery code by email (loop F5). The address and the code are never logged.</summary>
public interface IRecoveryMail
{
    /// <summary>Whether a sender is configured. When it is not, recovery answers 503 recovery_unavailable.</summary>
    bool Configured { get; }
    Task SendCodeAsync(string to, string code, CancellationToken cancel);
}

/// <summary>No sender configured (MAIL_SENDER and MAIL_CONNECTION_SECRET_URI unset), as the service is set up today.</summary>
public sealed class NoRecoveryMail : IRecoveryMail
{
    public bool Configured => false;
    public Task SendCodeAsync(string to, string code, CancellationToken cancel) =>
        throw new InvalidOperationException("No mail sender is configured.");
}

/// <summary>
/// The mail's words: plain text, the code, that it expires in 10 minutes, that Kainor never asks
/// for it, and nothing about the requests themselves.
/// </summary>
public static class RecoveryMailText
{
    public const string Subject = "Your TenantKeep code";

    public static string Body(string code) =>
        "Your code to find your TenantKeep feedback requests is:\n\n" +
        code + "\n\n" +
        "It expires in 10 minutes. Enter it in the app, where you asked for it.\n\n" +
        "Kainor never asks for this code, by phone or by email reply. Do not give it to anyone.\n\n" +
        "If you did not ask for a code, you can ignore this email. Nothing changes unless the code is entered.\n\n" +
        "Kainor LLC\n";
}
