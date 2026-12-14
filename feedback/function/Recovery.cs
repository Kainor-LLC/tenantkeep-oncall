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
/// try count, keyed by the address's HMAC (RecoveryCode). The same row counts the address's
/// codes and wrong tries for the UTC day: past 5 codes or 15 wrong tries a start mails nothing
/// and every code is refused until the day is over (F5b).
///
/// POST /feedback/recover/finish takes the address and the code. A right code is taken off
/// the row, gives every record with that HMAC a new reply token, and answers with each request's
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
        // about the address either (review finding R1-1). A code still being sent then is not
        // waited for: waiting would make a match answer later than a miss. So whatever it logs
        // after the answer is lost, since the host keeps a line only while the run is executing
        // (loop FS4c, feedback/README.md, What It Logs), and the warning below says so first.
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
        if (!sending.IsCompleted) _log.LogWarning(StillSending);
        return Accepted;
    }

    /// <summary>
    /// How long after its lookup began every start taken is answered: longer than storing a code
    /// and handing it to Azure's mail service take, so a match and a miss answer together. A
    /// code still being sent then is not waited for; it goes on, and whether it was stored and
    /// mailed is not logged, because a line written after the answer is dropped by the host.
    /// </summary>
    public static readonly TimeSpan DefaultStartHold = TimeSpan.FromSeconds(3);

    /// <summary>Written before the answer when the code is still being sent, the last line about it that is kept.</summary>
    internal const string StillSending =
        "A recovery code was still being stored or mailed when the start was answered; whether it was stored and mailed is not logged.";

    /// <summary>The hold in use: DefaultStartHold, shorter only in tests.</summary>
    internal TimeSpan StartHold { get; init; } = DefaultStartHold;

    /// <summary>
    /// Stores a new code for the address, replacing any waiting, then mails it. A failure here
    /// is logged by kind (kept only when it comes before the start's answer, StartHold) and the
    /// caller is still answered as if the code went: answering it
    /// otherwise would say the address has requests. The person asks again. So is an address
    /// over its daily ceiling (MaxStartsPerDay codes, or MaxWrongPerDay wrong tries): no code is
    /// stored or mailed, and the answer and its time are the same as ever. A code whose mail
    /// failed is given back to the day's count (GiveBackAsync).
    /// </summary>
    async Task SendCodeAsync(byte[] key, string hmac, string email)
    {
        var code = RandomNumberGenerator.GetInt32(0, 1_000_000).ToString("D6", CultureInfo.InvariantCulture);
        DateTimeOffset day;
        try
        {
            if (await StoreCodeAsync(key, hmac, code) is not { } stored) return;
            day = stored;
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
            await GiveBackAsync(hmac, CodeHash(key, hmac, code), day);
        }
    }

    /// <summary>
    /// Writes the new code on the address's row, counting it among the day's codes, only over
    /// the row as read (or adding it when there is none), so starts at the same moment cannot
    /// share a count. The day it was counted for; null, logged by kind, when the address is over
    /// its ceiling for the day or the row kept changing.
    /// </summary>
    async Task<DateTimeOffset?> StoreCodeAsync(byte[] key, string hmac, string code)
    {
        for (var attempt = 0; attempt < 3; attempt++)
        {
            var now = _time.GetUtcNow();
            var row = await _store.FindCodeAsync(hmac, CancellationToken.None);
            var adding = row is null;
            row ??= new RecoveryCode { RowKey = hmac };
            StartDay(row, now);
            if (row.Started >= MaxStartsPerDay || row.Wrong >= MaxWrongPerDay)
            {
                _log.LogWarning("A recovery code was not sent: the address is over its ceiling for the day.");
                return null;
            }
            row.Started++;
            row.CodeHash = CodeHash(key, hmac, code);
            row.Expires = now + CodeLifetime;
            row.Tries = 0;
            if (adding ? await _store.AddCodeAsync(row, CancellationToken.None) : await _store.ReplaceCodeAsync(row, CancellationToken.None)) return row.Day;
        }
        _log.LogWarning("A recovery code was not stored, so none was sent: its row kept changing.");
        return null;
    }

    /// <summary>
    /// After the mail service refused a code or failed: takes it off the day's count of codes
    /// started (loop F7c, review note F5b R1-2), so a failing mail service cannot use up an
    /// address's five codes for the day. Only over the row as read, and only while the row still
    /// holds that code for that day: a code started since counts for itself, and a new day has
    /// its own count. The code is left on the row: whether a mail that failed on its way reached
    /// the person is not known, and a code nobody has can only be guessed at, within its tries.
    /// Logged by kind when it cannot be done.
    /// </summary>
    async Task GiveBackAsync(string hmac, string codeHash, DateTimeOffset day)
    {
        try
        {
            for (var attempt = 0; attempt < 3; attempt++)
            {
                if (await _store.FindCodeAsync(hmac, CancellationToken.None) is not { } row
                    || row.Day != day || row.CodeHash != codeHash || row.Started == 0) return;
                row.Started--;
                if (await _store.ReplaceCodeAsync(row, CancellationToken.None)) return;
            }
            _log.LogWarning("A recovery code that was not mailed still counts for the day: its row kept changing.");
        }
        catch (Exception e)
        {
            _log.LogWarning("A recovery code that was not mailed still counts for the day: {Failure}.", e.GetType().Name);
        }
    }

    /// <summary>Codes started for one address in one UTC day, past which a start mails nothing (F5b, R1-2).</summary>
    public const int MaxStartsPerDay = 5;
    /// <summary>Wrong tries for one address in one UTC day, over every code, past which every code is refused (F5b, R1-2).</summary>
    public const int MaxWrongPerDay = 15;

    /// <summary>Midnight UTC at the start of the day <paramref name="now"/> falls in.</summary>
    internal static DateTimeOffset DayOf(DateTimeOffset now) => new(now.UtcDateTime.Date, TimeSpan.Zero);

    /// <summary>When the row's counts are for an earlier day, starts them again for today.</summary>
    static void StartDay(RecoveryCode row, DateTimeOffset now)
    {
        var today = DayOf(now);
        if (row.Day == today) return;
        row.Day = today;
        row.Started = 0;
        row.Wrong = 0;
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

        // From the lookup on, every finish that is not a right code is answered at the same
        // moment, FinishHold after the lookup began, so the time it takes says nothing about
        // whether a code is waiting for the address: a wrong try at a waiting code costs a
        // table write that a try at no code does not (review note R2-1).
        var began = _time.GetTimestamp();
        CodeCheck check;
        RecoveryCode? code;
        string? codeHash;
        try
        {
            (check, code, codeHash) = await CheckCodeAsync(key, hmac, entered, cancel);
        }
        catch (Exception e) when (e is not OperationCanceledException)
        {
            _log.LogWarning("A recovery code could not be checked: {Failure}.", e.GetType().Name);
            await HoldAsync(began, FinishHold);
            return FeedbackHandler.Unavailable;
        }
        if (check != CodeCheck.Right || code is null || codeHash is null)
        {
            await HoldAsync(began, FinishHold);
            return check == CodeCheck.Busy ? FeedbackHandler.Unavailable : CodeRefused;
        }

        // From here the code was right and is already taken off the row, so a second finish
        // with the same code at the same moment is refused and the tokens move once (review
        // note R1-3). The steps go on whether or not the caller is still there: a record half
        // moved helps nobody. When the moves fail part way, the code is put back, so the same
        // code can be tried again, which gives every record a token again.
        var recovered = new List<object>();
        try
        {
            foreach (var record in await _store.ByEmailAsync(hmac, CancellationToken.None))
                if (await RotateAsync(record, hmac) is { } moved) recovered.Add(new { reference = moved.Reference, token = moved.Token, sent = moved.Sent });
        }
        catch (Exception e)
        {
            _log.LogWarning("Recovery stopped while giving requests new tokens: {Failure}.", e.GetType().Name);
            await PutBackAsync(code, codeHash);
            return FeedbackHandler.Unavailable;
        }
        return FeedbackHandler.Json(200, new { requests = recovered });
    }

    /// <summary>
    /// How long after its lookup began every finish that is not a right code is answered:
    /// longer than reading and writing the address's row take, so a wrong try answers at the
    /// same moment whether or not a code was waiting.
    /// </summary>
    public static readonly TimeSpan DefaultFinishHold = TimeSpan.FromSeconds(1);

    /// <summary>The hold in use: DefaultFinishHold, shorter only in tests.</summary>
    internal TimeSpan FinishHold { get; init; } = DefaultFinishHold;

    async Task HoldAsync(long began, TimeSpan hold)
    {
        var left = hold - _time.GetElapsedTime(began);
        if (left > TimeSpan.Zero) await Task.Delay(left, _time, CancellationToken.None);
        else if (hold > TimeSpan.Zero) _log.LogWarning("A recovery finish took longer than its hold.");
    }

    /// <summary>
    /// Puts a right code back on the row it was taken from, only over the row as this finish
    /// left it, after the moves failed part way. When the row was written since (a new code was
    /// started), it is left as it is and the person uses that code. When the write itself fails
    /// (loop F7c, review note F5b R1-3), the code is lost: the row says no code is waiting, the
    /// same code is refused from then on, and the person asks for a new one, which counts among
    /// the day's codes; that code moves every record again, those moved before the failure
    /// included. Logged by kind either way.
    /// </summary>
    async Task PutBackAsync(RecoveryCode code, string codeHash)
    {
        code.CodeHash = codeHash;
        try
        {
            if (!await _store.ReplaceCodeAsync(code, CancellationToken.None))
                _log.LogWarning("A right recovery code was not put back: its row was written meanwhile.");
        }
        catch (Exception e)
        {
            _log.LogWarning("A right recovery code was not put back, so it is lost: {Failure}.", e.GetType().Name);
        }
    }

    /// <summary>
    /// Compares the code, then writes the outcome on the address's row only over the row as
    /// read, and answers only once that write is made, so tries at the same moment cannot
    /// share one count and two right tries cannot both take the code: a right code is taken
    /// off the row (its hash emptied); a wrong one counts a try on the code and a wrong try on
    /// the day, and ends the code at its fifth try or at the day's fifteenth wrong try. A row
    /// with no code, an expired code, or an address over the day's wrong tries is refused with
    /// nothing written. Busy when the row kept changing. On Right, the row as written and the
    /// hash that was taken off it.
    /// </summary>
    async Task<(CodeCheck, RecoveryCode?, string?)> CheckCodeAsync(byte[] key, string hmac, string entered, CancellationToken cancel)
    {
        var tried = Encoding.ASCII.GetBytes(CodeHash(key, hmac, entered));
        for (var attempt = 0; attempt < 3; attempt++)
        {
            if (await _store.FindCodeAsync(hmac, cancel) is not { } code) return (CodeCheck.Refused, null, null);
            var now = _time.GetUtcNow();
            StartDay(code, now);
            if (code.CodeHash.Length == 0 || now >= code.Expires || code.Tries >= MaxTries || code.Wrong >= MaxWrongPerDay)
                return (CodeCheck.Refused, null, null);
            var held = code.CodeHash;
            var right = CryptographicOperations.FixedTimeEquals(Encoding.ASCII.GetBytes(held), tried);
            if (right)
            {
                code.CodeHash = "";
            }
            else
            {
                code.Tries++;
                code.Wrong++;
                if (code.Tries >= MaxTries || code.Wrong >= MaxWrongPerDay) code.CodeHash = "";
            }
            if (!await _store.ReplaceCodeAsync(code, CancellationToken.None)) continue;
            return right ? (CodeCheck.Right, code, held) : (CodeCheck.Refused, null, null);
        }
        return (CodeCheck.Busy, null, null);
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
