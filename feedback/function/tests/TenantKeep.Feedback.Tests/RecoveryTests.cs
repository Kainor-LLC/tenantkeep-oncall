using System.Linq.Expressions;
using System.Text.Json;
using Azure;
using Azure.Data.Tables;
using Kainor.TenantKeep.Feedback;

namespace Kainor.TenantKeep.Feedback.Tests;

/// <summary>
/// Recovery by email (loop F5): POST /feedback/recover/start and /finish run against the
/// stand-ins for the table, the mail sender and App Attest. The same answer whether or not an
/// address has requests, the code kept only as an HMAC, its expiry and its five tries, the rate
/// limits, the new tokens, a held claim kept, and 503 with no sender.
/// </summary>
public sealed class RecoveryTests
{
    const string Email = "Person.Name@Example.invalid";
    const string OtherEmail = "someone.else@example.invalid";
    const string Address = "203.0.113.7";
    const string OldToken = "tokenAAAAbbbbCCCCddddEEEEffffGGGGhhhhIIIIjjjj";
    const string OldToken2 = "tokenBBBBbbbbCCCCddddEEEEffffGGGGhhhhIIIIjjjj";
    const string StrangerToken = "otherAAAAbbbbCCCCddddEEEEffffGGGGhhhhIIIIjjj";
    const string ReplyId = "replyAAAAbbbbCCCCddddEEEEffffGGGGhhhhIIIIjjjj";

    static readonly DateTimeOffset Now = new(2026, 12, 8, 12, 0, 0, TimeSpan.Zero);

    readonly MemoryStore _store = new();
    readonly FakeGitHub _github = new();
    readonly CapturedLog _log = new();
    readonly Clock _clock = new(Now);
    readonly Mail _mail = new();
    readonly Attest _attest = new(true);
    RateLimiter? _limiter;

    RateLimiter Limiter => _limiter ??= new RateLimiter(_clock);

    /// With no hold unless a test asks for one: the hold itself is proved by the two tests that set it.
    RecoveryHandler Recovery(IRecoveryMail? mail = null, IAppAttest? attest = null, TimeSpan? hold = null) =>
        new(attest ?? _attest, Limiter, _store, _store, mail ?? _mail, new EmailKey(), _clock, _log) { StartHold = hold ?? TimeSpan.Zero };

    FeedbackHandler Feedback() => new(_attest, Limiter, _store, _github, new EmailKey(), _clock, _log);

    static FeedbackHandler.Caller From(string key = "key-1", string address = Address) => new(address, key, "assertion");

    static byte[] Body(object value) => JsonSerializer.SerializeToUtf8Bytes(value);
    static byte[] StartBody(string email = Email) => Body(new { email });
    static byte[] FinishBody(string code, string email = Email) => Body(new { email, code });
    static JsonElement Json(FeedbackHandler.Answer answer) => JsonDocument.Parse(answer.Body).RootElement;

    static string Hmac(string email) => FeedbackRequest.EmailHmac(EmailKey.Bytes, email);

    /// A report's record as a send stores it, for <paramref name="email"/>, held by <paramref name="token"/>.
    FeedbackRecord Report(int issue, string token, string email = Email, string claims = "")
    {
        var record = new FeedbackRecord
        {
            RowKey = FeedbackRequest.TokenHash(token), IssueNumber = issue, Reference = "TK-" + issue, EmailHmac = Hmac(email),
            Created = Now.AddDays(-issue), ReplyClaims = claims, ETag = new ETag("v" + issue),
        };
        _store.Rows[record.RowKey] = record;
        _github.Issues[issue] = new FakeGitHub.Issue { Title = "t", Body = "b", Labels = [] };
        return record;
    }

    async Task<string> StartAndReadCode(string email = Email, string key = "key-1")
    {
        var answer = await Recovery().StartAsync(StartBody(email), From(key), default);
        Assert.Equal(202, answer.Status);
        return _mail.Sent[^1].Code;
    }

    // Start.

    [Fact]
    public async Task AStartForAnAddressWithRequestsMailsACodeAndKeepsOnlyItsHmac()
    {
        Report(142, OldToken);

        var answer = await Recovery().StartAsync(StartBody(), From(), default);

        Assert.Equal(202, answer.Status);
        var (to, code) = Assert.Single(_mail.Sent);
        Assert.Equal(Email, to);
        Assert.Matches("^[0-9]{6}$", code);
        var stored = Assert.Single(_store.Codes);
        Assert.Equal(Hmac(Email), stored.Key);
        Assert.Equal(RecoveryHandler.CodeHash(EmailKey.Bytes, Hmac(Email), code), stored.Value.CodeHash);
        Assert.DoesNotContain(code, stored.Value.CodeHash);
        Assert.Equal(Now + TimeSpan.FromMinutes(10), stored.Value.Expires);
        Assert.Equal(0, stored.Value.Tries);
        // Signed over the route and the body, as every call is.
        var asked = Assert.Single(_attest.Asked);
        Assert.Equal("POST /feedback/recover/start", asked.Request);
        Assert.Equal(StartBody(), asked.Signed);
    }

    [Fact]
    public async Task AStartForAnAddressWithNoRequestsGetsTheSameAnswerAndSendsNothing()
    {
        Report(142, OldToken);
        var matched = await Recovery().StartAsync(StartBody(), From("key-1"), default);
        var unmatched = await Recovery().StartAsync(StartBody(OtherEmail), From("key-2"), default);

        Assert.Equal(matched.Status, unmatched.Status);
        Assert.Equal(matched.Body, unmatched.Body);
        Assert.Equal(matched.RetryAfter, unmatched.RetryAfter);
        Assert.Single(_mail.Sent);
        Assert.False(_store.Codes.ContainsKey(Hmac(OtherEmail)));
    }

    [Fact]
    public async Task TheAddressIsFoundWhateverItsCapitals()
    {
        Report(142, OldToken);
        await Recovery().StartAsync(StartBody("  person.name@EXAMPLE.invalid "), From(), default);
        Assert.Single(_mail.Sent);
    }

    [Fact]
    public async Task AMailThatFailsStillGetsTheSameAnswerAndNothingOfItIsLogged()
    {
        Report(142, OldToken);
        _mail.Fails = new InvalidOperationException("could not send to " + Email);

        var answer = await Recovery().StartAsync(StartBody(), From(), default);

        Assert.Equal(202, answer.Status);
        Assert.Equal(RecoveryHandler.Accepted.Body, answer.Body);
        Assert.Contains("could not be mailed: InvalidOperationException", _log.All);
        Assert.DoesNotContain("example.invalid", _log.All, StringComparison.OrdinalIgnoreCase);
    }

    // The time an answer takes (review finding R1-1).

    [Fact]
    public async Task AMatchIsAnsweredAtTheHoldWithoutWaitingForTheMail()
    {
        Report(142, OldToken);
        var mail = new HeldMail();
        var hold = TimeSpan.FromMilliseconds(300);
        var clock = System.Diagnostics.Stopwatch.StartNew();

        var start = Recovery(mail, hold: hold).StartAsync(StartBody(), From(), default);
        var answeredFirst = await Task.WhenAny(start, Task.Delay(TimeSpan.FromSeconds(10))) == start;

        Assert.True(answeredFirst, "the answer waited for a mail that had not gone");
        Assert.True(clock.Elapsed >= hold - TimeSpan.FromMilliseconds(20), "answered before the hold: " + clock.Elapsed);
        Assert.Equal(202, (await start).Status);
        Assert.Equal(RecoveryHandler.Accepted.Body, (await start).Body);
        Assert.Contains("still being stored or mailed", _log.All);
        // The code goes on being sent after the answer.
        Assert.Equal(Email, await mail.Asked.Task);
        mail.Release.SetResult();
        Assert.True(_store.Codes.ContainsKey(Hmac(Email)));
    }

    [Fact]
    public async Task AMissIsHeldAsLongAsAMatch()
    {
        Report(142, OldToken);
        var hold = TimeSpan.FromMilliseconds(300);
        var clock = System.Diagnostics.Stopwatch.StartNew();

        var answer = await Recovery(hold: hold).StartAsync(StartBody(OtherEmail), From(), default);

        Assert.True(clock.Elapsed >= hold - TimeSpan.FromMilliseconds(20), "a miss answered before the hold: " + clock.Elapsed);
        Assert.Equal(202, answer.Status);
        Assert.Empty(_mail.Sent);
        Assert.Equal(TimeSpan.FromSeconds(3), RecoveryHandler.DefaultStartHold);
        Assert.Equal(RecoveryHandler.DefaultStartHold,
            new RecoveryHandler(_attest, Limiter, _store, _store, _mail, new EmailKey(), _clock, _log).StartHold);
    }

    /// A mail sender that takes the message and does not return until released.
    sealed class HeldMail : IRecoveryMail
    {
        public TaskCompletionSource<string> Asked { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public TaskCompletionSource Release { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public bool Configured => true;
        public async Task SendCodeAsync(string to, string code, CancellationToken cancel)
        {
            Asked.TrySetResult(to);
            await Release.Task;
        }
    }

    [Fact]
    public async Task ANewStartReplacesTheCodeWaiting()
    {
        Report(142, OldToken);
        var first = await StartAndReadCode();
        var second = await StartAndReadCode(key: "key-2");

        if (first != second)
            Assert.Equal(403, (await Recovery().FinishAsync(FinishBody(first), From(), default)).Status);
        Assert.Equal(200, (await Recovery().FinishAsync(FinishBody(second), From(), default)).Status);
    }

    // No sender.

    [Fact]
    public async Task WithNoSenderBothEndpointsAnswer503AndNothingElseHappens()
    {
        Report(142, OldToken);
        var none = new NoRecoveryMail();

        var start = await Recovery(none).StartAsync(StartBody(), From(), default);
        var finish = await Recovery(none).FinishAsync(FinishBody("123456"), From(), default);

        foreach (var answer in new[] { start, finish })
        {
            Assert.Equal(503, answer.Status);
            Assert.Equal("recovery_unavailable", Json(answer).GetProperty("error").GetString());
        }
        Assert.Empty(_attest.Asked);
        Assert.Empty(_store.Codes);
        Assert.True(_store.Rows.ContainsKey(FeedbackRequest.TokenHash(OldToken)));
    }

    // Finish.

    [Fact]
    public async Task TheRightCodeGivesEveryRequestForTheAddressANewTokenAndTheOldOnesStopWorking()
    {
        Report(142, OldToken);
        Report(143, OldToken2);
        var stranger = Report(144, StrangerToken, email: OtherEmail);
        var code = await StartAndReadCode();

        var answer = await Recovery().FinishAsync(FinishBody(code), From(), default);

        Assert.Equal(200, answer.Status);
        var requests = Json(answer).GetProperty("requests").EnumerateArray().ToList();
        Assert.Equal(["TK-142", "TK-143"], requests.Select(r => r.GetProperty("reference").GetString()).Order());
        foreach (var request in requests)
        {
            var token = request.GetProperty("token").GetString()!;
            Assert.True(FeedbackRequest.ValidToken(token));
            var record = _store.Rows[FeedbackRequest.TokenHash(token)];
            Assert.Equal(request.GetProperty("reference").GetString(), record.Reference);
            Assert.Equal(record.Created, request.GetProperty("sent").GetDateTimeOffset());
            Assert.False(request.TryGetProperty("kind", out _), "no kind is stored, so none is answered");
        }
        Assert.False(_store.Rows.ContainsKey(FeedbackRequest.TokenHash(OldToken)));
        Assert.False(_store.Rows.ContainsKey(FeedbackRequest.TokenHash(OldToken2)));
        Assert.Same(stranger, _store.Rows[stranger.RowKey]);
        Assert.Empty(_store.Codes);

        // The old phone's token reads nothing now; the new one reads the thread.
        var old = await Feedback().ThreadsAsync(OldToken, From("key-9"), default);
        Assert.Empty(Json(old).GetProperty("threads").EnumerateArray());
        var fresh = await Feedback().ThreadsAsync(requests[0].GetProperty("token").GetString(), From("key-9"), default);
        Assert.Single(Json(fresh).GetProperty("threads").EnumerateArray());
    }

    [Fact]
    public async Task AUsedCodeCannotBeUsedAgain()
    {
        Report(142, OldToken);
        var code = await StartAndReadCode();
        Assert.Equal(200, (await Recovery().FinishAsync(FinishBody(code), From(), default)).Status);

        var again = await Recovery().FinishAsync(FinishBody(code), From(), default);
        Assert.Equal(403, again.Status);
        Assert.Equal("code_refused", Json(again).GetProperty("error").GetString());
    }

    [Fact]
    public async Task AWrongCodeCountsATryAndTheFifthWrongTryEndsTheCode()
    {
        Report(142, OldToken);
        var code = await StartAndReadCode();
        var wrong = code == "000000" ? "000001" : "000000";

        for (var i = 1; i <= 4; i++)
        {
            var answer = await Recovery().FinishAsync(FinishBody(wrong), From(), default);
            Assert.Equal(403, answer.Status);
            Assert.Equal(i, _store.Codes[Hmac(Email)].Tries);
        }
        Assert.Equal(403, (await Recovery().FinishAsync(FinishBody(wrong), From(), default)).Status);
        Assert.Empty(_store.Codes);

        // The right code no longer works: it is gone.
        Assert.Equal(403, (await Recovery().FinishAsync(FinishBody(code), From(), default)).Status);
        Assert.True(_store.Rows.ContainsKey(FeedbackRequest.TokenHash(OldToken)));
    }

    [Fact]
    public async Task TriesAtTheSameMomentEachCount()
    {
        Report(142, OldToken);
        var code = await StartAndReadCode();
        var wrong = code == "000000" ? "000001" : "000000";
        // Another try is counted between this one's read and its write.
        var once = true;
        _store.BeforeReplaceCode = () =>
        {
            if (!once) return;
            once = false;
            var held = _store.Codes[Hmac(Email)];
            held.Tries++;
            held.ETag = new ETag("other-try");
        };

        Assert.Equal(403, (await Recovery().FinishAsync(FinishBody(wrong), From(), default)).Status);
        Assert.Equal(2, _store.Codes[Hmac(Email)].Tries);
    }

    [Fact]
    public async Task ACodeExpiresAfterTenMinutes()
    {
        Report(142, OldToken);
        var code = await StartAndReadCode();
        _clock.Now = Now + TimeSpan.FromMinutes(10);

        var answer = await Recovery().FinishAsync(FinishBody(code), From(), default);

        Assert.Equal(403, answer.Status);
        Assert.Equal(RecoveryHandler.CodeRefused.Body, answer.Body);
        Assert.Empty(_store.Codes);
        Assert.True(_store.Rows.ContainsKey(FeedbackRequest.TokenHash(OldToken)));
    }

    [Fact]
    public async Task ACodeWorksJustBeforeItsTenMinutes()
    {
        Report(142, OldToken);
        var code = await StartAndReadCode();
        _clock.Now = Now + TimeSpan.FromMinutes(10) - TimeSpan.FromSeconds(1);
        Assert.Equal(200, (await Recovery().FinishAsync(FinishBody(code), From(), default)).Status);
    }

    [Fact]
    public async Task AnAddressWithNoCodeGetsTheSameAnswerAsAWrongCode()
    {
        Report(142, OldToken);
        var code = await StartAndReadCode();
        var wrong = code == "000000" ? "000001" : "000000";

        var refused = await Recovery().FinishAsync(FinishBody(wrong), From(), default);
        var none = await Recovery().FinishAsync(FinishBody("123456", OtherEmail), From(), default);

        Assert.Equal((refused.Status, refused.Body), (none.Status, none.Body));
    }

    [Fact]
    public async Task AHeldClaimOnAnAnswerIsKeptAndStillKeepsOutASecondTry()
    {
        var claims = JsonSerializer.Serialize(new[] { new ReplyClaimEntry(FeedbackRequest.TokenHash(ReplyId), "first-try", Now, false) });
        Report(142, OldToken, claims: claims);
        var code = await StartAndReadCode();

        var answer = await Recovery().FinishAsync(FinishBody(code), From(), default);
        var token = Json(answer).GetProperty("requests")[0].GetProperty("token").GetString()!;

        Assert.Equal(claims, _store.Rows[FeedbackRequest.TokenHash(token)].ReplyClaims);
        // The same answer tried with the new token while the first try still holds it is not posted.
        var reply = await Feedback().ReplyAsync("TK-142", Body(new { token, text = "Thanks", replyId = ReplyId }), From("key-9"), default);
        Assert.Equal(503, reply.Status);
        Assert.Empty(_github.Issues[142].Comments);
    }

    [Fact]
    public async Task ARecoveredRequestNoLongerNotifiesThePhoneThatTurnedPushOn()
    {
        // Review finding F7a R1-1: the old phone has lost the request and could not turn push off.
        var record = Report(142, OldToken);
        record.PushToken = new string('a', 64);
        record.PushEnvironment = PushRequest.Production;
        var code = await StartAndReadCode();

        var answer = await Recovery().FinishAsync(FinishBody(code), From(), default);
        var token = Json(answer).GetProperty("requests")[0].GetProperty("token").GetString()!;

        var moved = _store.Rows[FeedbackRequest.TokenHash(token)];
        Assert.Equal("", moved.PushToken);
        Assert.Equal("", moved.PushEnvironment);
        Assert.Equal("TK-142", moved.Reference);
        Assert.DoesNotContain(await _store.ByIssueAsync(142, default), r => r.PushToken.Length > 0);
    }

    [Fact]
    public async Task ARecordWrittenWhileItMovesIsMovedAsItNowStands()
    {
        Report(142, OldToken);
        var code = await StartAndReadCode();
        var claims = JsonSerializer.Serialize(new[] { new ReplyClaimEntry("claimed-meanwhile", "t", Now, false) });
        var once = true;
        _store.BeforeRotate = current =>
        {
            if (!once) return;
            once = false;
            var held = _store.Rows[current.RowKey];
            held.ReplyClaims = claims;
            held.ETag = new ETag("written-meanwhile");
        };

        var answer = await Recovery().FinishAsync(FinishBody(code), From(), default);

        var token = Json(answer).GetProperty("requests")[0].GetProperty("token").GetString()!;
        Assert.Equal(1, _store.RotateRefused);
        Assert.Equal(claims, _store.Rows[FeedbackRequest.TokenHash(token)].ReplyClaims);
        Assert.Single(_store.Rows);
    }

    [Fact]
    public async Task ARecordDeletedWhileItMovesIsLeftGoneAndNotAnswered()
    {
        Report(142, OldToken);
        Report(143, OldToken2);
        var code = await StartAndReadCode();
        _store.BeforeRotate = current => { if (current.IssueNumber == 142) _store.Rows.Remove(current.RowKey); };

        var answer = await Recovery().FinishAsync(FinishBody(code), From(), default);

        Assert.Equal(["TK-143"], Json(answer).GetProperty("requests").EnumerateArray().Select(r => r.GetProperty("reference").GetString()));
        Assert.DoesNotContain(_store.Rows.Values, r => r.IssueNumber == 142);
    }

    [Fact]
    public async Task AFailurePartWayKeepsTheCodeSoTheSameCodeCanBeTriedAgain()
    {
        Report(142, OldToken);
        var code = await StartAndReadCode();
        _store.RotateFails = new RequestFailedException(500, "table down");

        var failed = await Recovery().FinishAsync(FinishBody(code), From(), default);
        Assert.Equal(503, failed.Status);
        Assert.Single(_store.Codes);

        _store.RotateFails = null;
        var again = await Recovery().FinishAsync(FinishBody(code), From(), default);
        Assert.Equal(200, again.Status);
        Assert.Single(Json(again).GetProperty("requests").EnumerateArray());
        Assert.Empty(_store.Codes);
    }

    // Requests the service does not take.

    [Fact]
    public async Task ABadAddressOrCodeIsRefusedBeforeAnythingIsRead()
    {
        Report(142, OldToken);
        var start = await Recovery().StartAsync(StartBody("not an address"), From(), default);
        Assert.Equal((400, "bad_email"), (start.Status, Json(start).GetProperty("error").GetString()));
        foreach (var code in new[] { "12345", "1234567", "12345a", "１２３４５６" })
        {
            var finish = await Recovery().FinishAsync(FinishBody(code), From(), default);
            Assert.Equal((400, "bad_request"), (finish.Status, Json(finish).GetProperty("error").GetString()));
        }
        Assert.Empty(_mail.Sent);
    }

    [Fact]
    public async Task AnAppThatIsNotGenuineIsRefusedAndNothingIsSent()
    {
        Report(142, OldToken);
        var start = await Recovery(attest: new Attest(false)).StartAsync(StartBody(), From(), default);
        Assert.Equal(401, start.Status);
        Assert.Empty(_mail.Sent);
    }

    // Rate limits.

    [Fact]
    public async Task OneAddressIsSentAtMostThreeCodesInTenMinutesWhateverTheInstall()
    {
        Report(142, OldToken);
        for (var i = 0; i < RateLimiter.RecoverStartPerEmail; i++)
            Assert.Equal(202, (await Recovery().StartAsync(StartBody(), From("key-" + i, "198.51.100." + i), default)).Status);

        var refused = await Recovery().StartAsync(StartBody(), From("key-new", "198.51.100.99"), default);

        Assert.Equal(429, refused.Status);
        Assert.NotNull(refused.RetryAfter);
        Assert.Equal(RateLimiter.RecoverStartPerEmail, _mail.Sent.Count);
    }

    [Fact]
    public async Task OneInstallAsksForAtMostFiveCodesInTenMinutesWhateverTheAddress()
    {
        for (var i = 0; i < RateLimiter.RecoverStartPerKey; i++)
            Assert.Equal(202, (await Recovery().StartAsync(StartBody("person" + i + "@example.invalid"), From("key-1"), default)).Status);
        Assert.Equal(429, (await Recovery().StartAsync(StartBody("person9@example.invalid"), From("key-1"), default)).Status);
    }

    [Fact]
    public async Task OneAddressHasAtMostTenCodeTriesInTenMinutesWhateverTheInstall()
    {
        for (var i = 0; i < RateLimiter.RecoverFinishPerEmail; i++)
            Assert.Equal(403, (await Recovery().FinishAsync(FinishBody("123456"), From("key-" + i, "198.51.100." + i), default)).Status);
        Assert.Equal(429, (await Recovery().FinishAsync(FinishBody("123456"), From("key-new", "198.51.100.99"), default)).Status);
    }

    [Fact]
    public async Task TheWindowEndsAndTheAddressMayAskAgain()
    {
        Report(142, OldToken);
        for (var i = 0; i < RateLimiter.RecoverStartPerEmail; i++) await Recovery().StartAsync(StartBody(), From("key-" + i), default);
        _clock.Now = Now + TimeSpan.FromSeconds(RateLimiter.WindowSeconds);
        Assert.Equal(202, (await Recovery().StartAsync(StartBody(), From("key-new"), default)).Status);
    }

    // What is logged and stored.

    [Fact]
    public async Task NothingARequestCarriedIsLogged()
    {
        Report(142, OldToken);
        _store.RotateFails = new RequestFailedException(500, "failed for " + Email);
        var code = await StartAndReadCode();
        await Recovery().FinishAsync(FinishBody(code), From(), default);

        Assert.NotEmpty(_log.Lines);
        foreach (var secret in new[] { Email.ToLowerInvariant(), code, Hmac(Email), OldToken })
            Assert.DoesNotContain(secret, _log.All.ToLowerInvariant());
    }

    [Fact]
    public void ARecordMovedToANewTokenKeepsEveryField()
    {
        var record = new FeedbackRecord
        {
            RowKey = "old", IssueNumber = 7, Reference = "TK-7", EmailHmac = "h", Created = Now, MissingSince = Now.AddDays(-1), ReplyClaims = "[]",
            PushToken = "ab12", PushEnvironment = "sandbox",
            ETag = new ETag("e"), Timestamp = Now,
        };
        var moved = record.WithTokenHash("new");

        Assert.Equal("new", moved.RowKey);
        var skipped = new[] { nameof(FeedbackRecord.RowKey), nameof(FeedbackRecord.ETag), nameof(FeedbackRecord.Timestamp) };
        foreach (var property in typeof(FeedbackRecord).GetProperties().Where(p => p.CanWrite && !skipped.Contains(p.Name)))
        {
            // Every field is set on the record above, so a field left out of WithTokenHash shows here.
            if (property.Name != nameof(FeedbackRecord.PartitionKey)) Assert.NotEqual(property.GetValue(new FeedbackRecord()), property.GetValue(record));
            Assert.Equal(property.GetValue(record), property.GetValue(moved));
        }
    }

    [Fact]
    public void TheMailSaysTheCodeItsTenMinutesAndThatKainorNeverAsksAndNothingElse()
    {
        var body = RecoveryMailText.Body("482913");

        Assert.Equal("Your TenantKeep code", RecoveryMailText.Subject);
        Assert.Contains("482913", body);
        Assert.Contains("expires in 10 minutes", body);
        Assert.Contains("Kainor never asks for this code, by phone or by email reply.", body);
        Assert.DoesNotContain("TK-", body);
        Assert.DoesNotContain("<", body);
        Assert.DoesNotContain("—", body + RecoveryMailText.Subject);
        Assert.DoesNotContain("!", body);
    }

    [Fact]
    public void TheMailSettingsAreBothSetOrNeither()
    {
        var none = FeedbackOptions.Mail(null, " ");
        Assert.Null(none.Sender);
        Assert.Null(none.SecretUri);
        Assert.Equal(("codes@kainor.com", "https://v/secrets/m"), FeedbackOptions.Mail(" codes@kainor.com ", "https://v/secrets/m"));
        Assert.Throws<InvalidOperationException>(() => FeedbackOptions.Mail("codes@kainor.com", null));
        Assert.Throws<InvalidOperationException>(() => FeedbackOptions.Mail(null, "https://v/secrets/m"));
    }

    // Retention.

    [Fact]
    public async Task TheDailyRunDeletesExpiredCodesAndKeepsALiveOne()
    {
        _store.Codes["expired"] = new RecoveryCode { RowKey = "expired", CodeHash = "x", Expires = Now - TimeSpan.FromSeconds(1) };
        _store.Codes["live"] = new RecoveryCode { RowKey = "live", CodeHash = "y", Expires = Now + TimeSpan.FromMinutes(5) };

        var outcome = await new Retention(_store, _store, new MemoryAttestStore(), _github, _clock, _log).RunAsync(default);

        Assert.Equal(1, outcome.Codes);
        Assert.Equal(["live"], _store.Codes.Keys);
        Assert.Contains(_log.Lines, l => l.StartsWith("Retention reports=") && l.Contains("codes=1"));
    }

    // The table store.

    [Fact]
    public async Task TheTableStoreMovesARecordInOneTransactionOnlyIfUnchanged()
    {
        var table = new RecoveryTable();
        var store = new TableFeedbackStore(table);
        await store.AddAsync(new FeedbackRecord { RowKey = "old", IssueNumber = 1, Reference = "TK-1", EmailHmac = "h", ReplyClaims = "c" }, default);
        await store.AddAsync(new FeedbackRecord { RowKey = "other", IssueNumber = 2, Reference = "TK-2", EmailHmac = "g" }, default);

        var listed = Assert.Single(await store.ByEmailAsync("h", default));
        table.Touch("report:old");
        Assert.False(await store.RotateAsync(listed, listed.WithTokenHash("new"), default), "written since it was listed");
        Assert.Equal(["report:old", "report:other"], table.Rows.Keys.Order(StringComparer.Ordinal));

        var again = Assert.Single(await store.ByEmailAsync("h", default));
        Assert.True(await store.RotateAsync(again, again.WithTokenHash("new"), default));
        Assert.Equal(["report:new", "report:other"], table.Rows.Keys.Order(StringComparer.Ordinal));
        Assert.Equal("c", ((FeedbackRecord)table.Rows["report:new"].Entity).ReplyClaims);
        Assert.False(await store.RotateAsync(again, again.WithTokenHash("newer"), default), "no longer there");
    }

    [Fact]
    public async Task TheTableStoreKeepsCodesInTheirOwnPartitionAndWritesThemOnlyIfUnchanged()
    {
        var table = new RecoveryTable();
        var store = new TableFeedbackStore(table);
        await store.SaveCodeAsync(new RecoveryCode { RowKey = "h", CodeHash = "x", Expires = Now }, default);
        await store.SaveCodeAsync(new RecoveryCode { RowKey = "h", CodeHash = "y", Expires = Now }, default);
        Assert.Equal(["recovery:h"], table.Rows.Keys);
        Assert.Empty(await store.AllAsync(default));

        var read = (await store.FindCodeAsync("h", default))!;
        Assert.Equal("y", read.CodeHash);
        read.Tries = 1;
        Assert.True(await store.ReplaceCodeAsync(read, default));
        var stale = (await store.FindCodeAsync("h", default))!;
        read.Tries = 2;
        Assert.True(await store.ReplaceCodeAsync(read, default), "the write before gave it the new ETag");
        stale.Tries = 9;
        Assert.False(await store.ReplaceCodeAsync(stale, default));

        await store.DeleteCodeAsync(stale, default);
        Assert.Single(table.Rows);
        await store.DeleteCodeAsync(read, default);
        Assert.Empty(table.Rows);
        Assert.Null(await store.FindCodeAsync("h", default));
    }

    [Fact]
    public async Task TheTableStoreDeletesOnlyExpiredCodes()
    {
        var table = new RecoveryTable();
        var store = new TableFeedbackStore(table);
        await store.AddAsync(new FeedbackRecord { RowKey = "r", IssueNumber = 1 }, default);
        await store.SaveCodeAsync(new RecoveryCode { RowKey = "old", Expires = Now - TimeSpan.FromMinutes(1) }, default);
        await store.SaveCodeAsync(new RecoveryCode { RowKey = "new", Expires = Now + TimeSpan.FromMinutes(1) }, default);

        Assert.Equal(1, await store.DeleteExpiredCodesAsync(Now, default));
        Assert.Equal(["recovery:new", "report:r"], table.Rows.Keys.Order(StringComparer.Ordinal));
    }

    sealed class Answer(int status, ETag? etag = null) : Response
    {
        public override int Status => status;
        public override string ReasonPhrase => "";
        public override Stream? ContentStream { get; set; }
        public override string ClientRequestId { get; set; } = "";
        public override void Dispose() { }
        protected override bool ContainsHeader(string name) => name == "ETag" && etag is not null;
        protected override IEnumerable<Azure.Core.HttpHeader> EnumerateHeaders() => etag is { } e ? [new Azure.Core.HttpHeader("ETag", e.ToString())] : [];
        protected override bool TryGetHeader(string name, out string? value)
        {
            value = name == "ETag" ? etag?.ToString() : null;
            return value is not null;
        }
        protected override bool TryGetHeaderValues(string name, out IEnumerable<string>? values)
        {
            values = TryGetHeader(name, out var value) ? [value!] : null;
            return values is not null;
        }
    }

    sealed class Missing<T> : NullableResponse<T>
    {
        public override bool HasValue => false;
        public override T? Value => default;
        public override Response GetRawResponse() => new Answer(404);
    }

    /// <summary>
    /// A table with ETags, filtered queries and transactions within a partition, answering 404,
    /// 409 and 412 as Azure Tables does. A failed transaction changes nothing.
    /// </summary>
    internal sealed class RecoveryTable : TableClient
    {
        public Dictionary<string, (ITableEntity Entity, ETag ETag)> Rows { get; } = [];
        int _version;

        static string Id(string partition, string row) => partition + ":" + row;
        // Quoted, as Azure writes an ETag header.
        ETag Next() => new("W/\"" + (++_version) + "\"");

        public void Touch(string id) => Rows[id] = (Rows[id].Entity, Next());

        public override Task<Response<Azure.Data.Tables.Models.TableItem>> CreateIfNotExistsAsync(CancellationToken cancellationToken = default) =>
            Task.FromResult(Response.FromValue<Azure.Data.Tables.Models.TableItem>(null!, new Answer(204)));

        public override Task<Response> AddEntityAsync<T>(T entity, CancellationToken cancellationToken = default)
        {
            if (Rows.ContainsKey(Id(entity.PartitionKey, entity.RowKey))) throw new RequestFailedException(409, "There already.");
            Rows[Id(entity.PartitionKey, entity.RowKey)] = (entity, Next());
            return Task.FromResult<Response>(new Answer(204));
        }

        public override Task<Response> UpsertEntityAsync<T>(T entity, TableUpdateMode mode = TableUpdateMode.Merge, CancellationToken cancellationToken = default)
        {
            Rows[Id(entity.PartitionKey, entity.RowKey)] = (entity, Next());
            return Task.FromResult<Response>(new Answer(204));
        }

        public override Task<Response> UpdateEntityAsync<T>(T entity, ETag ifMatch, TableUpdateMode mode = TableUpdateMode.Merge, CancellationToken cancellationToken = default)
        {
            var id = Id(entity.PartitionKey, entity.RowKey);
            if (!Rows.TryGetValue(id, out var held)) throw new RequestFailedException(404, "Not there.");
            if (ifMatch != ETag.All && ifMatch != held.ETag) throw new RequestFailedException(412, "Changed.");
            var etag = Next();
            Rows[id] = (Clone(entity), etag);
            return Task.FromResult<Response>(new Answer(204, etag));
        }

        public override Task<NullableResponse<T>> GetEntityIfExistsAsync<T>(string partitionKey, string rowKey, IEnumerable<string>? select = null, CancellationToken cancellationToken = default)
        {
            if (Rows.TryGetValue(Id(partitionKey, rowKey), out var held) && held.Entity is T)
            {
                var copy = (T)(object)Clone(held.Entity);
                copy.ETag = held.ETag;
                return Task.FromResult((NullableResponse<T>)Response.FromValue(copy, new Answer(200)));
            }
            return Task.FromResult<NullableResponse<T>>(new Missing<T>());
        }

        public override AsyncPageable<T> QueryAsync<T>(Expression<Func<T, bool>> filter, int? maxPerPage = null, IEnumerable<string>? select = null, CancellationToken cancellationToken = default)
        {
            var matches = filter.Compile();
            var found = Rows.Values
                .Select(r =>
                {
                    var read = r.Entity is T t ? (T)(object)Clone(t) : Activator.CreateInstance<T>();
                    read.PartitionKey = r.Entity.PartitionKey;
                    read.RowKey = r.Entity.RowKey;
                    read.ETag = r.ETag;
                    return read;
                })
                .Where(matches)
                .ToList();
            return AsyncPageable<T>.FromPages([Page<T>.FromValues(found, null, new Answer(200))]);
        }

        public override Task<Response> DeleteEntityAsync(string partitionKey, string rowKey, ETag ifMatch = default, CancellationToken cancellationToken = default)
        {
            var id = Id(partitionKey, rowKey);
            if (!Rows.TryGetValue(id, out var held)) throw new RequestFailedException(404, "Not there.");
            if (ifMatch != default && ifMatch != ETag.All && ifMatch != held.ETag) throw new RequestFailedException(412, "Changed.");
            Rows.Remove(id);
            return Task.FromResult<Response>(new Answer(204));
        }

        public override Task<Response<IReadOnlyList<Response>>> SubmitTransactionAsync(IEnumerable<TableTransactionAction> transactionActions, CancellationToken cancellationToken = default)
        {
            var actions = transactionActions.ToList();
            if (actions.Select(a => a.Entity.PartitionKey).Distinct().Count() != 1) throw new RequestFailedException(400, "One partition only.");
            // Checked first, applied only when every step can be: all or nothing.
            foreach (var action in actions)
            {
                var id = Id(action.Entity.PartitionKey, action.Entity.RowKey);
                switch (action.ActionType)
                {
                    case TableTransactionActionType.Delete:
                        if (!Rows.TryGetValue(id, out var held)) throw new RequestFailedException(404, "Not there.");
                        if (action.ETag != ETag.All && action.ETag != held.ETag) throw new RequestFailedException(412, "Changed.");
                        break;
                    case TableTransactionActionType.Add:
                        if (Rows.ContainsKey(id)) throw new RequestFailedException(409, "There already.");
                        break;
                    default:
                        throw new NotSupportedException();
                }
            }
            foreach (var action in actions)
            {
                var id = Id(action.Entity.PartitionKey, action.Entity.RowKey);
                if (action.ActionType == TableTransactionActionType.Delete) Rows.Remove(id);
                else Rows[id] = (action.Entity, Next());
            }
            return Task.FromResult(Response.FromValue<IReadOnlyList<Response>>([.. actions.Select(_ => (Response)new Answer(204))], new Answer(202)));
        }

        static ITableEntity Clone(ITableEntity entity) => entity switch
        {
            FeedbackRecord r => r.WithTokenHash(r.RowKey),
            RecoveryCode c => new RecoveryCode { RowKey = c.RowKey, CodeHash = c.CodeHash, Expires = c.Expires, Tries = c.Tries },
            _ => entity,
        };
    }
}
