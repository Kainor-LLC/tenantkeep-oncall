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

    /// With no hold unless a test asks for one: the holds themselves are proved by the tests that set them.
    RecoveryHandler Recovery(IRecoveryMail? mail = null, IAppAttest? attest = null, TimeSpan? hold = null, TimeSpan? finishHold = null) =>
        new(attest ?? _attest, Limiter, _store, _store, mail ?? _mail, new EmailKey(), _clock, _log)
        {
            StartHold = hold ?? TimeSpan.Zero, FinishHold = finishHold ?? TimeSpan.Zero,
        };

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
        Assert.Equal(1, stored.Value.Started);
        Assert.Equal(new DateTimeOffset(2026, 12, 8, 0, 0, 0, TimeSpan.Zero), stored.Value.Day);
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
    public async Task AMailStillGoingAtTheHoldIsSaidNotToBeLoggedBeforeTheAnswerAndItsFailureComesAfter()
    {
        // Loop FS4c: the host drops a line written after the run has ended, so a failure after
        // the answer is lost. The answer still does not wait for it (a match would then answer
        // later than a miss), and the last line written before it says the outcome is not logged.
        Report(142, OldToken);
        var mail = new HeldMail();

        var start = Recovery(mail, hold: TimeSpan.FromMilliseconds(300)).StartAsync(StartBody(), From(), default);
        Assert.Equal(Email, await mail.Asked.Task);
        var answeredFirst = await Task.WhenAny(start, Task.Delay(TimeSpan.FromSeconds(10))) == start;

        Assert.True(answeredFirst, "the answer waited for a mail that had not gone");
        Assert.Equal(RecoveryHandler.Accepted.Body, (await start).Body);
        var beforeTheAnswer = _log.All;
        Assert.Contains(RecoveryHandler.StillSending, beforeTheAnswer);
        Assert.Contains("whether it was stored and mailed is not logged", beforeTheAnswer);
        Assert.DoesNotContain("could not be mailed", beforeTheAnswer);

        mail.Release.SetException(new InvalidOperationException("could not send to " + Email));
        for (var waited = 0; waited < 100 && !_log.All.Contains("could not be mailed"); waited++) await Task.Delay(50);
        Assert.Contains("could not be mailed: InvalidOperationException", _log.All);
        Assert.DoesNotContain("example.invalid", _log.All, StringComparison.OrdinalIgnoreCase);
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
        // The code is taken off the address's row; the row stays for the day's counts.
        Assert.Equal("", Assert.Single(_store.Codes).Value.CodeHash);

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
        Assert.Equal("", _store.Codes[Hmac(Email)].CodeHash);
        Assert.Equal(5, _store.Codes[Hmac(Email)].Wrong);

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
        // Nothing is written for an expired code; Retention deletes the row once its day is over.
        Assert.Equal(0, _store.Codes[Hmac(Email)].Tries);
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
        Assert.Equal("", _store.Codes[Hmac(Email)].CodeHash);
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

    // The daily ceiling (F5b, review note R1-2): per address, per UTC day, 5 codes and 15 wrong tries.

    static readonly DateTimeOffset Today = new(2026, 12, 8, 0, 0, 0, TimeSpan.Zero);

    /// The address's row as a test sets it: a code for <paramref name="code"/> waiting until <paramref name="expires"/>.
    RecoveryCode Row(DateTimeOffset day, int started = 0, int wrong = 0, string? code = null, DateTimeOffset? expires = null)
    {
        var row = new RecoveryCode
        {
            RowKey = Hmac(Email), Day = day, Started = started, Wrong = wrong,
            CodeHash = code is null ? "" : RecoveryHandler.CodeHash(EmailKey.Bytes, Hmac(Email), code), Expires = expires ?? Now - TimeSpan.FromMinutes(1),
            ETag = new ETag("set-by-test"),
        };
        _store.Codes[row.RowKey] = row;
        return row;
    }

    [Fact]
    public async Task ADayAllowsFiveCodesAndASixthStartSendsNothingWithTheSameAnswerAtTheSameTime()
    {
        Report(142, OldToken);
        for (var i = 0; i < RecoveryHandler.MaxStartsPerDay; i++)
        {
            // Ten minutes apart, so the ten-minute limits are not what stops the sixth.
            _clock.Now = Now + TimeSpan.FromMinutes(10 * i);
            await StartAndReadCode(key: "key-" + i);
        }
        Assert.Equal(5, _mail.Sent.Count);
        var fifth = _store.Codes[Hmac(Email)].CodeHash;
        _clock.Now = Now + TimeSpan.FromMinutes(50);
        var hold = TimeSpan.FromMilliseconds(300);
        var clock = System.Diagnostics.Stopwatch.StartNew();

        var sixth = await Recovery(hold: hold).StartAsync(StartBody(), From("key-6"), default);

        Assert.True(clock.Elapsed >= hold - TimeSpan.FromMilliseconds(20), "answered before the hold: " + clock.Elapsed);
        Assert.Equal((202, RecoveryHandler.Accepted.Body), (sixth.Status, sixth.Body));
        Assert.Equal(5, _mail.Sent.Count);
        var row = _store.Codes[Hmac(Email)];
        Assert.Equal((5, fifth), (row.Started, row.CodeHash));
        Assert.Contains("over its ceiling for the day", _log.All);
        Assert.Equal(5, RecoveryHandler.MaxStartsPerDay);
    }

    [Fact]
    public async Task TheDaysCodesStartAgainAtMidnightUtc()
    {
        Report(142, OldToken);
        Row(Today, started: 5);

        _clock.Now = Today.AddDays(1) - TimeSpan.FromSeconds(1);
        await Recovery().StartAsync(StartBody(), From("key-1"), default);
        Assert.Empty(_mail.Sent);

        _clock.Now = Today.AddDays(1);
        await Recovery().StartAsync(StartBody(), From("key-2"), default);
        Assert.Single(_mail.Sent);
        var row = _store.Codes[Hmac(Email)];
        Assert.Equal((Today.AddDays(1), 1, 0), (row.Day, row.Started, row.Wrong));
    }

    [Fact]
    public async Task StartsAtTheSameMomentEachCount()
    {
        Report(142, OldToken);
        Row(Today, started: 4);
        // Another start is counted between this one's read and its write.
        var once = true;
        _store.BeforeReplaceCode = () =>
        {
            if (!once) return;
            once = false;
            var held = _store.Codes[Hmac(Email)];
            held.Started++;
            held.ETag = new ETag("other-start");
        };

        await Recovery().StartAsync(StartBody(), From(), default);

        Assert.Empty(_mail.Sent);
        Assert.Equal(5, _store.Codes[Hmac(Email)].Started);
    }

    [Fact]
    public async Task FifteenWrongTriesInADayRefuseEvenTheRightCodeAsAWrongOneIsRefused()
    {
        Report(142, OldToken);
        var tries = 0;
        async Task<FeedbackHandler.Answer> Try(string code) =>
            await Recovery().FinishAsync(FinishBody(code), From("key-f" + tries++, "198.51.100." + tries), default);
        static string WrongFor(string code) => code == "000000" ? "000001" : "000000";

        // Three codes, twenty minutes apart: five wrong tries end each of the first two, four the third.
        foreach (var (round, wrongTries) in new[] { (0, 5), (1, 5), (2, 4) })
        {
            _clock.Now = Now + TimeSpan.FromMinutes(20 * round);
            var code = await StartAndReadCode(key: "key-s" + round);
            for (var i = 0; i < wrongTries; i++) Assert.Equal(403, (await Try(WrongFor(code))).Status);
        }
        Assert.Equal(14, _store.Codes[Hmac(Email)].Wrong);

        // A fourth code is still sent; its first wrong try is the fifteenth of the day and ends it.
        _clock.Now = Now + TimeSpan.FromMinutes(60);
        var fourth = await StartAndReadCode(key: "key-s3");
        Assert.Equal(403, (await Try(WrongFor(fourth))).Status);
        Assert.Equal((15, ""), (_store.Codes[Hmac(Email)].Wrong, _store.Codes[Hmac(Email)].CodeHash));

        // The right code now gets the wrong code's answer, and a start mails nothing.
        var right = await Try(fourth);
        Assert.Equal((403, RecoveryHandler.CodeRefused.Body), (right.Status, right.Body));
        await Recovery().StartAsync(StartBody(), From("key-s4"), default);
        Assert.Equal(4, _mail.Sent.Count);
        Assert.True(_store.Rows.ContainsKey(FeedbackRequest.TokenHash(OldToken)));
        Assert.Equal(15, RecoveryHandler.MaxWrongPerDay);

        // The next UTC day, the address may start and finish again.
        _clock.Now = Today.AddDays(1);
        var next = await StartAndReadCode(key: "key-s5");
        Assert.Equal(200, (await Try(next)).Status);
    }

    [Fact]
    public async Task TheDaysWrongTriesHoldUntilMidnightUtcAndARightTryIsNotCounted()
    {
        Report(142, OldToken);
        Row(Today, started: 1, wrong: 15, code: "123456", expires: Today.AddDays(1) + TimeSpan.FromMinutes(5));

        _clock.Now = Today.AddDays(1) - TimeSpan.FromSeconds(1);
        Assert.Equal(403, (await Recovery().FinishAsync(FinishBody("123456"), From("key-1"), default)).Status);
        Assert.Equal(15, _store.Codes[Hmac(Email)].Wrong);

        _clock.Now = Today.AddDays(1);
        Assert.Equal(200, (await Recovery().FinishAsync(FinishBody("123456"), From("key-2"), default)).Status);
        var row = _store.Codes[Hmac(Email)];
        Assert.Equal((Today.AddDays(1), 0, 0, ""), (row.Day, row.Wrong, row.Tries, row.CodeHash));
    }

    [Fact]
    public async Task ARightCodeAfterFourteenWrongTriesStillWorks()
    {
        Report(142, OldToken);
        Row(Today, started: 3, wrong: 14, code: "123456", expires: Now + TimeSpan.FromMinutes(5));

        Assert.Equal(200, (await Recovery().FinishAsync(FinishBody("123456"), From(), default)).Status);
        Assert.Equal(14, _store.Codes[Hmac(Email)].Wrong);
    }

    [Fact]
    public async Task TheDailyRunKeepsAnAddressRowUntilItsCodeHasExpiredAndItsDayIsOver()
    {
        _store.Codes["used-today"] = new RecoveryCode { RowKey = "used-today", Day = Today, Started = 2, Expires = Today + TimeSpan.FromHours(12) };
        _store.Codes["yesterday"] = new RecoveryCode { RowKey = "yesterday", Day = Today.AddDays(-1), Started = 5, Expires = Today - TimeSpan.FromMinutes(1) };
        _store.Codes["late"] = new RecoveryCode { RowKey = "late", Day = Today.AddDays(-1), CodeHash = "x", Expires = Today + TimeSpan.FromMinutes(5) };
        Retention Run() => new(_store, _store, new MemoryAttestStore(), _github, _clock, _log);

        _clock.Now = Today + TimeSpan.FromMinutes(1);
        Assert.Equal(1, (await Run().RunAsync(default)).Codes);
        Assert.Equal(["late", "used-today"], _store.Codes.Keys.Order(StringComparer.Ordinal));

        _clock.Now = Today.AddDays(1) - TimeSpan.FromSeconds(1);
        Assert.Equal(1, (await Run().RunAsync(default)).Codes);
        Assert.Equal(["used-today"], _store.Codes.Keys);

        _clock.Now = Today.AddDays(1);
        Assert.Equal(1, (await Run().RunAsync(default)).Codes);
        Assert.Empty(_store.Codes);
    }

    // Two right finishes at the same moment (review note R1-3).

    [Fact]
    public async Task TwoRightFinishesAtTheSameMomentMoveTheTokensOnce()
    {
        Report(142, OldToken);
        var code = await StartAndReadCode();
        // The second finish runs whole after the first has checked the code and before it moves the record.
        FeedbackHandler.Answer? second = null;
        var once = true;
        _store.BeforeRotate = _ =>
        {
            if (!once) return;
            once = false;
            second = Recovery().FinishAsync(FinishBody(code), From("key-2"), default).GetAwaiter().GetResult();
        };

        var first = await Recovery().FinishAsync(FinishBody(code), From(), default);

        Assert.Equal(200, first.Status);
        var token = Assert.Single(Json(first).GetProperty("requests").EnumerateArray()).GetProperty("token").GetString()!;
        Assert.NotNull(second);
        Assert.Equal((403, RecoveryHandler.CodeRefused.Body), (second.Status, second.Body));
        Assert.Equal(FeedbackRequest.TokenHash(token), Assert.Single(_store.Rows).Key);
        Assert.Equal(0, _store.RotateRefused);
    }

    /// <summary>
    /// The recovery rows, holding each read of the address's row until two finishes have read
    /// it, so both read it before either writes; one at a time otherwise, as the stand-in is not
    /// made for two callers at once.
    /// </summary>
    sealed class BothReadFirst(MemoryStore inner) : IRecoveryStore
    {
        readonly TaskCompletionSource _both = new(TaskCreationOptions.RunContinuationsAsynchronously);
        readonly SemaphoreSlim _one = new(1, 1);
        int _reads;

        async Task<T> One<T>(Func<Task<T>> step)
        {
            await _one.WaitAsync();
            try { return await step(); }
            finally { _one.Release(); }
        }

        public async Task<RecoveryCode?> FindCodeAsync(string emailHmac, CancellationToken cancel)
        {
            var row = await One(() => inner.FindCodeAsync(emailHmac, cancel));
            if (Interlocked.Increment(ref _reads) >= 2) _both.TrySetResult();
            await _both.Task.WaitAsync(TimeSpan.FromSeconds(10));
            return row;
        }

        public Task<IReadOnlyList<FeedbackRecord>> ByEmailAsync(string emailHmac, CancellationToken cancel) => One(() => inner.ByEmailAsync(emailHmac, cancel));
        public Task<bool> RotateAsync(FeedbackRecord current, FeedbackRecord replacement, CancellationToken cancel) => One(() => inner.RotateAsync(current, replacement, cancel));
        public Task<bool> AddCodeAsync(RecoveryCode code, CancellationToken cancel) => One(() => inner.AddCodeAsync(code, cancel));
        public Task<bool> ReplaceCodeAsync(RecoveryCode code, CancellationToken cancel) => One(() => inner.ReplaceCodeAsync(code, cancel));
    }

    [Fact]
    public async Task TwoRightFinishesThatBothReadTheRowBeforeEitherWritesMoveTheTokensOnce()
    {
        // Loop F7c, review note F5b R1-4.
        Report(142, OldToken);
        var code = await StartAndReadCode();
        var rows = new BothReadFirst(_store);
        RecoveryHandler Finisher() => new(_attest, Limiter, _store, rows, _mail, new EmailKey(), _clock, _log) { StartHold = TimeSpan.Zero, FinishHold = TimeSpan.Zero };

        var answers = await Task.WhenAll(
            Task.Run(() => Finisher().FinishAsync(FinishBody(code), From("key-1"), default)),
            Task.Run(() => Finisher().FinishAsync(FinishBody(code), From("key-2"), default))).WaitAsync(TimeSpan.FromSeconds(20));

        var moved = Assert.Single(answers, a => a.Status == 200);
        var refused = Assert.Single(answers, a => a.Status != 200);
        Assert.Equal((403, RecoveryHandler.CodeRefused.Body), (refused.Status, refused.Body));
        var token = Assert.Single(Json(moved).GetProperty("requests").EnumerateArray()).GetProperty("token").GetString()!;
        Assert.Equal(FeedbackRequest.TokenHash(token), Assert.Single(_store.Rows).Key);
        Assert.Equal("", _store.Codes[Hmac(Email)].CodeHash);
    }

    // A right code that cannot be put back (loop F7c, review note F5b R1-3).

    [Fact]
    public async Task ARightCodeThatCannotBePutBackIsLostAndSaidSoByKindAndANewCodeStillWorks()
    {
        Report(142, OldToken);
        var code = await StartAndReadCode();
        // The moves fail, and so does the write that would put the code back.
        _store.BeforeRotate = _ =>
        {
            _store.BeforeReplaceCode = () => throw new RequestFailedException(500, "table down for " + Email);
            throw new RequestFailedException(500, "table down for " + Email);
        };

        var failed = await Recovery().FinishAsync(FinishBody(code), From(), default);

        Assert.Equal(503, failed.Status);
        Assert.Contains("not put back, so it is lost: RequestFailedException", _log.All);
        Assert.DoesNotContain("example.invalid", _log.All, StringComparison.OrdinalIgnoreCase);
        Assert.Equal("", _store.Codes[Hmac(Email)].CodeHash);

        _store.BeforeRotate = null;
        _store.BeforeReplaceCode = null;
        var again = await Recovery().FinishAsync(FinishBody(code), From(), default);
        Assert.Equal((403, RecoveryHandler.CodeRefused.Body), (again.Status, again.Body));
        var fresh = await StartAndReadCode(key: "key-2");
        var recovered = await Recovery().FinishAsync(FinishBody(fresh), From("key-2"), default);
        Assert.Equal(200, recovered.Status);
        Assert.Single(Json(recovered).GetProperty("requests").EnumerateArray());
    }

    // A code whose mail failed (loop F7c, review note F5b R1-2).

    [Fact]
    public async Task ACodeWhoseMailFailedIsGivenBackSoAFailingMailServiceCannotUseUpTheDay()
    {
        Report(142, OldToken);
        _mail.Fails = new InvalidOperationException("mail service down");
        for (var i = 0; i < RecoveryHandler.MaxStartsPerDay + 2; i++)
        {
            // Ten minutes apart, so the ten-minute limits are not what stops a start.
            _clock.Now = Now + TimeSpan.FromMinutes(10 * i);
            Assert.Equal(202, (await Recovery().StartAsync(StartBody(), From("key-" + i), default)).Status);
            Assert.Equal(0, _store.Codes[Hmac(Email)].Started);
        }

        _mail.Fails = null;
        _clock.Now = Now + TimeSpan.FromMinutes(70);
        await Recovery().StartAsync(StartBody(), From("key-mailed"), default);

        var (_, code) = Assert.Single(_mail.Sent);
        var row = _store.Codes[Hmac(Email)];
        Assert.Equal(1, row.Started);
        Assert.Equal(RecoveryHandler.CodeHash(EmailKey.Bytes, Hmac(Email), code), row.CodeHash);
        Assert.DoesNotContain(_log.Lines, l => l.Contains("over its ceiling"));
    }

    [Fact]
    public async Task AFailedMailGivesBackOnlyItsOwnCode()
    {
        Report(142, OldToken);
        Row(Today, started: 2);
        // Another start writes its own code on the row while this one's mail is failing.
        var once = true;
        var mail = new FailingAfter(() =>
        {
            if (!once) return;
            once = false;
            var held = _store.Codes[Hmac(Email)];
            held.Started++;
            held.CodeHash = "another start's code";
            held.ETag = new ETag("other-start");
        });

        await Recovery(mail).StartAsync(StartBody(), From(), default);

        var row = _store.Codes[Hmac(Email)];
        Assert.Equal((4, "another start's code"), (row.Started, row.CodeHash));
    }

    /// A mail sender that runs the test's step, then fails, as a mail service that is down would.
    sealed class FailingAfter(Action meanwhile) : IRecoveryMail
    {
        public bool Configured => true;
        public Task SendCodeAsync(string to, string code, CancellationToken cancel)
        {
            meanwhile();
            throw new InvalidOperationException("mail service down");
        }
    }

    // The time a refused finish takes (review note R2-1).

    [Fact]
    public async Task AWrongCodeIsAnsweredAtTheHoldWhetherOrNotACodeIsWaiting()
    {
        Report(142, OldToken);
        var code = await StartAndReadCode();
        var wrong = code == "000000" ? "000001" : "000000";
        var hold = TimeSpan.FromMilliseconds(300);
        // Counting the try is a table write, which a try at no code does not make.
        _store.BeforeReplaceCode = () => Thread.Sleep(100);

        var clock = System.Diagnostics.Stopwatch.StartNew();
        var waiting = await Recovery(finishHold: hold).FinishAsync(FinishBody(wrong), From("key-1"), default);
        var waitingTook = clock.Elapsed;
        _store.BeforeReplaceCode = null;
        clock.Restart();
        var none = await Recovery(finishHold: hold).FinishAsync(FinishBody("123456", OtherEmail), From("key-2"), default);
        var noneTook = clock.Elapsed;

        Assert.Equal((waiting.Status, waiting.Body), (none.Status, none.Body));
        Assert.Equal(1, _store.Codes[Hmac(Email)].Tries);
        Assert.True(waitingTook >= hold - TimeSpan.FromMilliseconds(20), "a wrong try at a waiting code answered before the hold: " + waitingTook);
        Assert.True(noneTook >= hold - TimeSpan.FromMilliseconds(20), "a try at no code answered before the hold: " + noneTook);
        Assert.Equal(TimeSpan.FromSeconds(1), RecoveryHandler.DefaultFinishHold);
        Assert.Equal(RecoveryHandler.DefaultFinishHold,
            new RecoveryHandler(_attest, Limiter, _store, _store, _mail, new EmailKey(), _clock, _log).FinishHold);
    }

    [Fact]
    public async Task ARightCodeIsNotHeld()
    {
        Report(142, OldToken);
        var code = await StartAndReadCode();
        var clock = System.Diagnostics.Stopwatch.StartNew();

        var answer = await Recovery(finishHold: TimeSpan.FromSeconds(30)).FinishAsync(FinishBody(code), From(), default);

        Assert.Equal(200, answer.Status);
        Assert.True(clock.Elapsed < TimeSpan.FromSeconds(10), "a right code waited for the hold: " + clock.Elapsed);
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
        Assert.Equal(
            ["report:old", "report:other", "report:~email-g-other", "report:~email-h-old", "report:~issue-0000000001-old", "report:~issue-0000000002-other"],
            table.Rows.Keys.Order(StringComparer.Ordinal));

        var again = Assert.Single(await store.ByEmailAsync("h", default));
        Assert.True(await store.RotateAsync(again, again.WithTokenHash("new"), default));
        // The record's lookup rows moved with it, in the same transaction (loop F7c).
        Assert.Equal(
            ["report:new", "report:other", "report:~email-g-other", "report:~email-h-new", "report:~issue-0000000001-new", "report:~issue-0000000002-other"],
            table.Rows.Keys.Order(StringComparer.Ordinal));
        Assert.Equal("new", Assert.Single(await store.ByEmailAsync("h", default)).RowKey);
        Assert.Equal("new", Assert.Single(await store.ByIssueAsync(1, default)).RowKey);
        Assert.Equal("c", ((FeedbackRecord)table.Rows["report:new"].Entity).ReplyClaims);
        Assert.False(await store.RotateAsync(again, again.WithTokenHash("newer"), default), "no longer there");
    }

    [Fact]
    public async Task TheTableStoreFindsByIssueAndByEmailWithOneKeyRangeQueryAndOneReadPerRecordFound()
    {
        // Loop F7c, review notes F7a R1-7 and F5 R1-6: never a read of every record.
        var table = new RecoveryTable();
        var store = new TableFeedbackStore(table);
        for (var i = 1; i <= 40; i++)
            await store.AddAsync(new FeedbackRecord { RowKey = "r" + i, IssueNumber = i, Reference = "TK-" + i, EmailHmac = i % 2 == 0 ? "even" : "odd" }, default);
        // Keys that start the same way: issue 140 beside 14, and an HMAC that starts with another.
        await store.AddAsync(new FeedbackRecord { RowKey = "r140", IssueNumber = 140, Reference = "TK-140", EmailHmac = "evens" }, default);

        var (reads, queries) = (table.PointReads, table.Queries.Count);
        Assert.Equal("r14", Assert.Single(await store.ByIssueAsync(14, default)).RowKey);
        var byIssue = Assert.Single(table.Queries.Skip(queries));
        Assert.Equal(1, byIssue.Rows);
        Assert.Equal(1, table.PointReads - reads);
        Assert.Equal(
            "((PartitionKey eq 'report') and (RowKey ge '~issue-0000000014-')) and (RowKey lt '~issue-0000000014.')",
            TableClient.CreateQueryFilter((Expression<Func<FeedbackLookup, bool>>)byIssue.Filter));

        (reads, queries) = (table.PointReads, table.Queries.Count);
        var byEmail = await store.ByEmailAsync("even", default);
        Assert.Equal(20, byEmail.Count);
        Assert.All(byEmail, r => Assert.Equal("even", r.EmailHmac));
        var emailQuery = Assert.Single(table.Queries.Skip(queries));
        Assert.Equal(20, emailQuery.Rows);
        Assert.Equal(20, table.PointReads - reads);
        Assert.Equal(
            "((PartitionKey eq 'report') and (RowKey ge '~email-even-')) and (RowKey lt '~email-even.')",
            TableClient.CreateQueryFilter((Expression<Func<FeedbackLookup, bool>>)emailQuery.Filter));

        Assert.Empty(await store.ByIssueAsync(41, default));
        Assert.Empty(await store.ByEmailAsync("none", default));

        // The daily run's list is the records alone, by a range of keys too.
        queries = table.Queries.Count;
        Assert.Equal(41, (await store.AllAsync(default)).Count);
        Assert.Equal(
            "(PartitionKey eq 'report') and (RowKey lt '~')",
            TableClient.CreateQueryFilter((Expression<Func<FeedbackRecord, bool>>)Assert.Single(table.Queries.Skip(queries)).Filter));
    }

    [Fact]
    public async Task TheTableStoreDeletesARecordWithItsLookupRows()
    {
        var table = new RecoveryTable();
        var store = new TableFeedbackStore(table);
        await store.AddAsync(new FeedbackRecord { RowKey = "gone", IssueNumber = 7, Reference = "TK-7", EmailHmac = "h" }, default);
        await store.AddAsync(new FeedbackRecord { RowKey = "kept", IssueNumber = 7, Reference = "TK-7", EmailHmac = "h" }, default);

        await store.DeleteAsync("gone", default);
        await store.DeleteAsync("never-there", default);

        Assert.Equal(["report:kept", "report:~email-h-kept", "report:~issue-0000000007-kept"], table.Rows.Keys.Order(StringComparer.Ordinal));
        Assert.Equal("kept", Assert.Single(await store.ByIssueAsync(7, default)).RowKey);
        Assert.Equal("kept", Assert.Single(await store.ByEmailAsync("h", default)).RowKey);
    }

    [Fact]
    public async Task TheTableStoreKeepsCodesInTheirOwnPartitionAndWritesThemOnlyIfUnchanged()
    {
        var table = new RecoveryTable();
        var store = new TableFeedbackStore(table);
        var added = new RecoveryCode { RowKey = "h", CodeHash = "x", Expires = Now, Day = RecoveryHandler.DayOf(Now), Started = 1 };
        Assert.True(await store.AddCodeAsync(added, default));
        Assert.False(await store.AddCodeAsync(new RecoveryCode { RowKey = "h", CodeHash = "y", Expires = Now }, default), "a row for the address is there");
        Assert.Equal(["recovery:h"], table.Rows.Keys);
        Assert.Empty(await store.AllAsync(default));

        added.Started = 2;
        Assert.True(await store.ReplaceCodeAsync(added, default), "the add gave it its ETag");
        var read = (await store.FindCodeAsync("h", default))!;
        Assert.Equal(("x", 2), (read.CodeHash, read.Started));
        read.Tries = 1;
        Assert.True(await store.ReplaceCodeAsync(read, default));
        var stale = (await store.FindCodeAsync("h", default))!;
        read.Tries = 2;
        Assert.True(await store.ReplaceCodeAsync(read, default), "the write before gave it the new ETag");
        stale.Tries = 9;
        Assert.False(await store.ReplaceCodeAsync(stale, default));
        Assert.Equal(2, (await store.FindCodeAsync("h", default))!.Tries);
    }

    [Fact]
    public async Task TheTableStoreDeletesOnlyRowsWhoseCodeHasExpiredAndWhoseDayIsOver()
    {
        var table = new RecoveryTable();
        var store = new TableFeedbackStore(table);
        var today = RecoveryHandler.DayOf(Now);
        await store.AddAsync(new FeedbackRecord { RowKey = "r", IssueNumber = 1 }, default);
        await store.AddCodeAsync(new RecoveryCode { RowKey = "old", Expires = Now - TimeSpan.FromDays(1), Day = today.AddDays(-1) }, default);
        await store.AddCodeAsync(new RecoveryCode { RowKey = "used-today", Expires = Now - TimeSpan.FromMinutes(1), Day = today }, default);
        await store.AddCodeAsync(new RecoveryCode { RowKey = "new", Expires = Now + TimeSpan.FromMinutes(1), Day = today }, default);

        Assert.Equal(1, await store.DeleteExpiredCodesAsync(Now, default));
        Assert.Equal(["recovery:new", "recovery:used-today", "report:r", "report:~issue-0000000001-r"], table.Rows.Keys.Order(StringComparer.Ordinal));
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
            var etag = Next();
            Rows[Id(entity.PartitionKey, entity.RowKey)] = (Clone(entity), etag);
            return Task.FromResult<Response>(new Answer(204, etag));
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

        /// Each read of one row by its key, and each query's filter with how many rows it handed back (loop F7c).
        public int PointReads { get; private set; }
        public List<(Expression Filter, int Rows)> Queries { get; } = [];

        public override Task<NullableResponse<T>> GetEntityIfExistsAsync<T>(string partitionKey, string rowKey, IEnumerable<string>? select = null, CancellationToken cancellationToken = default)
        {
            PointReads++;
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
            var matches = TableFilter.Compile(filter);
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
            Queries.Add((filter, found.Count));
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
            RecoveryCode c => new RecoveryCode { RowKey = c.RowKey, CodeHash = c.CodeHash, Expires = c.Expires, Tries = c.Tries, Day = c.Day, Started = c.Started, Wrong = c.Wrong },
            _ => entity,
        };
    }
}
