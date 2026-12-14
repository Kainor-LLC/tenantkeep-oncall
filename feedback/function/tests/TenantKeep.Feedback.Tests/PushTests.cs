using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Azure;
using Kainor.TenantKeep.Feedback;

namespace Kainor.TenantKeep.Feedback.Tests;

/// <summary>
/// Push for replies, the service's part (loop F7a): POST /feedback/push against the stand-ins
/// for the table and App Attest, and POST /github/webhook against the stand-ins for the table,
/// the webhook secret and APNs. The signature, the comments that push and those that do not,
/// a delivery sent again, each answer from Apple, and 503 with nothing configured.
/// </summary>
public sealed class PushTests
{
    const string Token = "tokenAAAAbbbbCCCCddddEEEEffffGGGGhhhhIIIIjjjj";
    const string OtherToken = "tokenBBBBbbbbCCCCddddEEEEffffGGGGhhhhIIIIjjjj";
    const string Device = "AB12CD34EF56AB12CD34EF56AB12CD34EF56AB12CD34EF56AB12CD34EF56ABCD";
    const string Secret = "a webhook secret for the tests only";
    const string Delivery = "72d3162e-cc78-11e3-81ab-4c9367dc0958";
    const string Repository = "Kainor-LLC/tenantkeep-feedback-private";

    static readonly DateTimeOffset Now = new(2026, 12, 8, 12, 0, 0, TimeSpan.Zero);

    readonly MemoryStore _store = new();
    readonly CapturedLog _log = new();
    readonly Clock _clock = new(Now);
    readonly Attest _attest = new(true);
    readonly Apns _apns = new();
    RateLimiter? _limiter;

    RateLimiter Limiter => _limiter ??= new RateLimiter(_clock);

    static readonly FeedbackOptions Options = new()
    {
        StorageAccount = "unused",
        GitHubAppId = "123456",
        GitHubInstallationId = 777,
        GitHubOwner = "Kainor-LLC",
        GitHubRepository = "tenantkeep-feedback-private",
        GitHubKeySecretUri = "https://vault.invalid/secrets/github",
        EmailKeySecretUri = "https://vault.invalid/secrets/email",
    };

    PushHandler Push(IApnsSender? apns = null, IAppAttest? attest = null) => new(attest ?? _attest, Limiter, _store, apns ?? _apns, _log);

    WebhookHandler Webhook(string? secret = Secret, IApnsSender? apns = null) =>
        new(new WebhookSecret(secret), _store, _store, apns ?? _apns, Options, _clock, _log);

    static FeedbackHandler.Caller From(string key = "key-1") => new("203.0.113.7", key, "assertion");
    static byte[] Body(object value) => JsonSerializer.SerializeToUtf8Bytes(value);
    static byte[] On(string token = Token, string device = Device, string environment = "production") =>
        Body(new { token, on = true, deviceToken = device, environment });
    static byte[] Off(string token = Token) => Body(new { token, on = false });
    static JsonElement Json(FeedbackHandler.Answer answer) => JsonDocument.Parse(answer.Body).RootElement;

    FeedbackRecord Report(int issue = 142, string token = Token, string push = "", string environment = "", string claims = "")
    {
        var record = new FeedbackRecord
        {
            RowKey = FeedbackRequest.TokenHash(token), IssueNumber = issue, Reference = "TK-" + issue, EmailHmac = "hmac", Created = Now.AddDays(-1),
            ReplyClaims = claims, PushToken = push, PushEnvironment = environment, ETag = new ETag("v" + issue),
        };
        _store.Rows[record.RowKey] = record;
        return record;
    }

    FeedbackRecord Stored(string token = Token) => _store.Rows[FeedbackRequest.TokenHash(token)];

    // POST /feedback/push.

    [Fact]
    public async Task PushOnStoresTheAddressAndItsEnvironmentOnThatRecordOnly()
    {
        var claims = JsonSerializer.Serialize(new[] { new ReplyClaimEntry("r", "t", Now, true) });
        Report(142, claims: claims);
        Report(143, OtherToken);

        var answer = await Push().SetAsync(On(), From(), default);

        Assert.Equal(200, answer.Status);
        Assert.Equal("TK-142", Json(answer).GetProperty("reference").GetString());
        Assert.True(Json(answer).GetProperty("push").GetBoolean());
        Assert.Equal(Device.ToLowerInvariant(), Stored().PushToken);
        Assert.Equal("production", Stored().PushEnvironment);
        Assert.Equal(claims, Stored().ReplyClaims);
        Assert.Equal("hmac", Stored().EmailHmac);
        Assert.Equal("", Stored(OtherToken).PushToken);
    }

    [Fact]
    public async Task PushOnTakesTheSandboxAndReplacesAnEarlierAddress()
    {
        Report(push: new string('1', 64), environment: "production");

        var answer = await Push().SetAsync(On(environment: "sandbox"), From(), default);

        Assert.Equal(200, answer.Status);
        Assert.Equal(Device.ToLowerInvariant(), Stored().PushToken);
        Assert.Equal("sandbox", Stored().PushEnvironment);
    }

    [Fact]
    public async Task PushOffDeletesTheAddress()
    {
        Report(push: Device.ToLowerInvariant(), environment: "production");

        var answer = await Push().SetAsync(Off(), From(), default);

        Assert.Equal(200, answer.Status);
        Assert.False(Json(answer).GetProperty("push").GetBoolean());
        Assert.Equal("", Stored().PushToken);
        Assert.Equal("", Stored().PushEnvironment);
    }

    [Fact]
    public async Task PushWithNoSenderAnswers503BeforeAppAttest()
    {
        Report();

        var answer = await Push(apns: new Apns(configured: false)).SetAsync(On(), From(), default);

        Assert.Equal(503, answer.Status);
        Assert.Equal("unavailable", Json(answer).GetProperty("error").GetString());
        Assert.Empty(_attest.Asked);
        Assert.Equal("", Stored().PushToken);
    }

    [Fact]
    public async Task PushOffWithNoSenderStillDeletesTheAddressUnderAppAttest()
    {
        // Review finding F7a R1-2: an address stored while a key was configured can still be turned off.
        Report(push: Device.ToLowerInvariant(), environment: "production");

        var answer = await Push(apns: new NoApnsSender()).SetAsync(Off(), From(), default);

        Assert.Equal(200, answer.Status);
        Assert.Equal("", Stored().PushToken);
        Assert.Equal("", Stored().PushEnvironment);
        Assert.Single(_attest.Asked);

        // Not genuine is still refused, and the address stays.
        Report(push: Device.ToLowerInvariant(), environment: "production");
        var refused = await Push(apns: new NoApnsSender(), attest: new Attest(false)).SetAsync(Off(), From("key-2"), default);
        Assert.NotEqual(200, refused.Status);
        Assert.Equal(Device.ToLowerInvariant(), Stored().PushToken);
    }

    [Fact]
    public async Task PushIsSignedOverItsRouteAndBodyAndRefusedWhenNotGenuine()
    {
        Report();
        var body = On();

        await Push().SetAsync(body, From(), default);
        var asked = Assert.Single(_attest.Asked);
        Assert.Equal("POST /feedback/push", asked.Request);
        Assert.Equal(body, asked.Signed);

        Stored().PushToken = "";
        var refused = await Push(attest: new Attest(false)).SetAsync(body, From(), default);
        Assert.Equal(401, refused.Status);
        Assert.Equal("", Stored().PushToken);
    }

    [Fact]
    public async Task AnUnknownTokenIsNotFound()
    {
        Report();

        var answer = await Push().SetAsync(On(OtherToken), From(), default);

        Assert.Equal(404, answer.Status);
        Assert.Equal("", Stored().PushToken);
    }

    [Theory]
    [InlineData("{\"token\":\"tokenAAAAbbbbCCCCddddEEEEffffGGGGhhhhIIIIjjjj\",\"on\":true,\"deviceToken\":\"" + Device + "\",\"environment\":\"development\"}")]
    [InlineData("{\"token\":\"tokenAAAAbbbbCCCCddddEEEEffffGGGGhhhhIIIIjjjj\",\"on\":true,\"deviceToken\":\"" + Device + "\"}")]
    [InlineData("{\"token\":\"tokenAAAAbbbbCCCCddddEEEEffffGGGGhhhhIIIIjjjj\",\"on\":true,\"deviceToken\":\"xyz\",\"environment\":\"production\"}")]
    [InlineData("{\"token\":\"tokenAAAAbbbbCCCCddddEEEEffffGGGGhhhhIIIIjjjj\",\"on\":true,\"deviceToken\":\"ZZ12CD34EF56AB12CD34EF56AB12CD34EF56AB12CD34EF56AB12CD34EF56ABCD\",\"environment\":\"production\"}")]
    [InlineData("{\"token\":\"tokenAAAAbbbbCCCCddddEEEEffffGGGGhhhhIIIIjjjj\",\"on\":\"yes\"}")]
    [InlineData("{\"token\":\"tokenAAAAbbbbCCCCddddEEEEffffGGGGhhhhIIIIjjjj\"}")]
    [InlineData("{\"token\":\"short\",\"on\":false}")]
    [InlineData("[]")]
    [InlineData("not json")]
    public async Task ABodyThatIsNotOnOrOffIsABadRequest(string body)
    {
        Report();

        var answer = await Push().SetAsync(Encoding.UTF8.GetBytes(body), From(), default);

        Assert.Equal(400, answer.Status);
        Assert.Equal("", Stored().PushToken);
    }

    [Fact]
    public async Task ARecordWrittenMeanwhileIsReadAgainAndItsClaimKept()
    {
        Report();
        var claims = JsonSerializer.Serialize(new[] { new ReplyClaimEntry("r", "t", Now, false) });
        var once = true;
        _store.BeforeReplace = () =>
        {
            if (!once) return;
            once = false;
            var held = _store.Rows[FeedbackRequest.TokenHash(Token)];
            held.ReplyClaims = claims;
            held.ETag = new ETag("meanwhile");
        };

        var answer = await Push().SetAsync(On(), From(), default);

        Assert.Equal(200, answer.Status);
        Assert.Equal(claims, Stored().ReplyClaims);
        Assert.Equal(Device.ToLowerInvariant(), Stored().PushToken);
    }

    [Fact]
    public async Task PushIsRateLimitedPerKey()
    {
        Report();
        for (var i = 0; i < RateLimiter.PushPerKey; i++) Assert.Equal(200, (await Push().SetAsync(Off(), From(), default)).Status);

        var answer = await Push().SetAsync(Off(), From(), default);

        Assert.Equal(429, answer.Status);
        Assert.Equal(200, (await Push().SetAsync(Off(), From("key-2"), default)).Status);
    }

    [Fact]
    public async Task ATableFailureIs503AndLogsNoTokenOrAddress()
    {
        Report();
        _store.FindFails = new InvalidOperationException("table said " + Token + " " + Device);

        var answer = await Push().SetAsync(On(), From(), default);

        Assert.Equal(503, answer.Status);
        Assert.DoesNotContain(Token, _log.All);
        Assert.DoesNotContain(Device, _log.All, StringComparison.OrdinalIgnoreCase);
    }

    // POST /github/webhook: what GitHub sends for a comment, signed as GitHub signs it.

    static byte[] Comment(string association = "MEMBER", string body = "Thanks, fixed in the next build.", int issue = 142, string action = "created",
        string repository = Repository, object? app = null, bool pullRequest = false)
    {
        var issueObject = new Dictionary<string, object?> { ["number"] = issue, ["title"] = "Bug: something" };
        if (pullRequest) issueObject["pull_request"] = new { url = "https://api.github.invalid/pulls/1" };
        return Body(new Dictionary<string, object?>
        {
            ["action"] = action,
            ["issue"] = issueObject,
            ["comment"] = new Dictionary<string, object?>
            {
                ["body"] = body,
                ["author_association"] = association,
                ["performed_via_github_app"] = app,
                ["user"] = new { login = "kainor-person" },
            },
            ["repository"] = new { full_name = repository },
        });
    }

    static string Sign(byte[] body, string secret = Secret) =>
        "sha256=" + Convert.ToHexStringLower(HMACSHA256.HashData(Encoding.UTF8.GetBytes(secret), body));

    /// The delivery's answer, read once the pushes it started have finished: they go on after the
    /// answer (loop F7c), and the tests read what they did.
    async Task<FeedbackHandler.Answer> Deliver(byte[] body, string? signature = null, string eventName = "issue_comment", string? delivery = Delivery, WebhookHandler? handler = null)
    {
        handler ??= Webhook();
        var answer = await handler.HandleAsync(body, signature ?? Sign(body), eventName, delivery, default);
        await handler.Sending.WaitAsync(TimeSpan.FromSeconds(10));
        return answer;
    }

    [Fact]
    public async Task KainorsCommentOnARequestWithPushOnSendsOnePush()
    {
        Report(push: "ab".PadRight(64, '0'), environment: "sandbox");

        var answer = await Deliver(Comment());

        Assert.Equal(204, answer.Status);
        var sent = Assert.Single(_apns.Sent);
        Assert.Equal(("ab".PadRight(64, '0'), "sandbox", "TK-142"), sent);
        Assert.True(_store.Deliveries.ContainsKey(Delivery));
    }

    [Fact]
    public async Task AnOwnersCommentPushesToo()
    {
        Report(push: Device, environment: "production");

        await Deliver(Comment(association: "OWNER"));

        Assert.Single(_apns.Sent);
    }

    [Fact]
    public async Task TheSameDeliveryTwiceSendsOnce()
    {
        Report(push: Device, environment: "production");
        var body = Comment();

        Assert.Equal(204, (await Deliver(body)).Status);
        Assert.Equal(204, (await Deliver(body)).Status);
        Assert.Single(_apns.Sent);

        // Another comment is another delivery, and pushes.
        await Deliver(Comment(body: "One more thing."), delivery: "0b7d1a52-0000-4000-8000-000000000001");
        Assert.Equal(2, _apns.Sent.Count);
    }

    [Fact]
    public async Task AMissingOrWrongSignatureIs401AndSendsNothing()
    {
        Report(push: Device, environment: "production");
        var body = Comment();

        Assert.Equal(401, (await Webhook().HandleAsync(body, null, "issue_comment", Delivery, default)).Status);
        Assert.Equal(401, (await Webhook().HandleAsync(body, "", "issue_comment", Delivery, default)).Status);
        Assert.Equal(401, (await Deliver(body, signature: Sign(body, "another secret entirely"))).Status);
        Assert.Equal(401, (await Deliver(body, signature: Sign(body).ToUpperInvariant())).Status);
        Assert.Equal(401, (await Deliver(body, signature: "sha1=" + Convert.ToHexStringLower(HMACSHA1.HashData(Encoding.UTF8.GetBytes(Secret), body)))).Status);
        // Signed over another body.
        Assert.Equal(401, (await Deliver(body, signature: Sign(Comment(body: "Something else.")))).Status);

        Assert.Empty(_apns.Sent);
        Assert.Empty(_store.Deliveries);
    }

    [Fact]
    public void TheSignatureCheckIsGitHubsHmacOverTheExactBody()
    {
        var secret = Encoding.UTF8.GetBytes("It's a Secret to Everybody");
        var body = Encoding.UTF8.GetBytes("Hello, World!");
        // GitHub's own example in "Validating webhook deliveries".
        Assert.True(WebhookHandler.SignatureMatches(secret, body, "sha256=757107ea0eb2509fc211221cce984b8a37570b6d7586c22c46f4379c8b043e17"));
        Assert.False(WebhookHandler.SignatureMatches(secret, body, "sha256=757107ea0eb2509fc211221cce984b8a37570b6d7586c22c46f4379c8b043e18"));
        Assert.False(WebhookHandler.SignatureMatches(secret, Encoding.UTF8.GetBytes("Hello, World?"), "sha256=757107ea0eb2509fc211221cce984b8a37570b6d7586c22c46f4379c8b043e17"));
    }

    [Fact]
    public async Task WithNoSecretTheWebhookAnswers503()
    {
        Report(push: Device, environment: "production");

        var answer = await Deliver(Comment(), handler: Webhook(secret: null));

        Assert.Equal(503, answer.Status);
        Assert.Empty(_apns.Sent);
    }

    public static TheoryData<string, byte[]> NotKainorsReply => new()
    {
        { "a collaborator", Comment(association: "COLLABORATOR") },
        { "someone outside", Comment(association: "NONE") },
        { "the App's own comment", Comment(association: "NONE", app: new { id = 9001 }) },
        { "a member's comment through an app", Comment(app: new { id = 42 }) },
        { "an instruction to the automation", Comment(body: "  /public Fixed in 2.2.") },
        { "an edited comment", Comment(action: "edited") },
        { "a deleted comment", Comment(action: "deleted") },
        { "another repository", Comment(repository: "Kainor-LLC/tenantkeep-feedback") },
        { "a pull request", Comment(pullRequest: true) },
        { "another issue", Comment(issue: 999) },
        { "not JSON", Encoding.UTF8.GetBytes("not json") },
    };

    [Theory]
    [MemberData(nameof(NotKainorsReply))]
    public async Task AnythingButKainorsReplyAnswers204AndDoesNothing(string what, byte[] body)
    {
        Report(push: Device, environment: "production");

        var answer = await Deliver(body);

        Assert.True(answer.Status == 204, what);
        Assert.Empty(_apns.Sent);
        Assert.Empty(_store.Deliveries);
    }

    [Fact]
    public async Task AnotherEventAnswers204AndDoesNothing()
    {
        Report(push: Device, environment: "production");

        Assert.Equal(204, (await Deliver(Comment(), eventName: "issues")).Status);
        Assert.Equal(204, (await Deliver(Body(new { zen = "Keep it logically awesome." }), eventName: "ping")).Status);
        Assert.Empty(_apns.Sent);
    }

    [Fact]
    public async Task ARequestWithPushOffIsNotPushedAndNoDeliveryIsRecorded()
    {
        Report();

        var answer = await Deliver(Comment());

        Assert.Equal(204, answer.Status);
        Assert.Empty(_apns.Sent);
        Assert.Empty(_store.Deliveries);
    }

    [Fact]
    public async Task WithNoApnsKeyACommentTakesNoDeliveryAndTriesNoPush()
    {
        // Review finding F7a R1-2: addresses still stored, the key since removed.
        Report(push: Device, environment: "production");

        var answer = await Deliver(Comment(), handler: Webhook(apns: new NoApnsSender()));

        Assert.Equal(204, answer.Status);
        Assert.False(_store.Deliveries.ContainsKey(Delivery));
        Assert.DoesNotContain(_log.Lines, l => l.Contains("was not sent"));
        Assert.Contains(_log.Lines, l => l.Contains("TK-142") && l.Contains("no APNs key"));
        Assert.Equal(Device, Stored().PushToken);
    }

    sealed class Vault(Func<int, string> read) : Azure.Security.KeyVault.Secrets.SecretClient
    {
        public int Reads { get; private set; }
        public override Task<Response<Azure.Security.KeyVault.Secrets.KeyVaultSecret>> GetSecretAsync(string name, string? version = null, CancellationToken cancellationToken = default)
        {
            Reads++;
            var value = read(Reads);
            return Task.FromResult(Response.FromValue(new Azure.Security.KeyVault.Secrets.KeyVaultSecret(name, value), null!));
        }
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task AVaultReadThatFailsIsHeldForFiveSecondsAndNotReadAgainForEveryDelivery(bool tooShort)
    {
        // Review finding F7a R1-6, and note F7a R2-1: held long enough to keep a flood of
        // unsigned deliveries off the vault, and no longer, so signed ones are refused for
        // seconds, not a minute.
        var vault = new Vault(n => n == 1 ? (tooShort ? "short" : throw new RequestFailedException(500, "vault down")) : Secret);
        var webhookSecret = new KeyVaultWebhookSecret(vault, "github-webhook-secret", _clock);
        var handler = new WebhookHandler(webhookSecret, _store, _store, _apns, Options, _clock, _log);
        Report(push: Device, environment: "production");
        var body = Comment();

        for (var i = 0; i < 5; i++) Assert.Equal(503, (await Deliver(body, handler: handler, signature: "sha256=00")).Status);
        Assert.Equal(1, vault.Reads);
        _clock.Now += TimeSpan.FromSeconds(4);
        Assert.Equal(503, (await Deliver(body, handler: handler)).Status);
        Assert.Equal(1, vault.Reads);

        _clock.Now += TimeSpan.FromSeconds(1);
        Assert.Equal(204, (await Deliver(body, handler: handler)).Status);
        Assert.Equal(2, vault.Reads);
        Assert.Single(_apns.Sent);
        await Deliver(Comment(body: "Again."), handler: handler, delivery: "0b7d1a52-0000-4000-8000-000000000002");
        Assert.Equal(2, vault.Reads);
    }

    [Fact]
    public async Task ADeliveryWithNoUsableIdSendsNothing()
    {
        Report(push: Device, environment: "production");

        Assert.Equal(204, (await Deliver(Comment(), delivery: null)).Status);
        Assert.Equal(204, (await Deliver(Comment(), delivery: "not/a/guid")).Status);
        Assert.Empty(_apns.Sent);
    }

    [Fact]
    public async Task ADeliveryThatCannotBeRecordedSendsNothing()
    {
        Report(push: Device, environment: "production");
        _store.ClaimFails = new InvalidOperationException("table down");

        var answer = await Deliver(Comment());

        Assert.Equal(503, answer.Status);
        Assert.Empty(_apns.Sent);
    }

    [Theory]
    [InlineData(400, "BadDeviceToken")]
    [InlineData(410, "Unregistered")]
    [InlineData(410, "ExpiredToken")]
    public async Task AnAddressAppleCallsGoneIsDeleted(int status, string reason)
    {
        var claims = JsonSerializer.Serialize(new[] { new ReplyClaimEntry("r", "t", Now, true) });
        Report(push: Device, environment: "production", claims: claims);
        _apns.Answer = _ => new ApnsResult(status, reason);

        var answer = await Deliver(Comment());

        Assert.Equal(204, answer.Status);
        Assert.Single(_apns.Sent);
        Assert.Equal("", Stored().PushToken);
        Assert.Equal("", Stored().PushEnvironment);
        Assert.Equal(claims, Stored().ReplyClaims);
        Assert.Contains(_log.Lines, l => l.Contains("TK-142") && l.Contains(reason));
    }

    public static TheoryData<int, string?> AddressKept => new()
    {
        { 200, null },
        { 400, "BadTopic" },
        { 400, "DeviceTokenNotForTopic" },
        { 403, "InvalidProviderToken" },
        { 429, "TooManyRequests" },
        { 500, "InternalServerError" },
        { 503, "ServiceUnavailable" },
        { 0, null },
    };

    [Theory]
    [MemberData(nameof(AddressKept))]
    public async Task AnyOtherAnswerKeepsTheAddress(int status, string? reason)
    {
        Report(push: Device, environment: "production");
        _apns.Answer = _ => new ApnsResult(status, reason);

        var answer = await Deliver(Comment());

        Assert.Equal(204, answer.Status);
        Assert.Equal(Device, Stored().PushToken);
        Assert.Equal("production", Stored().PushEnvironment);
    }

    [Fact]
    public async Task ASenderThatThrowsKeepsTheAddressAndLogsNoAddress()
    {
        Report(push: Device, environment: "production");
        _apns.Fails = new HttpRequestException("could not reach " + Device);

        var answer = await Deliver(Comment());

        Assert.Equal(204, answer.Status);
        Assert.Equal(Device, Stored().PushToken);
        Assert.DoesNotContain(Device, _log.All, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task AnAddressTurnedOnAgainMeanwhileIsNotDeleted()
    {
        Report(push: Device, environment: "production");
        var fresh = new string('c', 64);
        _apns.Answer = _ => new ApnsResult(410, "Unregistered");
        _apns.Before = () =>
        {
            var held = _store.Rows[FeedbackRequest.TokenHash(Token)];
            held.PushToken = fresh;
            held.ETag = new ETag("meanwhile");
        };

        await Deliver(Comment());

        Assert.Equal(fresh, Stored().PushToken);
    }

    // GitHub is answered when the pushes finish or at the budget, whichever is first (loop F7c,
    // review note F7a R1-8; loop FS4).

    /// APNs held: each push waits until the test lets it go, as a slow Apple would.
    sealed class HeldApns : IApnsSender
    {
        public TaskCompletionSource Asked { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public TaskCompletionSource Release { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public bool Configured => true;
        public async Task<ApnsResult> SendAsync(string deviceToken, string environment, string reference, CancellationToken cancel)
        {
            Asked.TrySetResult();
            await Release.Task;
            return new ApnsResult(200, null);
        }
    }

    /// The clock's timers held: the handler's wait for its pushes ends only when the test fires
    /// it, so a test reads the handler while it waits and then at the budget, without waiting 5 seconds.
    sealed class HeldClock(DateTimeOffset now) : TimeProvider
    {
        public TaskCompletionSource<HeldTimer> Created { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public override DateTimeOffset GetUtcNow() => now;
        public override ITimer CreateTimer(TimerCallback callback, object? state, TimeSpan dueTime, TimeSpan period)
        {
            var timer = new HeldTimer(callback, state, dueTime);
            Created.TrySetResult(timer);
            return timer;
        }
    }

    sealed class HeldTimer(TimerCallback callback, object? state, TimeSpan dueTime) : ITimer
    {
        public TimeSpan DueTime => dueTime;
        public void Fire() => callback(state);
        public bool Change(TimeSpan dueTime, TimeSpan period) => true;
        public void Dispose() { }
        public ValueTask DisposeAsync() => ValueTask.CompletedTask;
    }

    /// APNs that answers a moment later, as a real Apple does, so the pushes finish on another
    /// thread after the handler has started waiting rather than at once.
    sealed class LateApns(ApnsResult answer) : IApnsSender
    {
        public bool Configured => true;
        public async Task<ApnsResult> SendAsync(string deviceToken, string environment, string reference, CancellationToken cancel)
        {
            await Task.Delay(100, CancellationToken.None);
            return answer;
        }
    }

    [Fact]
    public async Task PushesThatFinishInsideTheBudgetAreLoggedBeforeGitHubIsAnswered()
    {
        // The host keeps a line only while the function runs (loop FS4): the count line and
        // every warning are written before the handler returns.
        Report(push: Device, environment: "production");
        var handler = Webhook(apns: new LateApns(new ApnsResult(429, "TooManyRequests")));
        var body = Comment();

        var answer = await handler.HandleAsync(body, Sign(body), "issue_comment", Delivery, default).WaitAsync(TimeSpan.FromSeconds(4));
        var atAnswer = _log.Lines.ToArray();

        Assert.Equal(204, answer.Status);
        Assert.True(handler.Sending.IsCompleted, "the pushes finished before the answer");
        Assert.Contains(atAnswer, l => l.StartsWith("Apple refused the push for TK-142: status 429, TooManyRequests."));
        Assert.Contains(atAnswer, l => l.StartsWith("Webhook pushes sent=0 refused=1 failed=0 dropped=0"));
    }

    [Fact]
    public async Task GitHubIsAnsweredAtTheBudgetWhenAPushHangsAndThePushGoesOn()
    {
        Report(push: Device, environment: "production");
        var apns = new HeldApns();
        var clock = new HeldClock(Now);
        var handler = new WebhookHandler(new WebhookSecret(Secret), _store, _store, apns, Options, clock, _log);
        var body = Comment();

        var handling = handler.HandleAsync(body, Sign(body), "issue_comment", Delivery, default);
        await apns.Asked.Task.WaitAsync(TimeSpan.FromSeconds(5));
        var budget = await clock.Created.Task.WaitAsync(TimeSpan.FromSeconds(5));

        Assert.Equal(TimeSpan.FromSeconds(5), WebhookHandler.PushBudget);
        Assert.Equal(WebhookHandler.PushBudget, budget.DueTime);
        Assert.True(_store.Deliveries.ContainsKey(Delivery), "the delivery is taken before any push");
        await Task.Delay(100);
        Assert.False(handling.IsCompleted, "the handler waits for its pushes until the budget");

        budget.Fire();
        var answer = await handling.WaitAsync(TimeSpan.FromSeconds(5));

        Assert.Equal(204, answer.Status);
        Assert.False(handler.Sending.IsCompleted);
        Assert.DoesNotContain(_log.Lines, l => l.StartsWith("Webhook pushes"));

        apns.Release.SetResult();
        await handler.Sending.WaitAsync(TimeSpan.FromSeconds(5));
        Assert.Contains(_log.Lines, l => l.StartsWith("Webhook pushes sent=1 refused=0 failed=0 dropped=0"));
    }

    [Fact]
    public async Task EachDeliverysPushesAreLoggedAsCountsOnly()
    {
        var gone = new string('a', 64);
        var unreachable = new string('b', 64);
        Report(push: Device, environment: "production");
        Report(token: OtherToken, push: gone, environment: "production");
        Report(token: "tokenCCCCbbbbCCCCddddEEEEffffGGGGhhhhIIIIjjjj", push: unreachable, environment: "sandbox");
        _apns.Answer = device => device == gone ? new ApnsResult(410, "Unregistered") : device == unreachable ? ApnsResult.NoAnswer : new ApnsResult(200, null);

        await Deliver(Comment());

        var line = Assert.Single(_log.Lines, l => l.StartsWith("Webhook pushes"));
        Assert.StartsWith("Webhook pushes sent=1 refused=1 failed=1 dropped=1", line);
        Assert.DoesNotContain("TK-", line);
        Assert.DoesNotContain(gone, _log.All);
    }

    // DeviceTokenNotForTopic, by the watcher's rule (loop F7c, review note F7a R1-4).

    [Fact]
    public async Task AnAddressForAnotherAppIsKeptUntilAppleHasTakenAPushThenDeleted()
    {
        Report(push: Device, environment: "production");
        var good = new string('d', 64);
        Report(143, OtherToken, push: good, environment: "production");
        _apns.Answer = device => device == Device ? new ApnsResult(400, "DeviceTokenNotForTopic") : new ApnsResult(200, null);
        var handler = Webhook();

        // Apple has taken nothing from this instance yet: the topic itself may be wrong, so the address stays.
        await Deliver(Comment(), handler: handler);
        Assert.Equal(Device, Stored().PushToken);
        Assert.Contains(_log.Lines, l => l.Contains("another app's were kept"));

        // Apple takes a push under the same topic.
        await Deliver(Comment(issue: 143), handler: handler, delivery: "0b7d1a52-0000-4000-8000-000000000003");
        Assert.Equal(good, Stored(OtherToken).PushToken);

        await Deliver(Comment(body: "Again."), handler: handler, delivery: "0b7d1a52-0000-4000-8000-000000000004");
        Assert.Equal("", Stored().PushToken);
        Assert.Equal("", Stored().PushEnvironment);
        Assert.Contains(_log.Lines, l => l.StartsWith("Webhook pushes sent=0 refused=1 failed=0 dropped=1"));
    }

    [Fact]
    public async Task AnAddressForAnotherAppIsDeletedWhenAppleTakesALaterPushOfTheSameDelivery()
    {
        Report(push: Device, environment: "production");
        var good = new string('d', 64);
        Report(token: OtherToken, push: good, environment: "production");
        _apns.Answer = device => device == Device ? new ApnsResult(400, "DeviceTokenNotForTopic") : new ApnsResult(200, null);

        await Deliver(Comment());

        Assert.Equal([Device, good], _apns.Sent.Select(s => s.DeviceToken));
        Assert.Equal("", Stored().PushToken);
        Assert.Equal(good, Stored(OtherToken).PushToken);
    }

    [Fact]
    public async Task TheLogNeverHoldsTheAddressTheCommentOrTheSecret()
    {
        Report(push: Device, environment: "production");
        _apns.Answer = _ => new ApnsResult(400, "BadDeviceToken");

        await Deliver(Comment(body: "A private reply about TK-142."));
        await Deliver(Comment(), signature: "sha256=00");

        Assert.DoesNotContain(Device, _log.All, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("private reply", _log.All);
        Assert.DoesNotContain(Secret, _log.All);
        Assert.DoesNotContain(Delivery, _log.All);
    }

    // The table store's part (TableFeedbackStore), on the in-memory table.

    [Fact]
    public async Task TheTableStoreFindsRecordsByIssueAndTakesADeliveryOnce()
    {
        var table = new RecoveryTests.RecoveryTable();
        var store = new TableFeedbackStore(table);
        await store.AddAsync(new FeedbackRecord { RowKey = "a", IssueNumber = 142, Reference = "TK-142", PushToken = Device, PushEnvironment = "sandbox" }, default);
        await store.AddAsync(new FeedbackRecord { RowKey = "b", IssueNumber = 143, Reference = "TK-143" }, default);

        var found = Assert.Single(await store.ByIssueAsync(142, default));
        Assert.Equal("a", found.RowKey);
        Assert.Equal(Device, found.PushToken);
        Assert.Equal("sandbox", found.PushEnvironment);
        Assert.Empty(await store.ByIssueAsync(144, default));

        Assert.True(await store.TryClaimAsync(Delivery, Now, default));
        Assert.False(await store.TryClaimAsync(Delivery, Now.AddMinutes(1), default));
        Assert.True(table.Rows.ContainsKey("delivery:" + Delivery));
    }

    [Fact]
    public async Task TheTableStoreDeletesOnlyDeliveriesSeenBeforeTheCutoff()
    {
        var table = new RecoveryTests.RecoveryTable();
        var store = new TableFeedbackStore(table);
        await store.AddAsync(new FeedbackRecord { RowKey = "r", IssueNumber = 1 }, default);
        await store.TryClaimAsync("old", Now - TimeSpan.FromDays(8), default);
        await store.TryClaimAsync("new", Now - TimeSpan.FromDays(6), default);

        Assert.Equal(1, await store.DeleteDeliveriesAsync(Now - Retention.DeliveryKept, default));
        Assert.Equal(["delivery:new", "report:r", "report:~issue-0000000001-r"], table.Rows.Keys.Order(StringComparer.Ordinal));
    }

    [Fact]
    public async Task RetentionDeletesDeliveriesAWeekOldAndCountsThem()
    {
        _store.Deliveries["old"] = Now - TimeSpan.FromDays(7);
        _store.Deliveries["new"] = Now - TimeSpan.FromDays(6);
        var retention = new Retention(_store, _store, new MemoryAttestStore(), new FakeGitHub(), _clock, _log);

        var outcome = await retention.RunAsync(default);

        Assert.Equal(1, outcome.Deliveries);
        Assert.Equal(["new"], _store.Deliveries.Keys);
        Assert.Contains(_log.Lines, l => l.StartsWith("Retention reports=") && l.Contains("deliveries=1"));
    }

    // The settings.

    [Fact]
    public void TheApnsSettingsAreAllOrNoneWithApplesIds()
    {
        Assert.Equal((null, null, null), FeedbackOptions.Apns(null, " ", ""));
        Assert.Equal(("https://v/secrets/apns-key", "ABC123DEFG", "72C7PQBP52"), FeedbackOptions.Apns(" https://v/secrets/apns-key ", "ABC123DEFG", "72C7PQBP52"));
        Assert.Throws<InvalidOperationException>(() => FeedbackOptions.Apns("https://v/secrets/apns-key", null, "72C7PQBP52"));
        Assert.Throws<InvalidOperationException>(() => FeedbackOptions.Apns(null, "ABC123DEFG", null));
        Assert.Throws<InvalidOperationException>(() => FeedbackOptions.Apns("https://v/secrets/apns-key", "abc123defg", "72C7PQBP52"));
        Assert.Throws<InvalidOperationException>(() => FeedbackOptions.Apns("https://v/secrets/apns-key", "ABC123DEFG", "72C7PQBP5"));
    }
}
