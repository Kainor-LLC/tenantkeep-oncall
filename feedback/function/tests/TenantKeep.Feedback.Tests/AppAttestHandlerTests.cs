using System.Text;
using System.Text.Json;
using Azure;
using Azure.Data.Tables;
using Kainor.TenantKeep.Feedback;

namespace Kainor.TenantKeep.Feedback.Tests;

/// <summary>
/// The endpoints with App Attest as it runs (AppAttestService over a stand-in for Apple's
/// authority), the rate limits per key and per address, and a send whose table write was
/// retried (R2-1 of loop F2).
/// </summary>
public sealed class AppAttestHandlerTests : IDisposable
{
    const string Token = "tokenAAAAbbbbCCCCddddEEEEffffGGGGhhhhIIIIjjjj";
    const string ReplyId = "replyAAAAbbbbCCCCddddEEEEffffGGGGhhhhIIIIjjjj";
    const string Address = "203.0.113.7";

    readonly Clock _clock = new(new DateTimeOffset(2026, 12, 7, 12, 0, 0, TimeSpan.Zero));
    readonly FakeGitHub _github = new();
    readonly MemoryStore _store = new();
    readonly MemoryAttestStore _keys = new();
    readonly CapturedLog _log = new();
    readonly TestAuthority _authority;
    readonly TestDevice _device = new();
    readonly FeedbackHandler _handler;
    uint _counter;

    public AppAttestHandlerTests()
    {
        _authority = new TestAuthority(_clock.Now);
        var attest = new AppAttestService(_keys, new FixedChallengeKey(), _clock, _authority.Root, AppAttestService.KainorAppIds);
        _handler = new FeedbackHandler(attest, new RateLimiter(_clock), _store, _github, new EmailKey(), _clock, _log);
    }

    public void Dispose()
    {
        _authority.Dispose();
        _device.Dispose();
    }

    static JsonElement Json(FeedbackHandler.Answer answer) => JsonDocument.Parse(answer.Body).RootElement;

    static byte[] SendBody(string token = Token) => JsonSerializer.SerializeToUtf8Bytes(new { kind = "bug", text = "The list stops at 50.", token });

    static FeedbackHandler.Caller NoKey(string address = Address) => new(address, null, null);

    /// What the app does once per install: a challenge, then the attestation over it.
    async Task<FeedbackHandler.Answer> AttestOnce(TestDevice device, string address = Address)
    {
        var challenge = Json(await _handler.ChallengeAsync(NoKey(address), default)).GetProperty("challenge").GetString()!;
        var body = JsonSerializer.SerializeToUtf8Bytes(new { keyId = device.KeyId, challenge, attestation = device.Attestation(_authority, challenge) });
        return await _handler.AttestAsync(body, NoKey(address), default);
    }

    FeedbackHandler.Caller Asserting(string request, byte[] signed, string address = Address, TestDevice? device = null)
    {
        device ??= _device;
        return new(address, device.KeyId, device.Assertion(request, signed, ++_counter));
    }

    [Fact]
    public async Task AnAttestedInstallSendsReadsAndReplies()
    {
        var challenge = await _handler.ChallengeAsync(NoKey(), default);
        Assert.Equal(200, challenge.Status);
        Assert.Equal(AppAttestService.ChallengeSeconds, Json(challenge).GetProperty("expiresIn").GetInt32());
        Assert.Equal(201, (await AttestOnce(_device)).Status);

        var body = SendBody();
        var sent = await _handler.SendAsync(body, Asserting("POST /feedback", body), default);
        Assert.Equal(201, sent.Status);
        Assert.Equal("TK-142", Json(sent).GetProperty("reference").GetString());

        var threads = await _handler.ThreadsAsync(Token, Asserting("GET /feedback/threads", Encoding.UTF8.GetBytes(Token)), default);
        Assert.Equal(200, threads.Status);
        Assert.Equal("TK-142", Json(threads).GetProperty("threads")[0].GetProperty("reference").GetString());

        var reply = JsonSerializer.SerializeToUtf8Bytes(new { token = Token, replyId = ReplyId, text = "Still there" });
        Assert.Equal(201, (await _handler.ReplyAsync("TK-142", reply, Asserting("POST /feedback/threads/TK-142/reply", reply), default)).Status);
        Assert.Single(_github.Issues[142].Comments);
    }

    [Fact]
    public async Task AnUnknownKeyIsRefusedOnEveryEndpoint()
    {
        // Never attested: its assertions are well formed and signed by its own key.
        var body = SendBody();
        Assert.Equal(401, (await _handler.SendAsync(body, Asserting("POST /feedback", body), default)).Status);
        Assert.Equal(401, (await _handler.ThreadsAsync(Token, Asserting("GET /feedback/threads", Encoding.UTF8.GetBytes(Token)), default)).Status);
        var reply = JsonSerializer.SerializeToUtf8Bytes(new { token = Token, replyId = ReplyId, text = "x" });
        var answer = await _handler.ReplyAsync("TK-142", reply, Asserting("POST /feedback/threads/TK-142/reply", reply), default);
        Assert.Equal(401, answer.Status);
        Assert.Equal("not_genuine", Json(answer).GetProperty("error").GetString());
        Assert.Equal(0, _github.Opened);
        Assert.Empty(_store.Rows);
    }

    [Fact]
    public async Task ACallWithoutAppAttestsHeadersIsRefused()
    {
        Assert.Equal(201, (await AttestOnce(_device)).Status);
        Assert.Equal(401, (await _handler.SendAsync(SendBody(), NoKey(), default)).Status);
        Assert.Equal(0, _github.Opened);
    }

    [Fact]
    public async Task AnAssertionMadeForOtherTokensCannotReadThreads()
    {
        Assert.Equal(201, (await AttestOnce(_device)).Status);
        var body = SendBody();
        await _handler.SendAsync(body, Asserting("POST /feedback", body), default);
        var other = "otherAAAAbbbbCCCCddddEEEEffffGGGGhhhhIIIIjjj";

        var answer = await _handler.ThreadsAsync(Token, Asserting("GET /feedback/threads", Encoding.UTF8.GetBytes(other)), default);
        Assert.Equal(401, answer.Status);
    }

    [Fact]
    public async Task AReplyAssertionNamesItsReference()
    {
        Assert.Equal(201, (await AttestOnce(_device)).Status);
        var body = SendBody();
        await _handler.SendAsync(body, Asserting("POST /feedback", body), default);
        var reply = JsonSerializer.SerializeToUtf8Bytes(new { token = Token, replyId = ReplyId, text = "x" });

        Assert.Equal(401, (await _handler.ReplyAsync("TK-142", reply, Asserting("POST /feedback/threads/TK-143/reply", reply), default)).Status);
        Assert.Empty(_github.Issues[142].Comments);
    }

    [Fact]
    public async Task TheSendLimitFollowsTheKeyAcrossAddresses()
    {
        Assert.Equal(201, (await AttestOnce(_device)).Status);
        for (var i = 0; i < RateLimiter.SendPerKey; i++)
        {
            var body = SendBody(Token[..^2] + i.ToString("00"));
            Assert.Equal(201, (await _handler.SendAsync(body, Asserting("POST /feedback", body, "198.51.100." + i), default)).Status);
        }

        var more = SendBody(Token[..^2] + "99");
        var limited = await _handler.SendAsync(more, Asserting("POST /feedback", more, "192.0.2.200"), default);
        Assert.Equal(429, limited.Status);
        Assert.Equal(RateLimiter.SendPerKey, _github.Issues.Count);

        // Another install at the same addresses is not held back by this one's limit.
        using var other = new TestDevice();
        Assert.Equal(201, (await AttestOnce(other)).Status);
        Assert.Equal(201, (await _handler.SendAsync(more, Asserting("POST /feedback", more, "198.51.100.0", other), default)).Status);
    }

    [Fact]
    public async Task NamingAnotherInstallsKeyDoesNotSpendItsBudget()
    {
        Assert.Equal(201, (await AttestOnce(_device)).Status);
        // Calls under this install's key ID whose assertions are not its own.
        using var forger = new TestDevice();
        for (var i = 0; i < RateLimiter.SendPerKey * 2; i++)
        {
            var body = SendBody(Token[..^2] + i.ToString("00"));
            var forged = new FeedbackHandler.Caller("192.0.2." + i, _device.KeyId, forger.Assertion("POST /feedback", body, (uint)(1000 + i)));
            Assert.Equal(401, (await _handler.SendAsync(body, forged, default)).Status);
        }

        var mine = SendBody();
        Assert.Equal(201, (await _handler.SendAsync(mine, Asserting("POST /feedback", mine), default)).Status);
    }

    [Fact]
    public async Task TheAddressIsStillABackstop()
    {
        var limiter = new RateLimiter(_clock);
        var handler = new FeedbackHandler(new Attest(true), limiter, _store, _github, new EmailKey(), _clock, _log);
        // Every send from one address under a key of its own, so no key reaches its limit.
        for (var i = 0; i < RateLimiter.SendPerAddress; i++)
            Assert.Equal(201, (await handler.SendAsync(SendBody(Token[..^2] + i.ToString("00")), new(Address, "key" + i, "a"), default)).Status);

        Assert.Equal(429, (await handler.SendAsync(SendBody(Token[..^2] + "99"), new(Address, "fresh-key", "a"), default)).Status);
        Assert.Equal(201, (await handler.SendAsync(SendBody(Token[..^2] + "99"), new("198.51.100.1", "fresh-key", "a"), default)).Status);
    }

    [Fact]
    public async Task ChallengesAreLimitedByAddress()
    {
        for (var i = 0; i < RateLimiter.ChallengePerAddress; i++) Assert.Equal(200, (await _handler.ChallengeAsync(NoKey(), default)).Status);
        var limited = await _handler.ChallengeAsync(NoKey(), default);
        Assert.Equal(429, limited.Status);
        Assert.NotNull(limited.RetryAfter);
        Assert.Equal(200, (await _handler.ChallengeAsync(NoKey("198.51.100.1"), default)).Status);
    }

    [Fact]
    public async Task AttestationsAreLimitedByAddress()
    {
        for (var i = 0; i < RateLimiter.AttestPerAddress; i++)
        {
            using var device = new TestDevice();
            Assert.Equal(201, (await AttestOnce(device, Address)).Status);
        }
        using var late = new TestDevice();
        var challenge = Json(await _handler.ChallengeAsync(NoKey("198.51.100.1"), default)).GetProperty("challenge").GetString()!;
        var body = JsonSerializer.SerializeToUtf8Bytes(new { keyId = late.KeyId, challenge, attestation = late.Attestation(_authority, challenge) });
        Assert.Equal(429, (await _handler.AttestAsync(body, NoKey(), default)).Status);
        Assert.Equal(RateLimiter.AttestPerAddress, _keys.Keys.Count);
    }

    [Fact]
    public async Task TheServicesAttestationCeilingHoldsAcrossAddressesAndTurnsWithTheWindow()
    {
        // Each address attests once, well within its own budget.
        for (var i = 0; i < RateLimiter.AttestPerService; i++)
        {
            using var device = new TestDevice();
            Assert.Equal(201, (await AttestOnce(device, "10.0." + (i / 256) + "." + (i % 256))).Status);
        }
        using var late = new TestDevice();
        var limited = await AttestOnce(late, "198.51.100.1");
        Assert.Equal(429, limited.Status);
        Assert.NotNull(limited.RetryAfter);
        Assert.Equal(RateLimiter.AttestPerService, _keys.Keys.Count);

        _clock.Now = _clock.Now.AddSeconds(RateLimiter.WindowSeconds);
        Assert.Equal(201, (await AttestOnce(late, "198.51.100.2")).Status);
    }

    [Fact]
    public async Task AReplayedChallengeIsAnsweredChallengeRefused()
    {
        var challenge = Json(await _handler.ChallengeAsync(NoKey(), default)).GetProperty("challenge").GetString()!;
        var first = JsonSerializer.SerializeToUtf8Bytes(new { keyId = _device.KeyId, challenge, attestation = _device.Attestation(_authority, challenge) });
        Assert.Equal(201, (await _handler.AttestAsync(first, NoKey(), default)).Status);

        using var other = new TestDevice();
        var again = JsonSerializer.SerializeToUtf8Bytes(new { keyId = other.KeyId, challenge, attestation = other.Attestation(_authority, challenge) });
        var answer = await _handler.AttestAsync(again, NoKey(), default);
        Assert.Equal(401, answer.Status);
        Assert.Equal("challenge_refused", Json(answer).GetProperty("error").GetString());
    }

    [Fact]
    public async Task AnAttestationWithTheWrongAppIsAnsweredNotGenuine()
    {
        var challenge = Json(await _handler.ChallengeAsync(NoKey(), default)).GetProperty("challenge").GetString()!;
        var body = JsonSerializer.SerializeToUtf8Bytes(new { keyId = _device.KeyId, challenge, attestation = _device.Attestation(_authority, challenge, AppAttestService.TeamId + ".com.example.other") });
        var answer = await _handler.AttestAsync(body, NoKey(), default);
        Assert.Equal(401, answer.Status);
        Assert.Equal("not_genuine", Json(answer).GetProperty("error").GetString());
        Assert.Empty(_keys.Keys);
    }

    [Theory]
    [InlineData("""{"keyId":"a","challenge":"b"}""")]
    [InlineData("""{"keyId":"a","challenge":"b","attestation":7}""")]
    [InlineData("""[1]""")]
    [InlineData("""not json""")]
    public async Task AMalformedAttestationRequestIsABadRequest(string body)
    {
        var answer = await _handler.AttestAsync(Encoding.UTF8.GetBytes(body), NoKey(), default);
        Assert.Equal(400, answer.Status);
        Assert.Empty(_keys.Used);
    }

    // R2-1 of loop F2: an add the table client retried after its first answer was lost.

    [Fact]
    public async Task ASendWhoseTableWriteWasRetriedKeepsItsReference()
    {
        var handler = new FeedbackHandler(new Attest(true), new RateLimiter(_clock), _store, _github, new EmailKey(), _clock, _log);
        _store.AddRetried = true;

        var answer = await handler.SendAsync(SendBody(), new(Address, "key", "a"), default);

        Assert.Equal(201, answer.Status);
        Assert.Equal("TK-142", Json(answer).GetProperty("reference").GetString());
        Assert.Equal(142, Assert.Single(_store.Rows).Value.IssueNumber);
        Assert.DoesNotContain(_github.Issues[142].Comments, c => c.Body.StartsWith(FeedbackRequest.OrphanMarker));
    }

    [Fact]
    public async Task ASendWhoseTokenAnotherIssueTookIsStillRefused()
    {
        // The row that won the race, for another issue. The handler's first look finds
        // nothing: the row appears between that look and the write, which is refused.
        _store.AddTaken = true;
        _store.Rows[FeedbackRequest.TokenHash(Token)] = new FeedbackRecord { RowKey = FeedbackRequest.TokenHash(Token), IssueNumber = 141, Reference = "TK-141" };
        var store = new RaceStore(_store);
        var raced = new FeedbackHandler(new Attest(true), new RateLimiter(_clock), store, _github, new EmailKey(), _clock, _log);
        var answer = await raced.SendAsync(SendBody(), new(Address, "key", "a"), default);

        Assert.Equal(409, answer.Status);
        Assert.Equal(FeedbackRequest.OrphanTokenTaken, Assert.Single(_github.Issues[142].Comments).Body);
    }

    /// Answers the first look as empty, as if the other send had not yet been stored.
    sealed class RaceStore(MemoryStore inner) : IFeedbackStore
    {
        int _looks;
        public Task<FeedbackRecord?> FindAsync(string tokenHash, CancellationToken cancel) =>
            _looks++ == 0 ? Task.FromResult<FeedbackRecord?>(null) : inner.FindAsync(tokenHash, cancel);
        public Task<bool> AddAsync(FeedbackRecord record, CancellationToken cancel) => inner.AddAsync(record, cancel);
        public Task<bool> ReplaceAsync(FeedbackRecord record, CancellationToken cancel) => inner.ReplaceAsync(record, cancel);
        public Task<IReadOnlyList<FeedbackRecord>> ByIssueAsync(int issue, CancellationToken cancel) => inner.ByIssueAsync(issue, cancel);
        public Task<IReadOnlyList<FeedbackRecord>> AllAsync(CancellationToken cancel) => inner.AllAsync(cancel);
        public Task DeleteAsync(string tokenHash, CancellationToken cancel) => inner.DeleteAsync(tokenHash, cancel);
    }

    [Fact]
    public async Task ASendWhoseRecordCannotBeReadBackIsUnavailableAndSaysWhich()
    {
        var store = new UnreadableAfterAdd();
        var handler = new FeedbackHandler(new Attest(true), new RateLimiter(_clock), store, _github, new EmailKey(), _clock, _log);

        var answer = await handler.SendAsync(SendBody(), new(Address, "key", "a"), default);

        Assert.Equal(503, answer.Status);
        Assert.Contains("TK-142 could not be read back", _log.All);
    }

    /// The add is answered 409 and the read back fails.
    sealed class UnreadableAfterAdd : IFeedbackStore
    {
        bool _added;
        public Task<FeedbackRecord?> FindAsync(string tokenHash, CancellationToken cancel) =>
            _added ? throw new RequestFailedException(500, "table down") : Task.FromResult<FeedbackRecord?>(null);
        public Task<bool> AddAsync(FeedbackRecord record, CancellationToken cancel)
        {
            _added = true;
            return Task.FromResult(false);
        }
        public Task<bool> ReplaceAsync(FeedbackRecord record, CancellationToken cancel) => throw new NotSupportedException();
        public Task<IReadOnlyList<FeedbackRecord>> ByIssueAsync(int issue, CancellationToken cancel) => throw new NotSupportedException();
        public Task<IReadOnlyList<FeedbackRecord>> AllAsync(CancellationToken cancel) => throw new NotSupportedException();
        public Task DeleteAsync(string tokenHash, CancellationToken cancel) => throw new NotSupportedException();
    }

    // The table store for reports: a claim on an answer is written only over the record as read.

    [Fact]
    public async Task TheTableStoreReplacesARecordOnlyIfNobodyWroteItSinceItWasRead()
    {
        var table = new EtagTable();
        var store = new TableFeedbackStore(table);
        Assert.True(await store.AddAsync(new FeedbackRecord { RowKey = "r", IssueNumber = 142, Reference = "TK-142" }, default));

        var first = (await store.FindAsync("r", default))!;
        var second = (await store.FindAsync("r", default))!;
        first.ReplyClaims = "one";
        Assert.True(await store.ReplaceAsync(first, default));
        second.ReplyClaims = "two";
        Assert.False(await store.ReplaceAsync(second, default), "written meanwhile");
        Assert.Equal("one", (await store.FindAsync("r", default))!.ReplyClaims);

        table.Rows.Remove("report:r");
        Assert.False(await store.ReplaceAsync(first, default), "no longer there");
    }

    // The table store for keys and challenges.

    [Fact]
    public async Task TheTableStoreKeepsKeysAndChallengesInTheirOwnPartitions()
    {
        var table = new EtagTable();
        var store = new TableAttestStore(table);
        var key = new AttestedKey { RowKey = "ab", PublicKey = "pk", AppId = TestDevice.OnCall, Environment = "production" };

        Assert.True(await store.AddKeyAsync(key, default));
        Assert.False(await store.AddKeyAsync(new AttestedKey { RowKey = "ab" }, default));
        Assert.True(await store.UseChallengeAsync("c1", _clock.Now, default));
        Assert.False(await store.UseChallengeAsync("c1", _clock.Now, default));
        Assert.Equal(["attestkey:ab", "challenge:c1"], table.Rows.Keys.Order(StringComparer.Ordinal));
        Assert.Equal(_clock.Now, Assert.IsType<UsedChallenge>(table.Rows["challenge:c1"].Entity).Expires);

        var read = await store.FindKeyAsync("ab", default);
        Assert.Equal("pk", read!.PublicKey);
        read.Counter = 4;
        Assert.True(await store.UpdateKeyAsync(read, default));
        // A write made with the ETag from before the last one is refused.
        read.Counter = 3;
        Assert.False(await store.UpdateKeyAsync(read, default));
        Assert.Equal(4, (await store.FindKeyAsync("ab", default))!.Counter);
        Assert.Null(await store.FindKeyAsync("cd", default));
    }

    sealed class Answer(int status) : Response
    {
        public override int Status => status;
        public override string ReasonPhrase => "";
        public override Stream? ContentStream { get; set; }
        public override string ClientRequestId { get; set; } = "";
        public override void Dispose() { }
        protected override bool ContainsHeader(string name) => false;
        protected override IEnumerable<Azure.Core.HttpHeader> EnumerateHeaders() => [];
        protected override bool TryGetHeader(string name, out string? value) { value = null; return false; }
        protected override bool TryGetHeaderValues(string name, out IEnumerable<string>? values) { values = null; return false; }
    }

    /// A table that keeps entities by partition and row, answering 409 and 412 as Azure Tables does.
    sealed class EtagTable : TableClient
    {
        public Dictionary<string, (ITableEntity Entity, ETag ETag)> Rows { get; } = [];
        int _version;

        static string Id(string partition, string row) => partition + ":" + row;

        public override Task<Response<Azure.Data.Tables.Models.TableItem>> CreateIfNotExistsAsync(CancellationToken cancellationToken = default) =>
            Task.FromResult(Response.FromValue<Azure.Data.Tables.Models.TableItem>(null!, new Answer(204)));

        public override Task<Response> AddEntityAsync<T>(T entity, CancellationToken cancellationToken = default)
        {
            if (Rows.ContainsKey(Id(entity.PartitionKey, entity.RowKey))) throw new RequestFailedException(409, "There already.");
            Rows[Id(entity.PartitionKey, entity.RowKey)] = (entity, new ETag((++_version).ToString()));
            return Task.FromResult<Response>(new Answer(204));
        }

        /// Adds only, all or nothing, within one partition, as Azure Tables does.
        public override Task<Response<IReadOnlyList<Response>>> SubmitTransactionAsync(IEnumerable<TableTransactionAction> transactionActions, CancellationToken cancellationToken = default)
        {
            var actions = transactionActions.ToList();
            if (actions.Any(a => a.ActionType != TableTransactionActionType.Add)) throw new NotSupportedException();
            if (actions.Select(a => a.Entity.PartitionKey).Distinct().Count() != 1) throw new RequestFailedException(400, "One partition only.");
            if (actions.Any(a => Rows.ContainsKey(Id(a.Entity.PartitionKey, a.Entity.RowKey)))) throw new RequestFailedException(409, "There already.");
            foreach (var action in actions) Rows[Id(action.Entity.PartitionKey, action.Entity.RowKey)] = (action.Entity, new ETag((++_version).ToString()));
            return Task.FromResult(Response.FromValue<IReadOnlyList<Response>>([.. actions.Select(_ => (Response)new Answer(204))], new Answer(202)));
        }

        public override Task<Response> UpdateEntityAsync<T>(T entity, ETag ifMatch, TableUpdateMode mode = TableUpdateMode.Merge, CancellationToken cancellationToken = default)
        {
            if (!Rows.TryGetValue(Id(entity.PartitionKey, entity.RowKey), out var held)) throw new RequestFailedException(404, "Not there.");
            if (held.ETag != ifMatch) throw new RequestFailedException(412, "Changed.");
            Rows[Id(entity.PartitionKey, entity.RowKey)] = (Clone(entity), new ETag((++_version).ToString()));
            return Task.FromResult<Response>(new Answer(204));
        }

        public override Task<NullableResponse<T>> GetEntityIfExistsAsync<T>(string partitionKey, string rowKey, IEnumerable<string>? select = null, CancellationToken cancellationToken = default)
        {
            if (Rows.TryGetValue(Id(partitionKey, rowKey), out var held) && held.Entity is AttestedKey or FeedbackRecord)
            {
                var copy = Clone(held.Entity);
                copy.ETag = held.ETag;
                return Task.FromResult((NullableResponse<T>)Response.FromValue((T)copy, new Answer(200)));
            }
            return Task.FromResult<NullableResponse<T>>(new Missing<T>());
        }

        static T Clone<T>(T entity) => entity switch
        {
            AttestedKey k => (T)(object)new AttestedKey { RowKey = k.RowKey, PublicKey = k.PublicKey, Counter = k.Counter, AppId = k.AppId, Environment = k.Environment, Created = k.Created },
            FeedbackRecord r => (T)(object)new FeedbackRecord { RowKey = r.RowKey, IssueNumber = r.IssueNumber, Reference = r.Reference, ReplyClaims = r.ReplyClaims },
            _ => entity,
        };
    }

    sealed class Missing<T> : NullableResponse<T>
    {
        public override bool HasValue => false;
        public override T? Value => default;
        public override Response GetRawResponse() => new Answer(404);
    }
}
