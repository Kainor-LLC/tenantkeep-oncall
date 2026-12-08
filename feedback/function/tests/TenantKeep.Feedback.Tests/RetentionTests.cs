using System.Linq.Expressions;
using Azure;
using Azure.Data.Tables;
using Kainor.TenantKeep.Feedback;

namespace Kainor.TenantKeep.Feedback.Tests;

/// <summary>
/// The daily retention run (loop F2c) against the stand-ins for GitHub and the table: a
/// report's record 90 days after its issue closed, used challenges, keys long unused.
/// </summary>
public sealed class RetentionTests
{
    static readonly DateTimeOffset Now = new(2026, 12, 8, 3, 30, 0, TimeSpan.Zero);

    readonly Clock _clock = new(Now);
    readonly MemoryStore _reports = new();
    readonly MemoryAttestStore _attest = new();
    readonly FakeGitHub _github = new();
    readonly CapturedLog _log = new();

    Retention Make() => new(_reports, _attest, _github, _clock, _log);

    /// <summary>A report's record and its issue; the record's token hash is "hash" and the issue number.</summary>
    string Report(int issue, bool closed, DateTimeOffset? closedAt, bool issueExists = true)
    {
        var hash = "hash" + issue;
        _reports.Rows[hash] = new FeedbackRecord { RowKey = hash, IssueNumber = issue, Reference = "TK-" + issue, EmailHmac = "hmac" + issue, Created = Now.AddYears(-1) };
        if (issueExists) _github.Issues[issue] = new FakeGitHub.Issue { Title = "t", Body = "b", Labels = [], Closed = closed, ClosedAt = closedAt };
        return hash;
    }

    // Reports.

    [Fact]
    public async Task ARecordIsDeleted90DaysAfterItsIssueClosed()
    {
        var hash = Report(142, closed: true, closedAt: Now - TimeSpan.FromDays(90));

        var outcome = await Make().RunAsync(default);

        Assert.False(_reports.Rows.ContainsKey(hash));
        Assert.Equal(1, outcome.Reports);
    }

    [Fact]
    public async Task ARecordIsKeptAt89Days()
    {
        var hash = Report(142, closed: true, closedAt: Now - TimeSpan.FromDays(89));
        var almost = Report(143, closed: true, closedAt: Now - TimeSpan.FromDays(90) + TimeSpan.FromSeconds(1));

        var outcome = await Make().RunAsync(default);

        Assert.True(_reports.Rows.ContainsKey(hash));
        Assert.True(_reports.Rows.ContainsKey(almost));
        Assert.Equal(0, outcome.Reports);
    }

    [Fact]
    public async Task ARecordIsKeptWhileItsIssueIsOpenHoweverOld()
    {
        var hash = Report(142, closed: false, closedAt: null);

        await Make().RunAsync(default);

        Assert.True(_reports.Rows.ContainsKey(hash));
        Assert.Equal([142], _github.Asked);
    }

    [Fact]
    public async Task AReopenedIssueKeepsItsRecord()
    {
        // Closed a year ago, then reopened: GitHub answers open, with no closed date.
        var reopened = Report(142, closed: false, closedAt: null);
        // Reopened and closed again ten days ago: the 90 days start from the last close.
        var closedAgain = Report(143, closed: true, closedAt: Now - TimeSpan.FromDays(10));

        await Make().RunAsync(default);

        Assert.True(_reports.Rows.ContainsKey(reopened));
        Assert.True(_reports.Rows.ContainsKey(closedAgain));
    }

    [Fact]
    public async Task AnOpenIssueThatOnceHadAClosedDateIsKept()
    {
        // Should GitHub ever answer open with an old closed_at, open still wins.
        var hash = Report(142, closed: false, closedAt: Now - TimeSpan.FromDays(400));

        await Make().RunAsync(default);

        Assert.True(_reports.Rows.ContainsKey(hash));
    }

    [Fact]
    public async Task AClosedIssueWithNoClosedDateIsKept()
    {
        var hash = Report(142, closed: true, closedAt: null);

        await Make().RunAsync(default);

        Assert.True(_reports.Rows.ContainsKey(hash));
    }

    [Theory]
    [InlineData(404)]
    [InlineData(301)]
    public async Task ARecordWhoseIssueAnswers404Or301IsKeptAndLogged(int status)
    {
        // A wrong repository, a renamed one or a lost access answers the same: nothing goes.
        var hash = Report(142, closed: true, closedAt: null, issueExists: false);
        _github.Missing[142] = status;

        var outcome = await Make().RunAsync(default);

        Assert.True(_reports.Rows.ContainsKey(hash));
        Assert.Equal((0, 0, 1), (outcome.Reports, outcome.Gone, outcome.Unread));
        Assert.Contains("TK-142", _log.All);
        Assert.Contains("Status=" + status, _log.All);
        Assert.Equal(0, _github.RepositoryAsked);
    }

    [Fact]
    public async Task ARecordWhoseIssueWasDeletedIsDeletedHoweverRecentlyAndTheRepositoryIsAskedOnce()
    {
        var deleted = Report(142, closed: false, closedAt: null, issueExists: false);
        var alsoDeleted = Report(143, closed: false, closedAt: null, issueExists: false);
        var open = Report(144, closed: false, closedAt: null);
        _github.Missing[142] = 410;
        _github.Missing[143] = 410;

        var outcome = await Make().RunAsync(default);

        Assert.False(_reports.Rows.ContainsKey(deleted));
        Assert.False(_reports.Rows.ContainsKey(alsoDeleted));
        Assert.True(_reports.Rows.ContainsKey(open));
        Assert.Equal((0, 2, 0), (outcome.Reports, outcome.Gone, outcome.Unread));
        Assert.Equal(1, _github.RepositoryAsked);
    }

    [Fact]
    public async Task A410WithIssuesTurnedOffDeletesNothing()
    {
        // A repository with issues turned off answers 410 for every issue.
        var hash = Report(142, closed: false, closedAt: null, issueExists: false);
        _github.Missing[142] = 410;
        _github.IssuesOn = false;

        var outcome = await Make().RunAsync(default);

        Assert.True(_reports.Rows.ContainsKey(hash));
        Assert.Equal((0, 0, 1), (outcome.Reports, outcome.Gone, outcome.Unread));
    }

    [Theory]
    [InlineData(301)]
    [InlineData(403)]
    [InlineData(429)]
    public async Task A410WhenTheRepositoryCannotBeReadDeletesNothing(int status)
    {
        var hash = Report(142, closed: false, closedAt: null, issueExists: false);
        _github.Missing[142] = 410;
        _github.Fails = op => op == "repository" ? new GitHubException(status, "failed") : null;

        var outcome = await Make().RunAsync(default);

        Assert.True(_reports.Rows.ContainsKey(hash));
        Assert.Equal((0, 0, 1), (outcome.Reports, outcome.Gone, outcome.Unread));
    }

    [Fact]
    public async Task TheRunLogsOneLineOfCounts()
    {
        Report(142, closed: true, closedAt: Now - TimeSpan.FromDays(200));
        Report(143, closed: false, closedAt: null, issueExists: false);
        _github.Missing[143] = 410;
        await _attest.UseChallengeAsync("old", Now - TimeSpan.FromDays(2), default);

        await Make().RunAsync(default);

        var line = Assert.Single(_log.Lines, l => l.StartsWith("Retention reports="));
        Assert.StartsWith("Retention reports=1 gone=1 unread=0 challenges=1 keys=0", line);
        Assert.DoesNotContain("hash", line);
        Assert.DoesNotContain("hmac", line);
    }

    [Fact]
    public async Task GitHubNotOpeningDeletesNothing()
    {
        var hash = Report(142, closed: true, closedAt: Now - TimeSpan.FromDays(200));
        _github.Fails = op => op == "open" ? new GitHubException(401, "refused") : null;

        var outcome = await Make().RunAsync(default);

        Assert.True(_reports.Rows.ContainsKey(hash));
        Assert.Equal((0, 1), (outcome.Reports, outcome.Unread));
        Assert.Contains("GitHub could not be opened", _log.All);
    }

    [Theory]
    [InlineData(500)]
    [InlineData(403)]
    [InlineData(429)]
    [InlineData(0)]
    public async Task AFailingReadOfEveryIssueDeletesNothing(int status)
    {
        var first = Report(142, closed: true, closedAt: Now - TimeSpan.FromDays(200));
        var second = Report(143, closed: true, closedAt: Now - TimeSpan.FromDays(300));
        _github.Fails = op => op == "get" ? new GitHubException(status, "failed") : null;

        var outcome = await Make().RunAsync(default);

        Assert.True(_reports.Rows.ContainsKey(first));
        Assert.True(_reports.Rows.ContainsKey(second));
        Assert.Equal((0, 2), (outcome.Reports, outcome.Unread));
    }

    [Fact]
    public async Task OneIssueThatCannotBeReadKeepsItsRecordAndTheOthersGoOn()
    {
        var unreadable = Report(142, closed: true, closedAt: Now - TimeSpan.FromDays(200));
        var expired = Report(143, closed: true, closedAt: Now - TimeSpan.FromDays(200));
        _github.GetFails = issue => issue == 142 ? new GitHubException(500, "failed") : null;

        var outcome = await Make().RunAsync(default);

        Assert.True(_reports.Rows.ContainsKey(unreadable));
        Assert.False(_reports.Rows.ContainsKey(expired));
        Assert.Equal((1, 1), (outcome.Reports, outcome.Unread));
    }

    [Theory]
    [InlineData(429)]
    [InlineData(0)]
    public async Task GitHubLimitingOrUnreachableStopsAskingAndKeepsTheRest(int status)
    {
        Report(142, closed: true, closedAt: Now - TimeSpan.FromDays(200));
        Report(143, closed: true, closedAt: Now - TimeSpan.FromDays(200));
        Report(144, closed: true, closedAt: Now - TimeSpan.FromDays(200));
        _github.GetFails = _ => new GitHubException(status, "failed");

        var outcome = await Make().RunAsync(default);

        Assert.Single(_github.Asked);
        Assert.Equal(3, _reports.Rows.Count);
        Assert.Equal((0, 3), (outcome.Reports, outcome.Unread));
    }

    [Fact]
    public async Task AFailedDeleteIsLoggedWithTheReferenceOnly()
    {
        Report(142, closed: true, closedAt: Now - TimeSpan.FromDays(200));
        _reports.DeleteFails = new RequestFailedException(500, "hash142 hmac142 quoted");

        var outcome = await Make().RunAsync(default);

        Assert.Equal(0, outcome.Reports);
        Assert.Contains("TK-142", _log.All);
        Assert.DoesNotContain("hash142", _log.All);
        Assert.DoesNotContain("hmac142", _log.All);
    }

    [Fact]
    public async Task NoRecordsAsksNothingOfGitHub()
    {
        await Make().RunAsync(default);
        Assert.Equal(0, _github.Opened);
    }

    // Used challenges.

    [Fact]
    public async Task AUsedChallengeIsDeletedADayAfterItExpired()
    {
        await _attest.UseChallengeAsync("old", Now - TimeSpan.FromDays(1), default);
        await _attest.UseChallengeAsync("recent", Now - TimeSpan.FromDays(1) + TimeSpan.FromSeconds(1), default);
        await _attest.UseChallengeAsync("live", Now + TimeSpan.FromMinutes(4), default);

        var outcome = await Make().RunAsync(default);

        Assert.Equal(["live", "recent"], _attest.Used.Order(StringComparer.Ordinal));
        Assert.Equal(1, outcome.Challenges);
    }

    // Keys.

    static AttestedKey Key(string id, DateTimeOffset created) =>
        new() { RowKey = id, PublicKey = "pk", AppId = TestDevice.OnCall, Environment = "production", Created = created };

    [Fact]
    public async Task AKeyUnusedFor180DaysIsDeletedAndOneUsedAt179IsKept()
    {
        await _attest.AddKeyAsync(Key("gone", Now.AddYears(-2)), default);
        await _attest.AddKeyAsync(Key("used", Now.AddYears(-2)), default);
        _attest.LastWritten["gone"] = Now - TimeSpan.FromDays(180);
        _attest.LastWritten["used"] = Now - TimeSpan.FromDays(179);

        var outcome = await Make().RunAsync(default);

        Assert.Equal(["used"], _attest.Keys.Keys);
        Assert.Equal(1, outcome.Keys);
    }

    [Fact]
    public async Task AKeyWithNoTimestampIsJudgedByWhenItWasAttested()
    {
        await _attest.AddKeyAsync(Key("old", Now - TimeSpan.FromDays(181)), default);
        await _attest.AddKeyAsync(Key("new", Now - TimeSpan.FromDays(10)), default);

        await Make().RunAsync(default);

        Assert.Equal(["new"], _attest.Keys.Keys);
    }

    [Fact]
    public async Task AKeyAnAssertionUsesWhileTheRunDecidesIsKept()
    {
        await _attest.AddKeyAsync(Key("busy", Now.AddYears(-2)), default);
        _attest.BeforeDelete = k => _attest.WriteCounter(k.RowKey, 9);

        var outcome = await Make().RunAsync(default);

        Assert.Single(_attest.Keys);
        Assert.Equal(0, outcome.Keys);
    }

    // The table stores' lists and deletes.

    [Fact]
    public async Task TheTableStoresListAndDeleteTheirOwnPartitionOnly()
    {
        var table = new QueryTable();
        var reports = new TableFeedbackStore(table);
        var attest = new TableAttestStore(table);
        await reports.AddAsync(new FeedbackRecord { RowKey = "r1", IssueNumber = 1 }, default);
        await attest.AddKeyAsync(Key("k1", Now), default);
        await attest.UseChallengeAsync("c1", Now, default);

        Assert.Equal(["r1"], (await reports.AllAsync(default)).Select(r => r.RowKey));
        Assert.Equal(["k1"], (await attest.KeysAsync(default)).Select(k => k.RowKey));
        Assert.Equal(["c1"], (await attest.ChallengesAsync(default)).Select(c => c.RowKey));

        await reports.DeleteAsync("r1", default);
        await attest.DeleteChallengeAsync("c1", default);
        Assert.Equal(["attestkey:k1"], table.Rows.Keys);
    }

    [Fact]
    public async Task TheTableStoreDeletesAKeyOnlyIfUnchangedSinceItWasRead()
    {
        var table = new QueryTable();
        var attest = new TableAttestStore(table);
        await attest.AddKeyAsync(Key("k1", Now), default);
        var listed = Assert.Single(await attest.KeysAsync(default));

        table.Touch("attestkey:k1");
        Assert.False(await attest.DeleteKeyAsync(listed, default));
        Assert.Single(table.Rows);

        Assert.True(await attest.DeleteKeyAsync(Assert.Single(await attest.KeysAsync(default)), default));
        Assert.Empty(table.Rows);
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

    /// A table that answers queries with their filter applied, and deletes with ETags, as Azure Tables does.
    sealed class QueryTable : TableClient
    {
        public Dictionary<string, (ITableEntity Entity, ETag ETag)> Rows { get; } = [];
        int _version;

        static string Id(string partition, string row) => partition + ":" + row;

        public void Touch(string id) => Rows[id] = (Rows[id].Entity, new ETag((++_version).ToString()));

        public override Task<Response<Azure.Data.Tables.Models.TableItem>> CreateIfNotExistsAsync(CancellationToken cancellationToken = default) =>
            Task.FromResult(Response.FromValue<Azure.Data.Tables.Models.TableItem>(null!, new Answer(204)));

        public override Task<Response> AddEntityAsync<T>(T entity, CancellationToken cancellationToken = default)
        {
            if (Rows.ContainsKey(Id(entity.PartitionKey, entity.RowKey))) throw new RequestFailedException(409, "There already.");
            Rows[Id(entity.PartitionKey, entity.RowKey)] = (entity, new ETag((++_version).ToString()));
            return Task.FromResult<Response>(new Answer(204));
        }

        public override AsyncPageable<T> QueryAsync<T>(Expression<Func<T, bool>> filter, int? maxPerPage = null, IEnumerable<string>? select = null, CancellationToken cancellationToken = default)
        {
            // Every row reads as T, whatever kind it is, as the table hands back any row's
            // properties as the type asked for: only the filter keeps the partitions apart.
            var matches = filter.Compile();
            var found = Rows.Values
                .Select(r =>
                {
                    var read = r.Entity as T ?? Activator.CreateInstance<T>();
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
            if (Rows.TryGetValue(Id(partitionKey, rowKey), out var held))
            {
                if (ifMatch != ETag.All && ifMatch != held.ETag) throw new RequestFailedException(412, "Changed.");
                Rows.Remove(Id(partitionKey, rowKey));
            }
            return Task.FromResult<Response>(new Answer(204));
        }
    }
}
