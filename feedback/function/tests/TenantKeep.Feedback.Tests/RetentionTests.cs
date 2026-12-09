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

    Retention Make() => new(_reports, _reports, _attest, _github, _clock, _log);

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
        Assert.StartsWith("Retention reports=1 gone=1 lost=0 unread=0 challenges=1 keys=0", line);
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

    // The repository check (R2-2).

    [Theory]
    [InlineData(301)]
    [InlineData(403)]
    [InlineData(500)]
    public async Task AFailedRepositoryCheckIsAskedOnceARunNotForEachDeletedIssue(int status)
    {
        var first = Report(142, closed: false, closedAt: null, issueExists: false);
        var second = Report(143, closed: false, closedAt: null, issueExists: false);
        var third = Report(144, closed: false, closedAt: null, issueExists: false);
        _github.Missing[142] = 410;
        _github.Missing[143] = 410;
        _github.Missing[144] = 410;
        _github.Fails = op => op == "repository" ? new GitHubException(status, "failed") : null;

        var outcome = await Make().RunAsync(default);

        Assert.Equal(1, _github.RepositoryAsked);
        Assert.Equal([142, 143, 144], _github.Asked);
        Assert.True(_reports.Rows.ContainsKey(first));
        Assert.True(_reports.Rows.ContainsKey(second));
        Assert.True(_reports.Rows.ContainsKey(third));
        Assert.Equal((0, 0, 3), (outcome.Reports, outcome.Gone, outcome.Unread));
    }

    // Where the run starts (R2-3).

    /// <summary>GitHub answers the first <paramref name="budget"/> reads of each run, then limits.</summary>
    Func<int, Exception?> Budget(int budget)
    {
        var asked = 0;
        _github.Asked.Clear();
        return _ => ++asked > budget ? new GitHubException(429, "limited") : null;
    }

    [Fact]
    public async Task EachRunStartsWhereTheLastStoppedSoEveryRecordIsReachedOverSuccessiveRuns()
    {
        // Five records, open issues so each is kept, and GitHub answers two reads a run.
        foreach (var issue in new[] { 142, 143, 144, 145, 146 }) Report(issue, closed: false, closedAt: null);
        var reached = new List<int>();

        _github.GetFails = Budget(2);
        await Make().RunAsync(default);
        Assert.Equal([142, 143], _github.Asked.Take(2));
        Assert.Equal("hash143", _reports.Cursor);
        reached.AddRange(_github.Asked.Take(2));

        _github.GetFails = Budget(2);
        await Make().RunAsync(default);
        Assert.Equal([144, 145], _github.Asked.Take(2));
        reached.AddRange(_github.Asked.Take(2));

        // The third run reaches the last record, then goes round to the first.
        _github.GetFails = Budget(2);
        await Make().RunAsync(default);
        Assert.Equal([146, 142], _github.Asked.Take(2));
        reached.AddRange(_github.Asked.Take(2));

        Assert.Equal([142, 143, 144, 145, 146], reached.Distinct().Order());
    }

    [Fact]
    public async Task ARunThatIsNotLimitedGoesRoundOnceFromTheCursor()
    {
        foreach (var issue in new[] { 142, 143, 144, 145 }) Report(issue, closed: false, closedAt: null);
        _reports.Cursor = "hash143";

        await Make().RunAsync(default);

        Assert.Equal([144, 145, 142, 143], _github.Asked);
        Assert.Equal("hash143", _reports.Cursor);
    }

    [Fact]
    public async Task ACursorPastTheLastRecordStartsAtTheFirst()
    {
        // The record it named was deleted, and none sorts after it.
        foreach (var issue in new[] { 142, 143 }) Report(issue, closed: false, closedAt: null);
        _reports.Cursor = "hash999";

        await Make().RunAsync(default);

        Assert.Equal([142, 143], _github.Asked);
    }

    [Fact]
    public async Task ARecordThatCouldNotBeReadForAnotherReasonIsGoneThroughAndTheLimitedOneIsNot()
    {
        foreach (var issue in new[] { 142, 143, 144 }) Report(issue, closed: false, closedAt: null);
        _github.GetFails = issue => issue switch
        {
            142 => new GitHubException(500, "failed"),
            143 => new GitHubException(429, "limited"),
            _ => null,
        };

        await Make().RunAsync(default);

        Assert.Equal("hash142", _reports.Cursor);
    }

    [Fact]
    public async Task AStoredCursorThatCannotBeReadStartsAtTheFirstAndTheRunGoesOn()
    {
        var expired = Report(142, closed: true, closedAt: Now - TimeSpan.FromDays(200));
        _reports.CursorFails = new RequestFailedException(500, "failed");

        var outcome = await Make().RunAsync(default);

        Assert.False(_reports.Rows.ContainsKey(expired));
        Assert.Equal(1, outcome.Reports);
        Assert.Contains("where the last run stopped could not be read", _log.All);
    }

    [Fact]
    public async Task ACancelledRunStoresHowFarItGot()
    {
        foreach (var issue in new[] { 142, 143, 144 }) Report(issue, closed: false, closedAt: null);
        _github.GetFails = issue => issue == 144 ? new OperationCanceledException() : null;

        await Assert.ThrowsAsync<OperationCanceledException>(() => Make().RunAsync(default));

        Assert.Equal("hash143", _reports.Cursor);
    }

    [Fact]
    public async Task ARunLimitedAtItsFirstRecordLeavesTheCursorWhereItWas()
    {
        foreach (var issue in new[] { 142, 143 }) Report(issue, closed: false, closedAt: null);
        _reports.Cursor = "hash142";
        _github.GetFails = _ => new GitHubException(429, "limited");

        await Make().RunAsync(default);

        Assert.Equal([143], _github.Asked);
        Assert.Equal("hash142", _reports.Cursor);
    }

    // An issue answering 404 or 301 for 180 days.

    [Theory]
    [InlineData(404)]
    [InlineData(301)]
    public async Task TheFirst404Or301IsStoredWithTheRecord(int status)
    {
        var hash = Report(142, closed: false, closedAt: null, issueExists: false);
        _github.Missing[142] = status;

        await Make().RunAsync(default);

        Assert.Equal(Now, _reports.Rows[hash].MissingSince);
        Assert.Equal(1, _reports.Replaced);
    }

    [Theory]
    [InlineData(404)]
    [InlineData(301)]
    public async Task ARecordWhoseIssueAnswered404Or301For180DaysIsDeletedAndAt179IsKept(int status)
    {
        var lost = Report(142, closed: false, closedAt: null, issueExists: false);
        var almost = Report(143, closed: false, closedAt: null, issueExists: false);
        _github.Missing[142] = status;
        _github.Missing[143] = status;
        _reports.Rows[lost].MissingSince = Now - TimeSpan.FromDays(180);
        _reports.Rows[almost].MissingSince = Now - TimeSpan.FromDays(180) + TimeSpan.FromSeconds(1);

        var outcome = await Make().RunAsync(default);

        Assert.False(_reports.Rows.ContainsKey(lost));
        Assert.True(_reports.Rows.ContainsKey(almost));
        // The first answer's date is kept, not moved on by later answers.
        Assert.Equal(Now - TimeSpan.FromDays(180) + TimeSpan.FromSeconds(1), _reports.Rows[almost].MissingSince);
        Assert.Equal((0, 0, 1, 1), (outcome.Reports, outcome.Gone, outcome.Lost, outcome.Unread));
        Assert.Equal(0, _reports.Replaced);
        var line = Assert.Single(_log.Lines, l => l.StartsWith("Retention reports="));
        Assert.StartsWith("Retention reports=0 gone=0 lost=1 unread=1", line);
    }

    [Fact]
    public async Task AnIssueThatAnswersAgainClearsTheStoredDate()
    {
        // A repository setting put right: the issue is there and open again.
        var back = Report(142, closed: false, closedAt: null);
        _reports.Rows[back].MissingSince = Now - TimeSpan.FromDays(170);

        await Make().RunAsync(default);

        Assert.Null(_reports.Rows[back].MissingSince);

        // Should it answer 404 again later, its 180 days start from then.
        _github.Issues.Remove(142);
        _clock.Now = Now + TimeSpan.FromDays(20);
        await Make().RunAsync(default);

        Assert.True(_reports.Rows.ContainsKey(back));
        Assert.Equal(Now + TimeSpan.FromDays(20), _reports.Rows[back].MissingSince);
    }

    [Fact]
    public async Task A410ClearsTheStoredDate()
    {
        // Issues turned off answers 410: not a 404 or 301, so the run of them has ended.
        var hash = Report(142, closed: false, closedAt: null, issueExists: false);
        _github.Missing[142] = 410;
        _github.IssuesOn = false;
        _reports.Rows[hash].MissingSince = Now - TimeSpan.FromDays(200);

        await Make().RunAsync(default);

        Assert.True(_reports.Rows.ContainsKey(hash));
        Assert.Null(_reports.Rows[hash].MissingSince);
    }

    // A reply's claim taken between the run's read and its write (F4d, review note R1-1 of F4c).

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task AClaimTakenWhileTheRunGoesOnIsKeptAndASecondTryIsNotPosted(bool missing)
    {
        const string token = "tokenAAAAbbbbCCCCddddEEEEffffGGGGhhhhIIIIjjjj";
        var hash = FeedbackRequest.TokenHash(token);
        // The run either clears a stored date (the issue answers again) or stores one (it answers 404).
        _reports.Rows[hash] = new FeedbackRecord
        {
            RowKey = hash, IssueNumber = 142, Reference = "TK-142", Created = Now.AddDays(-1),
            MissingSince = missing ? null : Now - TimeSpan.FromDays(10),
        };
        _github.Issues[142] = new FakeGitHub.Issue { Title = "t", Body = "b", Labels = [] };
        var handler = new FeedbackHandler(new Attest(true), new RateLimiter(_clock), _reports, _github, new EmailKey(), _clock, _log);
        var reply = System.Text.Json.JsonSerializer.SerializeToUtf8Bytes(new { token, replyId = "replyAAAAbbbbCCCCddddEEEEffffGGGGhhhhIIIIjjjj", text = "Still happening" });
        var caller = new FeedbackHandler.Caller("203.0.113.7", "key", "assertion");

        var runAtGitHub = new TaskCompletionSource();
        var replyAtGitHub = new TaskCompletionSource();
        var commentsRead = 0;
        _github.Pause = step => step switch
        {
            "get" => runAtGitHub.Task,
            "comments" when commentsRead++ == 0 => replyAtGitHub.Task,
            _ => Task.CompletedTask,
        };

        // The run has read every record and waits on GitHub for the issue.
        var run = Make().RunAsync(default);
        Assert.False(run.IsCompleted);
        // A reply claims its answer meanwhile, and waits on GitHub for the comments.
        var first = handler.ReplyAsync("TK-142", reply, caller, default);
        Assert.False(first.IsCompleted);
        if (missing) _github.Issues.Remove(142);

        runAtGitHub.SetResult();
        await run;
        Assert.Equal(missing ? Now : null, _reports.Rows[hash].MissingSince);
        Assert.NotEqual("", _reports.Rows[hash].ReplyClaims);

        // The claim is still there, so the person's second try posts nothing.
        if (missing) _github.Issues[142] = new FakeGitHub.Issue { Title = "t", Body = "b", Labels = [] };
        Assert.Equal(503, (await handler.ReplyAsync("TK-142", reply, caller, default)).Status);
        replyAtGitHub.SetResult();
        Assert.Equal(201, (await first).Status);
        Assert.Single(_github.Issues[142].Comments);
    }

    [Fact]
    public async Task ARecordDeletedBeforeTheRunWritesItIsLeftGone()
    {
        var hash = Report(142, closed: false, closedAt: null, issueExists: false);
        _reports.BeforeReplace = () => _reports.Rows.Remove(hash);

        await Make().RunAsync(default);

        Assert.False(_reports.Rows.ContainsKey(hash));
        Assert.DoesNotContain("could not store", _log.All);
    }

    [Fact]
    public async Task AFailedReadLeavesTheStoredDateAsItWas()
    {
        var hash = Report(142, closed: false, closedAt: null, issueExists: false);
        _reports.Rows[hash].MissingSince = Now - TimeSpan.FromDays(100);
        _github.GetFails = _ => new GitHubException(500, "failed");

        await Make().RunAsync(default);

        Assert.Equal(Now - TimeSpan.FromDays(100), _reports.Rows[hash].MissingSince);
        Assert.Equal(0, _reports.Replaced);
    }

    [Fact]
    public async Task AFailureToStoreTheDateKeepsTheRecordAndIsLoggedWithTheReferenceOnly()
    {
        var hash = Report(142, closed: false, closedAt: null, issueExists: false);
        var expired = Report(143, closed: true, closedAt: Now - TimeSpan.FromDays(200));
        _reports.ReplaceFails = new RequestFailedException(500, "hash142 hmac142 quoted");

        var outcome = await Make().RunAsync(default);

        Assert.True(_reports.Rows.ContainsKey(hash));
        Assert.Null(_reports.Rows[hash].MissingSince);
        Assert.False(_reports.Rows.ContainsKey(expired));
        Assert.Equal(1, outcome.Reports);
        Assert.Contains("TK-142", _log.All);
        Assert.DoesNotContain("hash142", _log.All);
        Assert.DoesNotContain("hmac142", _log.All);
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
    public async Task TheTableStoreKeepsTheCursorInItsOwnPartition()
    {
        var table = new QueryTable();
        var store = new TableFeedbackStore(table);
        await store.AddAsync(new FeedbackRecord { RowKey = "r1", IssueNumber = 1, Reference = "TK-1" }, default);

        Assert.Null(await store.CursorAsync(default));
        await store.SaveCursorAsync("r1", default);
        await store.SaveCursorAsync("r2", default);
        Assert.Equal("r2", await store.CursorAsync(default));
        // The cursor is not a report.
        Assert.Equal(["r1"], (await store.AllAsync(default)).Select(r => r.RowKey));

        await store.DeleteAsync("r1", default);
        Assert.Equal(["retention:cursor"], table.Rows.Keys);
    }

    [Fact]
    public async Task TheTableStoreReplacesAListedRecordOnlyIfUnchangedSinceItWasListed()
    {
        // Retention writes over a record it listed, by that record's ETag (F4d, review note R1-5).
        var table = new QueryTable();
        var store = new TableFeedbackStore(table);
        await store.AddAsync(new FeedbackRecord { RowKey = "r1", IssueNumber = 1, Reference = "TK-1" }, default);

        var listed = Assert.Single(await store.AllAsync(default));
        Assert.NotEqual(default, listed.ETag);
        table.Touch("report:r1");
        listed.MissingSince = Now;
        Assert.False(await store.ReplaceAsync(listed, default));

        var again = Assert.Single(await store.AllAsync(default));
        again.MissingSince = Now;
        Assert.True(await store.ReplaceAsync(again, default));
        Assert.Equal(Now, ((FeedbackRecord)table.Rows["report:r1"].Entity).MissingSince);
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

        public override Task<Response> UpsertEntityAsync<T>(T entity, TableUpdateMode mode = TableUpdateMode.Merge, CancellationToken cancellationToken = default)
        {
            Rows[Id(entity.PartitionKey, entity.RowKey)] = (entity, new ETag((++_version).ToString()));
            return Task.FromResult<Response>(new Answer(204));
        }

        public override Task<Response> UpdateEntityAsync<T>(T entity, ETag ifMatch, TableUpdateMode mode = TableUpdateMode.Merge, CancellationToken cancellationToken = default)
        {
            var id = Id(entity.PartitionKey, entity.RowKey);
            if (!Rows.TryGetValue(id, out var held)) throw new RequestFailedException(404, "Not there.");
            if (ifMatch != ETag.All && ifMatch != held.ETag) throw new RequestFailedException(412, "Changed.");
            Rows[id] = (entity, new ETag((++_version).ToString()));
            return Task.FromResult<Response>(new Answer(204));
        }

        public override AsyncPageable<T> QueryAsync<T>(Expression<Func<T, bool>> filter, int? maxPerPage = null, IEnumerable<string>? select = null, CancellationToken cancellationToken = default)
        {
            // Every row reads as T, whatever kind it is, as the table hands back any row's
            // properties as the type asked for: only the filter keeps the partitions apart.
            var matches = TableFilter.Compile(filter);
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

        public override Task<NullableResponse<T>> GetEntityIfExistsAsync<T>(string partitionKey, string rowKey, IEnumerable<string>? select = null, CancellationToken cancellationToken = default)
        {
            if (Rows.TryGetValue(Id(partitionKey, rowKey), out var held) && held.Entity is T found)
            {
                found.ETag = held.ETag;
                return Task.FromResult((NullableResponse<T>)Response.FromValue(found, new Answer(200)));
            }
            return Task.FromResult<NullableResponse<T>>(new Missing<T>());
        }

        /// Adds and deletes within one partition, all or nothing, as Azure Tables does.
        public override Task<Response<IReadOnlyList<Response>>> SubmitTransactionAsync(IEnumerable<TableTransactionAction> transactionActions, CancellationToken cancellationToken = default)
        {
            var actions = transactionActions.ToList();
            if (actions.Select(a => a.Entity.PartitionKey).Distinct().Count() != 1) throw new RequestFailedException(400, "One partition only.");
            foreach (var action in actions)
            {
                var id = Id(action.Entity.PartitionKey, action.Entity.RowKey);
                switch (action.ActionType)
                {
                    case TableTransactionActionType.Add when Rows.ContainsKey(id):
                        throw new RequestFailedException(409, "There already.");
                    case TableTransactionActionType.Delete when !Rows.ContainsKey(id):
                        throw new RequestFailedException(404, "Not there.");
                    case TableTransactionActionType.Delete when action.ETag != ETag.All && action.ETag != Rows[id].ETag:
                        throw new RequestFailedException(412, "Changed.");
                    case TableTransactionActionType.Add or TableTransactionActionType.Delete:
                        break;
                    default:
                        throw new NotSupportedException();
                }
            }
            foreach (var action in actions)
            {
                var id = Id(action.Entity.PartitionKey, action.Entity.RowKey);
                if (action.ActionType == TableTransactionActionType.Delete) Rows.Remove(id);
                else Rows[id] = (action.Entity, new ETag((++_version).ToString()));
            }
            return Task.FromResult(Response.FromValue<IReadOnlyList<Response>>([.. actions.Select(_ => (Response)new Answer(204))], new Answer(202)));
        }
    }

    sealed class Missing<T> : NullableResponse<T>
    {
        public override bool HasValue => false;
        public override T? Value => default;
        public override Response GetRawResponse() => new Answer(404);
    }
}
