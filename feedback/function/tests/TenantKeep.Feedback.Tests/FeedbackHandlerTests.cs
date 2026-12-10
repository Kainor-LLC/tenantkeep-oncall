using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Kainor.TenantKeep.Feedback;

namespace Kainor.TenantKeep.Feedback.Tests;

public sealed class FeedbackHandlerTests
{
    const string Token = "tokenAAAAbbbbCCCCddddEEEEffffGGGGhhhhIIIIjjjj";
    const string ReplyId = "replyAAAAbbbbCCCCddddEEEEffffGGGGhhhhIIIIjjjj";
    const string OtherToken = "otherAAAAbbbbCCCCddddEEEEffffGGGGhhhhIIIIjjj";
    const string Email = "Person.Name@Example.invalid";
    const string Text = "The device list stops at 50. @someone #12 ```not markup``` look";
    const string Address = "203.0.113.7";

    readonly FakeGitHub _github = new();
    readonly MemoryStore _store = new();
    readonly CapturedLog _log = new();
    readonly Clock _clock = new(new DateTimeOffset(2026, 12, 7, 12, 0, 0, TimeSpan.Zero));

    FeedbackHandler Handler(bool genuine = true, RateLimiter? limiter = null) =>
        new(new Attest(genuine), limiter ?? new RateLimiter(_clock), _store, _github, new EmailKey(), _clock, _log);

    /// A caller at an address, with a key of its own unless the test names one.
    static FeedbackHandler.Caller From(string address = Address, string? key = null) => new(address, key ?? "key-" + address, "assertion");

    static byte[] Body(object value) => JsonSerializer.SerializeToUtf8Bytes(value);

    static byte[] SendBody(string kind = "bug", string text = Text, string? report = null, string? email = Email, string token = Token) =>
        Body(new { kind, text, report, email, token });

    static JsonElement Json(FeedbackHandler.Answer answer) => JsonDocument.Parse(answer.Body).RootElement;

    [Fact]
    public async Task SendCreatesAnIssueWithTheKindLabelAndEverySection()
    {
        var answer = await Handler().SendAsync(SendBody(kind: "feature"), From(), default);

        Assert.Equal(201, answer.Status);
        Assert.Equal("TK-142", Json(answer).GetProperty("reference").GetString());
        var issue = Assert.Single(_github.Issues).Value;
        Assert.Equal(["feature"], issue.Labels);
        Assert.StartsWith("Feature request: The device list stops at 50.", issue.Title);
        foreach (var section in new[] { "### Kind\n\nFeature request", "### Text\n\n", "### Reply Email\n\n", "### Diagnostic Report\n\nNot attached." })
            Assert.Contains(section, issue.Body);
        Assert.Contains(Email, issue.Body);
    }

    [Theory]
    [InlineData("bug", "bug")]
    [InlineData("question", "question")]
    [InlineData("security", "security")]
    public async Task EachKindHasItsLabel(string kind, string label)
    {
        await Handler().SendAsync(SendBody(kind: kind), From(), default);
        Assert.Equal([label], Assert.Single(_github.Issues).Value.Labels);
    }

    [Fact]
    public async Task WhatThePersonWroteIsFencedSoItCannotMentionOrLink()
    {
        await Handler().SendAsync(SendBody(), From(), default);
        var body = Assert.Single(_github.Issues).Value.Body;

        // The text holds a run of three backticks, so its fence is four long and the text sits
        // inside it, whole.
        Assert.Contains("````text\n" + Text + "\n````", body);
        Assert.DoesNotContain("@someone", body.Replace("````text\n" + Text + "\n````", ""));
    }

    [Fact]
    public async Task TheTokensHashIsStoredAndNeverTheToken()
    {
        await Handler().SendAsync(SendBody(), From(), default);

        var record = Assert.Single(_store.Rows).Value;
        Assert.Equal(Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(Token))), record.RowKey);
        Assert.Equal(142, record.IssueNumber);
        Assert.Equal("TK-142", record.Reference);
        Assert.Equal(_clock.Now, record.Created);
        Assert.DoesNotContain(Token, Stored(record));
        Assert.DoesNotContain(Text, Stored(record));
    }

    [Fact]
    public async Task TheEmailsHmacIsStoredAndNeverTheEmail()
    {
        await Handler().SendAsync(SendBody(), From(), default);

        var record = Assert.Single(_store.Rows).Value;
        var expected = Convert.ToHexStringLower(HMACSHA256.HashData(EmailKey.Bytes, Encoding.UTF8.GetBytes(Email.ToLowerInvariant())));
        Assert.Equal(expected, record.EmailHmac);
        Assert.DoesNotContain(Email, Stored(record), StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("example.invalid", Stored(record), StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task NoEmailStoresNoHmac()
    {
        await Handler().SendAsync(SendBody(email: null), From(), default);
        Assert.Equal("", Assert.Single(_store.Rows).Value.EmailHmac);
        Assert.Contains("### Reply Email\n\nNone given.", Assert.Single(_github.Issues).Value.Body);
    }

    /// Every property of the record as it would be written to the table.
    static string Stored(FeedbackRecord record) =>
        string.Join("\n", typeof(FeedbackRecord).GetProperties().Select(p => p.GetValue(record)?.ToString()));

    [Fact]
    public async Task AReportIsPostedInCommentsGitHubTakes()
    {
        var report = new string('q', FeedbackRequest.ReportBytes);
        var answer = await Handler().SendAsync(SendBody(report: report), From(), default);

        Assert.Equal(201, answer.Status);
        Assert.True(Json(answer).GetProperty("reportAttached").GetBoolean());
        var issue = Assert.Single(_github.Issues).Value;
        Assert.Contains("### Diagnostic Report\n\nIn the comments below.", issue.Body);
        Assert.DoesNotContain("qqqq", issue.Body);
        Assert.Equal(4, issue.Comments.Count);
        Assert.All(issue.Comments, c => Assert.True(c.Body.Length < 65_536));
        Assert.Equal(report.Length, issue.Comments.Sum(c => c.Body.Count(ch => ch == 'q')));
        Assert.Contains("(1 of 4)", issue.Comments[0].Body);
    }

    [Fact]
    public async Task AReportThatCannotBeAttachedStillAnswersWithTheReference()
    {
        _github.Fails = step => step == "comment" ? new GitHubException(502, "refused") : null;
        var answer = await Handler().SendAsync(SendBody(report: "a short report"), From(), default);

        Assert.Equal(201, answer.Status);
        Assert.False(Json(answer).GetProperty("reportAttached").GetBoolean());
        Assert.Single(_store.Rows);
    }

    [Fact]
    public async Task TextOverFiveThousandCharactersIsRefused()
    {
        var handler = Handler();
        // Five thousand characters as a person counts them, each two UTF-16 units: taken.
        var ok = await handler.SendAsync(SendBody(text: string.Concat(Enumerable.Repeat("\U0001F600", 5000))), From(), default);
        Assert.Equal(201, ok.Status);

        var over = await handler.SendAsync(SendBody(text: new string('x', 5001), token: OtherToken), From(), default);
        Assert.Equal(413, over.Status);
        Assert.Equal("text_too_long", Json(over).GetProperty("error").GetString());
        Assert.Single(_github.Issues);
    }

    [Fact]
    public async Task AReportOver200KBIsRefused()
    {
        var answer = await Handler().SendAsync(SendBody(report: new string('r', FeedbackRequest.ReportBytes + 1)), From(), default);
        Assert.Equal(413, answer.Status);
        Assert.Equal("report_too_large", Json(answer).GetProperty("error").GetString());
        Assert.Empty(_github.Issues);
        Assert.Empty(_store.Rows);
    }

    [Fact]
    public async Task ABodyOverTheLimitIsRefusedBeforeAnythingElse()
    {
        var attest = new Attest(true);
        var handler = new FeedbackHandler(attest, new RateLimiter(_clock), _store, _github, new EmailKey(), _clock, _log);
        var answer = await handler.SendAsync(new byte[FeedbackRequest.BodyLimit + 1], From(), default);
        Assert.Equal(413, answer.Status);
        Assert.Empty(attest.Asked);
        Assert.Equal(0, _github.Opened);
    }

    [Fact]
    public async Task ACallerOverItsLimitIsRefusedAndOthersAreNot()
    {
        var handler = Handler();
        for (var i = 0; i < RateLimiter.SendPerKey; i++)
            Assert.Equal(201, (await handler.SendAsync(SendBody(token: Token[..^2] + i.ToString("00")), From(), default)).Status);

        var limited = await handler.SendAsync(SendBody(token: OtherToken), From(), default);
        Assert.Equal(429, limited.Status);
        Assert.NotNull(limited.RetryAfter);
        Assert.Equal(RateLimiter.SendPerKey, _github.Issues.Count);

        Assert.Equal(201, (await handler.SendAsync(SendBody(token: OtherToken), From("198.51.100.9"), default)).Status);

        _clock.Now = _clock.Now.AddSeconds(RateLimiter.WindowSeconds);
        Assert.Equal(201, (await handler.SendAsync(SendBody(token: OtherToken[..^1] + "Z"), From(), default)).Status);
    }

    [Fact]
    public async Task OneCallerPastItsLimitDoesNotUseUpTheServicesCeiling()
    {
        var handler = Handler();
        for (var i = 0; i < RateLimiter.SendPerService; i++) await handler.SendAsync(Encoding.UTF8.GetBytes("x"), From(), default);

        Assert.Equal(201, (await handler.SendAsync(SendBody(), From("198.51.100.9"), default)).Status);
    }

    [Fact]
    public async Task SendsAppAttestRefusesDoNotUseUpTheServicesCeiling()
    {
        var limiter = new RateLimiter(_clock);
        var refused = Handler(genuine: false, limiter: limiter);
        for (var i = 0; i < RateLimiter.SendPerService; i++)
            Assert.Equal(401, (await refused.SendAsync(SendBody(), From("10.0." + i / 250 + "." + i % 250), default)).Status);

        Assert.Equal(201, (await Handler(limiter: limiter).SendAsync(SendBody(), From("198.51.100.9"), default)).Status);
    }

    [Fact]
    public async Task TheServicesCeilingStillHoldsAcrossCallers()
    {
        var handler = Handler();
        for (var i = 0; i < RateLimiter.SendPerService; i++)
            Assert.Equal(201, (await handler.SendAsync(SendBody(token: Token[..^3] + i.ToString("000")), From("10.1." + i / 250 + "." + i % 250), default)).Status);

        var over = await handler.SendAsync(SendBody(token: OtherToken), From("198.51.100.9"), default);
        Assert.Equal(429, over.Status);
        Assert.Equal(RateLimiter.SendPerService, _github.Issues.Count);
    }

    [Fact]
    public async Task RepliesAndThreadsHaveTheirOwnLimits()
    {
        var limiter = new RateLimiter(_clock);
        var handler = Handler(limiter: limiter);
        for (var i = 0; i < RateLimiter.ThreadsPerKey; i++) await handler.ThreadsAsync(Token, From(), default);
        Assert.Equal(429, (await handler.ThreadsAsync(Token, From(), default)).Status);

        for (var i = 0; i < RateLimiter.ReplyPerKey; i++) await handler.ReplyAsync("TK-1", Body(new { token = Token, replyId = ReplyId, text = "x" }), From(), default);
        Assert.Equal(429, (await handler.ReplyAsync("TK-1", Body(new { token = Token, replyId = ReplyId, text = "x" }), From(), default)).Status);
    }

    [Fact]
    public async Task AppAttestIsGivenEachCallsRequestAndWhatItSigns()
    {
        var attest = new Attest(true);
        var handler = new FeedbackHandler(attest, new RateLimiter(_clock), _store, _github, new EmailKey(), _clock, _log);
        var body = SendBody();
        await handler.SendAsync(body, new FeedbackHandler.Caller(Address, "the-key", "the-assertion"), default);
        await handler.ThreadsAsync(Token + "," + OtherToken, From(), default);
        var reply = Body(new { token = Token, replyId = ReplyId, text = "x" });
        await handler.ReplyAsync("TK-142", reply, From(), default);

        Assert.Equal(3, attest.Asked.Count);
        Assert.Equal(("the-key", "the-assertion", "POST /feedback"), (attest.Asked[0].KeyId, attest.Asked[0].Assertion, attest.Asked[0].Request));
        Assert.Equal(body, attest.Asked[0].Signed);
        // The tokens are what a threads call signs, so an assertion made for one set of tokens
        // cannot read another's.
        Assert.Equal("GET /feedback/threads", attest.Asked[1].Request);
        Assert.Equal(Encoding.UTF8.GetBytes(Token + "," + OtherToken), attest.Asked[1].Signed);
        Assert.Equal("POST /feedback/threads/TK-142/reply", attest.Asked[2].Request);
        Assert.Equal(reply, attest.Asked[2].Signed);
    }

    [Fact]
    public async Task ATokenAlreadyInUseOpensNoSecondIssue()
    {
        var handler = Handler();
        await handler.SendAsync(SendBody(), From(), default);
        var again = await handler.SendAsync(SendBody(), From(), default);
        Assert.Equal(409, again.Status);
        Assert.Single(_github.Issues);
    }

    [Fact]
    public async Task ACallerThatGoesAwayAfterTheIssueIsOpenedStillLeavesItsRecord()
    {
        using var cancel = new CancellationTokenSource();
        _github.AfterCreate = cancel.Cancel;
        await Handler().SendAsync(SendBody(report: "a short report"), From(), cancel.Token);

        var record = Assert.Single(_store.Rows).Value;
        Assert.Equal(142, record.IssueNumber);
        Assert.Single(_github.Issues[142].Comments, c => c.Body.StartsWith(FeedbackRequest.ReportMarker));
        _github.AfterCreate = () => { };
        Assert.Equal(409, (await Handler().SendAsync(SendBody(), From(), default)).Status);
        Assert.Single(_github.Issues);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task AnIssueWhoseRecordCannotBeStoredSaysSo(bool timedOut)
    {
        _store.AddFails = timedOut ? new TaskCanceledException("table timed out") : new InvalidOperationException("table refused");
        var answer = await Handler().SendAsync(SendBody(), From(), default);

        Assert.Equal(503, answer.Status);
        Assert.Empty(_store.Rows);
        Assert.Equal(FeedbackRequest.OrphanNotStored, Assert.Single(_github.Issues[142].Comments).Body);
        Assert.Contains("TK-142", _log.All);
    }

    [Fact]
    public async Task AnIssueThatLostARaceForItsTokenSaysSo()
    {
        _store.AddTaken = true;
        var answer = await Handler().SendAsync(SendBody(), From(), default);

        Assert.Equal(409, answer.Status);
        Assert.Equal(FeedbackRequest.OrphanTokenTaken, Assert.Single(_github.Issues[142].Comments).Body);
    }

    [Fact]
    public async Task AFailedOrphanMarkIsLoggedAndTheAnswerStands()
    {
        _store.AddFails = new InvalidOperationException("table refused");
        _github.Fails = step => step == "comment" ? new GitHubException(502, "refused") : null;
        var answer = await Handler().SendAsync(SendBody(), From(), default);

        Assert.Equal(503, answer.Status);
        Assert.Contains("TK-142 could not be marked", _log.All);
    }

    [Theory]
    [InlineData("""{"kind":"bug","text":"a\ud800b","token":"tokenAAAAbbbbCCCCddddEEEEffffGGGGhhhhIIIIjjjj"}""")]
    [InlineData("""{"kind":"bug","text":"hi","token":"tokenAAAAbbbbCCCCddddEEEEffffGGGGhhhhIIIIjjjj","email":"a\udc00@example.invalid"}""")]
    [InlineData("""{"kind":"bug","text":"hi","token":"tokenAAAAbbbbCCCCddddEEEEffffGGGGhhhhIIIIjjjj","report":"\ud800"}""")]
    public async Task ASendWithAnUnreadableStringIsABadRequest(string body)
    {
        var answer = await Handler().SendAsync(Encoding.UTF8.GetBytes(body), From(), default);
        Assert.Equal(400, answer.Status);
        Assert.Equal("bad_request", Json(answer).GetProperty("error").GetString());
        Assert.Empty(_github.Issues);
    }

    [Fact]
    public async Task AReplyWithAnUnreadableStringIsABadRequest()
    {
        await Sent(Token);
        var body = """{"token":"TOKEN","replyId":"REPLY","text":"a\ud800"}""".Replace("TOKEN", Token).Replace("REPLY", ReplyId);
        var answer = await Handler().ReplyAsync("TK-142", Encoding.UTF8.GetBytes(body), From(), default);
        Assert.Equal(400, answer.Status);
        Assert.Empty(_github.Issues[142].Comments);
    }

    [Fact]
    public async Task ATitleOfLongCharactersStaysWithinGitHubsLimit()
    {
        var longCharacter = "e" + new string('́', 9);
        await Handler().SendAsync(SendBody(text: string.Concat(Enumerable.Repeat(longCharacter, 100))), From(), default);

        var title = Assert.Single(_github.Issues).Value.Title;
        Assert.True(title.Length <= 256, $"title is {title.Length} UTF-16 units");
        Assert.EndsWith(longCharacter + "…", title);
    }

    // F2's review, R2-2: a first line under 80 characters but over 200 UTF-16 units is cut by
    // the units rule alone, so this fails without that rule.
    [Fact]
    public void AFirstLineOfFewCharactersButManyUnitsIsCutAt200Units()
    {
        var longCharacter = "e" + new string((char)0x0301, 9);
        var thirty = string.Concat(Enumerable.Repeat(longCharacter, 30));

        var title = FeedbackRequest.Title(new SendRequest(FeedbackKind.Bug, thirty, null, null, Token));

        Assert.Equal("Bug: " + string.Concat(Enumerable.Repeat(longCharacter, 19)) + "…", title);
        Assert.True(title.Length <= 256, $"title is {title.Length} UTF-16 units");
    }

    [Fact]
    public void ATitleIsTheFirstLineCutToEightyCharacters()
    {
        Assert.Equal("Bug: The device list stops at 50.", FeedbackRequest.Title(new SendRequest(FeedbackKind.Bug, "The device list stops at 50.\nMore", null, null, Token)));
        var eighty = new string('a', 80);
        Assert.Equal("Bug: " + eighty, FeedbackRequest.Title(new SendRequest(FeedbackKind.Bug, eighty, null, null, Token)));
        Assert.Equal("Bug: " + new string('a', 79) + "…", FeedbackRequest.Title(new SendRequest(FeedbackKind.Bug, eighty + "a", null, null, Token)));
    }

    [Theory]
    [InlineData("""{"kind":"praise","text":"hi","token":"tokenAAAAbbbbCCCCddddEEEEffffGGGGhhhhIIIIjjjj"}""")]
    [InlineData("""{"kind":"bug","text":"   ","token":"tokenAAAAbbbbCCCCddddEEEEffffGGGGhhhhIIIIjjjj"}""")]
    [InlineData("""{"kind":"bug","text":"hi","token":"short"}""")]
    [InlineData("""{"kind":"bug","text":"hi","token":"tokenAAAAbbbbCCCCddddEEEEffffGGGGhhhhIIIIjjjj","email":"not an email"}""")]
    [InlineData("""[1,2]""")]
    [InlineData("""not json""")]
    public async Task AMalformedSendIsRefused(string body)
    {
        var answer = await Handler().SendAsync(Encoding.UTF8.GetBytes(body), From(), default);
        Assert.Equal(400, answer.Status);
        Assert.Empty(_github.Issues);
    }

    [Fact]
    public async Task WhenGitHubFailsNothingIsStored()
    {
        _github.Fails = step => step == "create" ? new GitHubException(502, "refused") : null;
        var answer = await Handler().SendAsync(SendBody(), From(), default);
        Assert.Equal(503, answer.Status);
        Assert.Empty(_store.Rows);
    }

    async Task<int> Sent(string token)
    {
        var answer = await Handler().SendAsync(SendBody(token: token), From("192.0.2." + token.Length), default);
        return int.Parse(Json(answer).GetProperty("reference").GetString()!.AsSpan(3));
    }

    [Fact]
    public async Task ThreadsShowMembersCommentsAndThePersonsOwnRepliesOnly()
    {
        var issue = await Sent(Token);
        var comments = _github.Issues[issue].Comments;
        var at = DateTimeOffset.UnixEpoch;
        comments.Add(new GitHubComment("Thanks, looking at it.", at, "OWNER", null));
        comments.Add(new GitHubComment("Fixed in the next build.", at, "MEMBER", null));
        comments.Add(new GitHubComment("/public The device list stops early.", at, "OWNER", null));
        comments.Add(new GitHubComment("I have this too", at, "NONE", null));
        comments.Add(new GitHubComment("A collaborator's note", at, "COLLABORATOR", null));
        comments.Add(new GitHubComment("Publish check: clean", at, "NONE", 15368));
        comments.Add(new GitHubComment(FeedbackRequest.ReportMarker + "\nreport", at, "NONE", FakeGitHub.OurApp));
        comments.Add(new GitHubComment(FeedbackRequest.ReplyBody("Still happening on 2.1"), at, "NONE", FakeGitHub.OurApp));
        comments.Add(new GitHubComment(FeedbackRequest.ReplyBody("forged by another app"), at, "NONE", 15368));

        var answer = await Handler().ThreadsAsync(Token, From(), default);

        Assert.Equal(200, answer.Status);
        var thread = Assert.Single(Json(answer).GetProperty("threads").EnumerateArray());
        Assert.Equal("TK-142", thread.GetProperty("reference").GetString());
        Assert.Equal("received", thread.GetProperty("status").GetString());
        var replies = thread.GetProperty("replies").EnumerateArray().Select(r => (r.GetProperty("from").GetString(), r.GetProperty("text").GetString())).ToList();
        Assert.Equal([("kainor", "Thanks, looking at it."), ("kainor", "Fixed in the next build."), ("you", "Still happening on 2.1")], replies);
    }

    [Theory]
    [InlineData(false, null, new string[0], "received")]
    [InlineData(false, null, new[] { "bug", "status:planned" }, "planned")]
    [InlineData(false, null, new[] { "status:in-progress" }, "inProgress")]
    [InlineData(false, null, new[] { "status:wont-do" }, "wontDo")]
    [InlineData(true, "completed", new string[0], "done")]
    [InlineData(true, "not_planned", new string[0], "wontDo")]
    public async Task ThreadsSayTheStatus(bool closed, string? reason, string[] labels, string status)
    {
        var issue = await Sent(Token);
        _github.Issues[issue].Closed = closed;
        _github.Issues[issue].StateReason = reason;
        _github.Issues[issue].Labels.AddRange(labels);

        var answer = await Handler().ThreadsAsync(Token, From(), default);
        Assert.Equal(status, Json(answer).GetProperty("threads")[0].GetProperty("status").GetString());
    }

    [Fact]
    public async Task ThreadsSkipUnknownTokensAndSayWhenAnIssueIsGone()
    {
        var first = await Sent(Token);
        await Sent(OtherToken);
        _github.Issues.Remove(first);

        var unknown = "unknownAAAAbbbbCCCCddddEEEEffffGGGGhhhhIIIIj";
        var answer = await Handler().ThreadsAsync($"{Token}, {unknown},{OtherToken}", From(), default);

        var threads = Json(answer).GetProperty("threads").EnumerateArray().Select(t => (t.GetProperty("reference").GetString(), t.GetProperty("status").GetString())).ToList();
        Assert.Equal([("TK-142", "unavailable"), ("TK-143", "received")], threads);
    }

    [Fact]
    public async Task ThreadsForTokensNobodyHoldsDoNotOpenGitHub()
    {
        var answer = await Handler().ThreadsAsync(Token, From(), default);
        Assert.Equal(200, answer.Status);
        Assert.Empty(Json(answer).GetProperty("threads").EnumerateArray());
        Assert.Equal(0, _github.Opened);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("short")]
    public async Task ThreadsRefuseAMissingOrMalformedTokenHeader(string? header)
    {
        Assert.Equal(400, (await Handler().ThreadsAsync(header, From(), default)).Status);
    }

    [Fact]
    public async Task ThreadsRefuseMoreThanFiftyTokens()
    {
        var many = string.Join(",", Enumerable.Range(0, FeedbackRequest.MaxTokens + 1).Select(i => Token[..^3] + i.ToString("000")));
        Assert.Equal(400, (await Handler().ThreadsAsync(many, From(), default)).Status);
    }

    [Fact]
    public async Task AReplyIsPostedAsTheAppsCommentAndShowsInTheThread()
    {
        var issue = await Sent(Token);
        var answer = await Handler().ReplyAsync("tk-142", Body(new { token = Token, replyId = ReplyId, text = "It is @everyone's problem" }), From(), default);

        Assert.Equal(201, answer.Status);
        var comment = Assert.Single(_github.Issues[issue].Comments);
        Assert.StartsWith(FeedbackRequest.ReplyMarker, comment.Body);
        Assert.Contains("```text\nIt is @everyone's problem\n```", comment.Body);

        var thread = Json(await Handler().ThreadsAsync(Token, From(), default)).GetProperty("threads")[0];
        Assert.Equal("It is @everyone's problem", thread.GetProperty("replies")[0].GetProperty("text").GetString());
    }

    [Fact]
    public async Task AReplyTriedAgainWithTheSameReplyIdIsNotPostedTwice()
    {
        var issue = await Sent(Token);
        var reply = Body(new { token = Token, replyId = ReplyId, text = "Still happening" });

        Assert.Equal(201, (await Handler().ReplyAsync("TK-142", reply, From(), default)).Status);
        // The phone lost that answer and tries the same answer again.
        var again = await Handler().ReplyAsync("TK-142", reply, From(), default);
        Assert.Equal(409, again.Status);
        Assert.Equal("reply_used", Json(again).GetProperty("error").GetString());
        var comment = Assert.Single(_github.Issues[issue].Comments);
        Assert.Contains(FeedbackRequest.TokenHash(ReplyId), comment.Body);
        Assert.DoesNotContain(ReplyId, comment.Body);

        // Another answer, even with the same words, is posted.
        var other = Body(new { token = Token, replyId = "otherReplyAAAAbbbbCCCCddddEEEEffffGGGGhhhhII", text = "Still happening" });
        Assert.Equal(201, (await Handler().ReplyAsync("TK-142", other, From(), default)).Status);
        Assert.Equal(2, _github.Issues[issue].Comments.Count);
        var thread = Json(await Handler().ThreadsAsync(Token, From(), default)).GetProperty("threads")[0];
        Assert.Equal(["Still happening", "Still happening"], thread.GetProperty("replies").EnumerateArray().Select(r => r.GetProperty("text").GetString()));
    }

    [Fact]
    public async Task OnlyTheServicesOwnCommentCountsAsTheReplyAlreadyPosted()
    {
        var issue = await Sent(Token);
        var at = DateTimeOffset.UnixEpoch;
        // The same hidden line in a comment by another app or by a person is not the service's.
        _github.Issues[issue].Comments.Add(new GitHubComment(FeedbackRequest.ReplyBody("copied", ReplyId), at, "NONE", 15368));
        _github.Issues[issue].Comments.Add(new GitHubComment(FeedbackRequest.ReplyBody("copied", ReplyId), at, "OWNER", null));
        // A reply the service posted before replies carried an ID.
        _github.Issues[issue].Comments.Add(new GitHubComment(FeedbackRequest.ReplyBody("older"), at, "NONE", FakeGitHub.OurApp));

        Assert.Equal(201, (await Handler().ReplyAsync("TK-142", Body(new { token = Token, replyId = ReplyId, text = "x" }), From(), default)).Status);
        Assert.Equal(4, _github.Issues[issue].Comments.Count);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("short")]
    [InlineData("has spaces AAAAbbbbCCCCddddEEEEffffGGGGhhhhIIIIjjjj")]
    public async Task AReplyWithoutAUsableReplyIdIsABadRequest(string? replyId)
    {
        await Sent(Token);
        var answer = await Handler().ReplyAsync("TK-142", Body(new { token = Token, replyId, text = "x" }), From(), default);
        Assert.Equal(400, answer.Status);
        Assert.Equal("bad_request", Json(answer).GetProperty("error").GetString());
        Assert.Empty(_github.Issues[142].Comments);
    }

    [Fact]
    public async Task AReplyWhoseCommentsCannotBeReadIsNotPosted()
    {
        await Sent(Token);
        _github.Fails = step => step == "comments" ? new GitHubException(500, "no") : null;
        Assert.Equal(503, (await Handler().ReplyAsync("TK-142", Body(new { token = Token, replyId = ReplyId, text = "x" }), From(), default)).Status);
        Assert.Empty(_github.Issues[142].Comments);
    }

    // A slow GitHub (F4c, review note R1-1 of F4b): the phone gives up after 30 seconds and the
    // person taps again while the first try is still on its way to GitHub.

    [Theory]
    [InlineData("comments")]
    [InlineData("comment")]
    public async Task ASecondTryWhileTheFirstIsStillWithGitHubIsNotPosted(string step)
    {
        var issue = await Sent(Token);
        var reply = Body(new { token = Token, replyId = ReplyId, text = "Still happening" });
        var github = new TaskCompletionSource();
        var held = 0;
        _github.Pause = s => s == step && held++ == 0 ? github.Task : Task.CompletedTask;

        var first = Handler().ReplyAsync("TK-142", reply, From(), default);
        Assert.False(first.IsCompleted, "the first try is held at GitHub");
        var second = await Handler().ReplyAsync("TK-142", reply, From(), default);
        Assert.Equal(503, second.Status);
        Assert.Equal("unavailable", Json(second).GetProperty("error").GetString());
        Assert.Empty(_github.Issues[issue].Comments);

        github.SetResult();
        Assert.Equal(201, (await first).Status);
        Assert.Single(_github.Issues[issue].Comments);

        // Once the first has posted, a third try is told it is posted, without asking GitHub.
        var opened = _github.Opened;
        var third = await Handler().ReplyAsync("TK-142", reply, From(), default);
        Assert.Equal(409, third.Status);
        Assert.Equal("reply_used", Json(third).GetProperty("error").GetString());
        Assert.Equal(opened, _github.Opened);
        Assert.Single(_github.Issues[issue].Comments);
    }

    [Fact]
    public async Task AClaimThatRanOutIsTakenOverAndTheTryThatHeldItDoesNotPost()
    {
        var issue = await Sent(Token);
        var reply = Body(new { token = Token, replyId = ReplyId, text = "Still happening" });
        var github = new TaskCompletionSource();
        var held = 0;
        _github.Pause = s => s == "comments" && held++ == 0 ? github.Task : Task.CompletedTask;

        var first = Handler().ReplyAsync("TK-142", reply, From(), default);
        Assert.Equal(503, (await Handler().ReplyAsync("TK-142", reply, From(), default)).Status);

        // The first try is still stuck reading the comments when its claim runs out.
        _clock.Now += FeedbackHandler.ReplyHeld;
        Assert.Equal(201, (await Handler().ReplyAsync("TK-142", reply, From(), default)).Status);
        Assert.Single(_github.Issues[issue].Comments);

        // The first try then finds the comment and posts nothing.
        github.SetResult();
        Assert.Equal(409, (await first).Status);
        Assert.Single(_github.Issues[issue].Comments);
    }

    [Fact]
    public async Task ATryThatReachesThePostTooLateDoesNotPostAndLetsItsClaimGo()
    {
        var issue = await Sent(Token);
        var reply = Body(new { token = Token, replyId = ReplyId, text = "Still happening" });
        var github = new TaskCompletionSource();
        var held = 0;
        _github.Pause = s => s == "comments" && held++ == 0 ? github.Task : Task.CompletedTask;

        var first = Handler().ReplyAsync("TK-142", reply, From(), default);
        _clock.Now += FeedbackHandler.ReplyPostBy;
        github.SetResult();
        Assert.Equal(503, (await first).Status);
        Assert.Empty(_github.Issues[issue].Comments);

        Assert.Equal(201, (await Handler().ReplyAsync("TK-142", reply, From(), default)).Status);
        Assert.Single(_github.Issues[issue].Comments);
    }

    [Theory]
    [InlineData(429)]
    [InlineData(422)]
    public async Task AnAnswerGitHubRefusedIsLetGoSoTheNextTryPostsAtOnce(int status)
    {
        var issue = await Sent(Token);
        var reply = Body(new { token = Token, replyId = ReplyId, text = "x" });
        _github.Fails = step => step == "comment" ? new GitHubException(status, "no") : null;
        Assert.Equal(503, (await Handler().ReplyAsync("TK-142", reply, From(), default)).Status);

        _github.Fails = _ => null;
        Assert.Equal(201, (await Handler().ReplyAsync("TK-142", reply, From(), default)).Status);
        Assert.Single(_github.Issues[issue].Comments);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(502)]
    public async Task AnAnswerGitHubMayHaveTakenWaitsForItsClaimThenReadsTheComments(int status)
    {
        var issue = await Sent(Token);
        var reply = Body(new { token = Token, replyId = ReplyId, text = "x" });
        // GitHub took the comment and its answer was lost.
        _github.FailsAfterComment = new GitHubException(status, "lost");
        Assert.Equal(503, (await Handler().ReplyAsync("TK-142", reply, From(), default)).Status);
        _github.FailsAfterComment = null;

        Assert.Equal(503, (await Handler().ReplyAsync("TK-142", reply, From(), default)).Status);
        _clock.Now += FeedbackHandler.ReplyHeld;
        var later = await Handler().ReplyAsync("TK-142", reply, From(), default);
        Assert.Equal(409, later.Status);
        Assert.Equal("reply_used", Json(later).GetProperty("error").GetString());
        Assert.Single(_github.Issues[issue].Comments);
    }

    [Fact]
    public async Task AnotherAnswerIsPostedWhileAnEarlierOnesClaimIsKept()
    {
        var issue = await Sent(Token);
        _github.FailsAfterComment = new GitHubException(0, "lost");
        Assert.Equal(503, (await Handler().ReplyAsync("TK-142", Body(new { token = Token, replyId = ReplyId, text = "x" }), From(), default)).Status);
        _github.FailsAfterComment = null;

        var other = Body(new { token = Token, replyId = "otherReplyAAAAbbbbCCCCddddEEEEffffGGGGhhhhII", text = "y" });
        Assert.Equal(201, (await Handler().ReplyAsync("TK-142", other, From(), default)).Status);
        Assert.Equal(2, _github.Issues[issue].Comments.Count);
    }

    // One claim for each answer, not one for the record (F4d, review note R1-4 of F4c).

    [Fact]
    public async Task ADifferentAnswerDoesNotTakeOverAnEarlierAnswersClaim()
    {
        var issue = await Sent(Token);
        var answerA = Body(new { token = Token, replyId = ReplyId, text = "First" });
        var answerB = Body(new { token = Token, replyId = "otherReplyAAAAbbbbCCCCddddEEEEffffGGGGhhhhII", text = "Second" });
        var github = new TaskCompletionSource();
        var commentsRead = 0;
        _github.Pause = s => s == "comments" && commentsRead++ == 0 ? github.Task : Task.CompletedTask;

        // A's first try claims A and is held at GitHub.
        var first = Handler().ReplyAsync("TK-142", answerA, From(), default);
        Assert.False(first.IsCompleted);
        // B has a claim of its own and is posted.
        Assert.Equal(201, (await Handler().ReplyAsync("TK-142", answerB, From(), default)).Status);
        Assert.Equal(["Second"], _github.Issues[issue].Comments.Select(c => FeedbackRequest.ReplyText(c.Body)));

        // A tried again while its first try is still with GitHub: A's claim is still A's.
        var again = await Handler().ReplyAsync("TK-142", answerA, From(), default);
        Assert.Equal(503, again.Status);
        Assert.Equal("unavailable", Json(again).GetProperty("error").GetString());
        Assert.Single(_github.Issues[issue].Comments);

        github.SetResult();
        Assert.Equal(201, (await first).Status);
        Assert.Equal(2, _github.Issues[issue].Comments.Count);

        // Both are marked posted, each on its own claim, without asking GitHub.
        var opened = _github.Opened;
        Assert.Equal(409, (await Handler().ReplyAsync("TK-142", answerA, From(), default)).Status);
        Assert.Equal(409, (await Handler().ReplyAsync("TK-142", answerB, From(), default)).Status);
        Assert.Equal(opened, _github.Opened);
        Assert.Equal(2, _github.Issues[issue].Comments.Count);
    }

    [Fact]
    public async Task ARecordKeepsClaimsForTheNewestPostedAnswersOnlyAndAnOlderOneIsStillNotPostedAgain()
    {
        var issue = await Sent(Token);
        static string Id(int n) => "answer" + n.ToString("D4") + "bbbbCCCCddddEEEEffffGGGGhhhhIIIIjjjj";
        for (var n = 0; n <= FeedbackHandler.PostedClaimsKept; n++)
        {
            _clock.Now += TimeSpan.FromMinutes(1);
            Assert.Equal(201, (await Handler().ReplyAsync("TK-142", Body(new { token = Token, replyId = Id(n), text = "Answer " + n }), From(), default)).Status);
        }
        var claims = _store.Rows[FeedbackRequest.TokenHash(Token)].ReadClaims();
        Assert.Equal(FeedbackHandler.PostedClaimsKept, claims.Count);
        Assert.All(claims, c => Assert.True(c.Posted));
        Assert.DoesNotContain(claims, c => c.Reply == FeedbackRequest.TokenHash(Id(0)));
        Assert.All(claims, c => Assert.DoesNotContain(Id(0), c.Reply));

        // The oldest answer, tried again, is found among the comments and not posted again.
        var opened = _github.Opened;
        Assert.Equal(409, (await Handler().ReplyAsync("TK-142", Body(new { token = Token, replyId = Id(0), text = "Answer 0" }), From(), default)).Status);
        Assert.Equal(opened + 1, _github.Opened);
        Assert.Equal(FeedbackHandler.PostedClaimsKept + 1, _github.Issues[issue].Comments.Count);
    }

    [Fact]
    public async Task AClaimThatRanOutWithoutBeingMarkedIsDroppedWhenAnotherAnswerClaims()
    {
        var issue = await Sent(Token);
        // GitHub took A and its answer was lost: A's claim stays, unmarked.
        _github.FailsAfterComment = new GitHubException(0, "lost");
        Assert.Equal(503, (await Handler().ReplyAsync("TK-142", Body(new { token = Token, replyId = ReplyId, text = "x" }), From(), default)).Status);
        _github.FailsAfterComment = null;
        Assert.Single(_store.Rows[FeedbackRequest.TokenHash(Token)].ReadClaims());

        _clock.Now += FeedbackHandler.ReplyHeld;
        Assert.Equal(201, (await Handler().ReplyAsync("TK-142", Body(new { token = Token, replyId = "otherReplyAAAAbbbbCCCCddddEEEEffffGGGGhhhhII", text = "y" }), From(), default)).Status);
        var claim = Assert.Single(_store.Rows[FeedbackRequest.TokenHash(Token)].ReadClaims());
        Assert.Equal(FeedbackRequest.TokenHash("otherReplyAAAAbbbbCCCCddddEEEEffffGGGGhhhhII"), claim.Reply);
        Assert.Equal(2, _github.Issues[issue].Comments.Count);
    }

    [Fact]
    public async Task AReplyWhoseRecordCannotBeClaimedIsNotPosted()
    {
        await Sent(Token);
        var opened = _github.Opened;
        var store = new NeverReplaced(_store);
        var handler = new FeedbackHandler(new Attest(true), new RateLimiter(_clock), store, _github, new EmailKey(), _clock, _log);
        Assert.Equal(503, (await handler.ReplyAsync("TK-142", Body(new { token = Token, replyId = ReplyId, text = "x" }), From(), default)).Status);
        Assert.Empty(_github.Issues[142].Comments);
        Assert.Equal(opened, _github.Opened);
    }

    /// Every write with an ETag is refused, as if another try wrote the record each time.
    sealed class NeverReplaced(MemoryStore inner) : IFeedbackStore
    {
        public Task<FeedbackRecord?> FindAsync(string tokenHash, CancellationToken cancel) => inner.FindAsync(tokenHash, cancel);
        public Task<bool> AddAsync(FeedbackRecord record, CancellationToken cancel) => inner.AddAsync(record, cancel);
        public Task<bool> ReplaceAsync(FeedbackRecord record, CancellationToken cancel) => Task.FromResult(false);
        public Task<IReadOnlyList<FeedbackRecord>> ByIssueAsync(int issue, CancellationToken cancel) => inner.ByIssueAsync(issue, cancel);
        public Task<IReadOnlyList<FeedbackRecord>> AllAsync(CancellationToken cancel) => inner.AllAsync(cancel);
        public Task DeleteAsync(string tokenHash, CancellationToken cancel) => inner.DeleteAsync(tokenHash, cancel);
    }

    [Fact]
    public async Task ARefusedOrLimitedCommentsReadIsUnavailableNotClosed()
    {
        // GitHub's secondary rate limit can answer 403 with neither Retry-After nor a
        // remaining count of 0 (review note R1-3 of F4b).
        var issue = await Sent(Token);
        var reply = Body(new { token = Token, replyId = ReplyId, text = "x" });
        _github.Fails = step => step == "comments" ? new GitHubException(403, "limited") : null;
        var answer = await Handler().ReplyAsync("TK-142", reply, From(), default);
        Assert.Equal(503, answer.Status);
        Assert.Equal("unavailable", Json(answer).GetProperty("error").GetString());
        Assert.Empty(_github.Issues[issue].Comments);

        _github.Fails = _ => null;
        Assert.Equal(201, (await Handler().ReplyAsync("TK-142", reply, From(), default)).Status);
    }

    [Fact]
    public async Task ThreadsSayWhetherTheIssueIsLocked()
    {
        var issue = await Sent(Token);
        await Sent(OtherToken);
        _github.Issues[issue].Locked = true;
        await Sent("goneAAAAbbbbCCCCddddEEEEffffGGGGhhhhIIIIjjjjk");
        _github.Issues.Remove(144);

        var threads = Json(await Handler().ThreadsAsync($"{Token},{OtherToken},goneAAAAbbbbCCCCddddEEEEffffGGGGhhhhIIIIjjjjk", From(), default)).GetProperty("threads");
        Assert.Equal([("TK-142", true), ("TK-143", false), ("TK-144", false)],
            threads.EnumerateArray().Select(t => (t.GetProperty("reference").GetString(), t.GetProperty("locked").GetBoolean())));
    }

    /// Loop F7e: each thread says whether its record holds a push address, an unavailable
    /// issue's too, and never the address itself.
    [Fact]
    public async Task ThreadsSayWhetherAPushAddressIsHeld()
    {
        var address = new string('a', 64);
        await Sent(Token);
        await Sent(OtherToken);
        await Sent("goneAAAAbbbbCCCCddddEEEEffffGGGGhhhhIIIIjjjjk");
        _github.Issues.Remove(144);
        foreach (var token in new[] { Token, "goneAAAAbbbbCCCCddddEEEEffffGGGGhhhhIIIIjjjjk" })
        {
            var record = _store.Rows[Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(token)))];
            record.PushToken = address;
            record.PushEnvironment = "production";
        }

        var answer = await Handler().ThreadsAsync($"{Token},{OtherToken},goneAAAAbbbbCCCCddddEEEEffffGGGGhhhhIIIIjjjjk", From(), default);
        var threads = Json(answer).GetProperty("threads");
        Assert.Equal([("TK-142", true), ("TK-143", false), ("TK-144", true)],
            threads.EnumerateArray().Select(t => (t.GetProperty("reference").GetString(), t.GetProperty("push").GetBoolean())));
        Assert.DoesNotContain(address, answer.Body);
        Assert.DoesNotContain("production", answer.Body);
    }

    [Fact]
    public async Task AReplyToAnotherReportOrWithAnUnknownTokenIsNotFound()
    {
        await Sent(Token);
        await Sent(OtherToken);

        Assert.Equal(404, (await Handler().ReplyAsync("TK-143", Body(new { token = Token, replyId = ReplyId, text = "x" }), From(), default)).Status);
        Assert.Equal(404, (await Handler().ReplyAsync("TK-142", Body(new { token = "unknownAAAAbbbbCCCCddddEEEEffffGGGGhhhhIIIIj", replyId = ReplyId, text = "x" }), From(), default)).Status);
        Assert.Equal(404, (await Handler().ReplyAsync("142", Body(new { token = Token, replyId = ReplyId, text = "x" }), From(), default)).Status);
        Assert.All(_github.Issues.Values, i => Assert.Empty(i.Comments));
    }

    [Fact]
    public async Task AReplyOverTheLimitIsRefused()
    {
        await Sent(Token);
        var answer = await Handler().ReplyAsync("TK-142", Body(new { token = Token, replyId = ReplyId, text = new string('x', 5001) }), From(), default);
        Assert.Equal(413, answer.Status);
    }

    [Fact]
    public async Task AReplyToADeletedIssueSaysItIsGone()
    {
        var issue = await Sent(Token);
        _github.Issues.Remove(issue);
        Assert.Equal(410, (await Handler().ReplyAsync("TK-142", Body(new { token = Token, replyId = ReplyId, text = "x" }), From(), default)).Status);
    }

    [Fact]
    public async Task AReplyGitHubRefusesSaysTheThreadIsClosed()
    {
        await Sent(Token);
        _github.Fails = step => step == "comment" ? new GitHubException(403, "locked") : null;
        var answer = await Handler().ReplyAsync("TK-142", Body(new { token = Token, replyId = ReplyId, text = "x" }), From(), default);
        Assert.Equal(409, answer.Status);
        Assert.Equal("thread_closed", Json(answer).GetProperty("error").GetString());
    }

    [Theory]
    [InlineData(429, 503)]
    [InlineData(301, 410)]
    public async Task AReplyGitHubRateLimitsOrMovedIsNotCalledClosed(int github, int status)
    {
        await Sent(Token);
        _github.Fails = step => step == "comment" ? new GitHubException(github, "no") : null;
        Assert.Equal(status, (await Handler().ReplyAsync("TK-142", Body(new { token = Token, replyId = ReplyId, text = "x" }), From(), default)).Status);
    }

    [Fact]
    public async Task NothingARequestCarriedReachesTheLog()
    {
        var report = "Report line: device LAPTOP-SECRET, tenant 0000-report";
        // Every step fails with a message quoting what was sent, as a client library might.
        Exception Quoting(string step) => new GitHubException(500, $"{step} failed for {Text} {Email} {Token} {report}");

        await Handler().SendAsync(SendBody(report: report), From(), default);
        _github.Fails = step => step == "comment" ? Quoting(step) : null;
        await Handler().SendAsync(SendBody(report: report, token: OtherToken), From("192.0.2.1"), default);
        await Handler().ThreadsAsync(Token, From(), default);
        await Handler().ReplyAsync("TK-142", Body(new { token = Token, replyId = ReplyId, text = Text }), From(), default);
        _github.Fails = Quoting;
        await Handler().SendAsync(SendBody(report: report, token: Token[..^1] + "Q"), From("192.0.2.2"), default);
        await Handler().ThreadsAsync(Token, From(), default);
        await Handler().ReplyAsync("TK-142", Body(new { token = Token, replyId = ReplyId, text = Text }), From(), default);
        _store.AddFails = new InvalidOperationException($"table refused {Token} {Email}");
        _github.Fails = _ => null;
        await Handler().SendAsync(SendBody(report: report, token: Token[..^1] + "R"), From("192.0.2.3"), default);

        Assert.NotEmpty(_log.Lines);
        foreach (var secret in new[] { Text, "device list", Email, "example.invalid", Token, FeedbackRequest.TokenHash(Token), ReplyId, FeedbackRequest.TokenHash(ReplyId), "LAPTOP-SECRET", "0000-report", "failed for" })
            Assert.DoesNotContain(secret, _log.All, StringComparison.OrdinalIgnoreCase);
    }
}
