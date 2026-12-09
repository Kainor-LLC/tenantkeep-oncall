using System.Net;
using System.Text;
using System.Text.Json.Nodes;

namespace Kainor.TenantKeep.FeedbackActions.Tests;

/// <summary>A stand-in for api.github.com: records each request and answers from a function.</summary>
public sealed class StubGitHub : HttpMessageHandler
{
    public readonly List<(HttpMethod Method, string Path, string? Authorization, string? Version, string? Body)> Requests = [];
    public Func<HttpMethod, string, string?, (HttpStatusCode, string)> Answer = (_, _, _) => (HttpStatusCode.OK, "{}");
    /// <summary>Thrown instead of answering, as HttpClient throws on its timeout.</summary>
    public Exception? Throw;

    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        if (Throw is not null) throw Throw;
        var body = request.Content is null ? null : await request.Content.ReadAsStringAsync(cancellationToken);
        var path = request.RequestUri!.PathAndQuery;
        Requests.Add((request.Method, path, request.Headers.Authorization?.ToString(),
            request.Headers.TryGetValues("X-GitHub-Api-Version", out var v) ? v.Single() : null, body));
        var (status, text) = Answer(request.Method, path, body);
        return new HttpResponseMessage(status) { Content = new StringContent(text, Encoding.UTF8, "application/json") };
    }
}

public sealed class GitHubRepositoryTests
{
    const string Token = "stand-in-token";
    readonly StubGitHub _stub = new();

    GitHubRepository Repo(string name = "Kainor-LLC/tenantkeep-feedback") =>
        new(new HttpClient(_stub), new Uri("https://api.github.com"), Token, name);

    static string CommentJson(long id, string login, string association, bool viaApp) =>
        new JsonObject
        {
            ["id"] = id,
            ["body"] = "comment " + id,
            ["user"] = new JsonObject { ["login"] = login },
            ["author_association"] = association,
            ["performed_via_github_app"] = viaApp ? new JsonObject { ["slug"] = "github-actions" } : null,
            ["created_at"] = "2026-12-09T12:00:00Z",
        }.ToJsonString();

    [Fact]
    public async Task EveryCallCarriesTheTokenAndThePinnedApiVersion()
    {
        await Repo().AddCommentAsync(42, "hello");

        var request = Assert.Single(_stub.Requests);
        Assert.Equal(HttpMethod.Post, request.Method);
        Assert.Equal("/repos/Kainor-LLC/tenantkeep-feedback/issues/42/comments", request.Path);
        Assert.Equal("Bearer " + Token, request.Authorization);
        Assert.Equal("2022-11-28", request.Version);
        Assert.Equal("hello", JsonNode.Parse(request.Body!)!["body"]!.GetValue<string>());
    }

    [Fact]
    public async Task CommentsArePagedAndAnAppsCommentIsMarked()
    {
        _stub.Answer = (_, path, _) => path.EndsWith("&page=1")
            ? (HttpStatusCode.OK, "[" + string.Join(',', Enumerable.Range(1, 100).Select(i => CommentJson(i, "kainor-owner", "OWNER", false))) + "]")
            : (HttpStatusCode.OK, "[" + CommentJson(101, "github-actions[bot]", "NONE", true) + "]");

        var comments = await Repo().CommentsAsync(42);

        Assert.Equal(101, comments.Count);
        Assert.Equal(2, _stub.Requests.Count);
        Assert.False(comments[0].ViaApp);
        Assert.Equal("OWNER", comments[0].Association);
        Assert.True(comments[100].ViaApp);
        Assert.Equal(Comments.WorkflowLogin, comments[100].Login);
    }

    [Fact]
    public async Task TheStateQueryReadsTheConfiguredProjectsStatus()
    {
        _stub.Answer = (_, _, _) => (HttpStatusCode.OK, Samples.Fixture("graphql-issue-state.json"));

        var state = await Repo().StateAsync(5, 3);

        Assert.NotNull(state);
        Assert.False(state.Closed);
        Assert.Equal("In progress", state.ProjectStatus);
        Assert.Contains("status:planned", state.Labels);
        var request = Assert.Single(_stub.Requests);
        Assert.Equal("/graphql", request.Path);
        var variables = JsonNode.Parse(request.Body!)!["variables"]!;
        Assert.Equal("Kainor-LLC", variables["owner"]!.GetValue<string>());
        Assert.Equal(5, variables["number"]!.GetValue<int>());
        Assert.Null((await Repo().StateAsync(5, null))!.ProjectStatus);
    }

    [Fact]
    public async Task AMissingIssueIsNullAndOtherGraphQLErrorsThrow()
    {
        _stub.Answer = (_, _, _) => (HttpStatusCode.OK, Samples.Fixture("graphql-issue-missing.json"));
        Assert.Null(await Repo().StateAsync(999, 3));

        _stub.Answer = (_, _, _) => (HttpStatusCode.OK, "{\"data\":null,\"errors\":[{\"type\":\"FORBIDDEN\",\"message\":\"Resource not accessible\"}]}");
        await Assert.ThrowsAsync<GitHubException>(() => Repo().StateAsync(5, 3));
    }

    [Fact]
    public async Task ARepositoryTheTokenCannotSeeIsAFailureNotAMissingIssue()
    {
        _stub.Answer = (_, _, _) => (HttpStatusCode.OK,
            "{\"data\":{\"repository\":null},\"errors\":[{\"type\":\"NOT_FOUND\",\"path\":[\"repository\"],\"message\":\"Could not resolve to a Repository.\"}]}");

        var e = await Assert.ThrowsAsync<GitHubException>(() => Repo().StateAsync(5, 3));

        Assert.DoesNotContain("Could not resolve", e.Message);
    }

    [Fact]
    public async Task ATimeoutAndAnAnswerThatIsNotJsonAreGitHubFailures()
    {
        _stub.Throw = new TaskCanceledException("The request was canceled due to the configured HttpClient.Timeout.");
        Assert.Equal(0, (await Assert.ThrowsAsync<GitHubException>(() => Repo().StateAsync(5, 3))).Status);

        _stub.Throw = null;
        _stub.Answer = (_, _, _) => (HttpStatusCode.OK, "<html>secret answer text</html>");
        var e = await Assert.ThrowsAsync<GitHubException>(() => Repo().CommentsAsync(42));
        Assert.DoesNotContain("secret answer text", e.Message);
    }

    [Fact]
    public async Task InTheStatusSyncAnUnseenRepositoryATimeoutAndNonJsonAreEachCountedFailed()
    {
        var privateRepository = new FakeRepository("Kainor-LLC/tenantkeep-feedback-private");
        foreach (var n in new[] { 41, 42, 43 })
        {
            privateRepository.Add(n, "Bug: something", null, Comments.PublishedLabel);
            await privateRepository.AddCommentAsync(n, Comments.Published("Kainor-LLC/tenantkeep-feedback", n + 100));
        }
        var calls = 0;
        _stub.Answer = (_, _, _) => ++calls switch
        {
            1 => (HttpStatusCode.OK, "{\"data\":{\"repository\":null},\"errors\":[{\"type\":\"NOT_FOUND\",\"path\":[\"repository\"]}]}"),
            _ => (HttpStatusCode.OK, "not json"),
        };
        var log = new StringWriter();

        var counts = await new StatusSync(privateRepository, Repo(), 3, log).RunAsync();
        _stub.Throw = new TaskCanceledException();
        var timedOut = await new StatusSync(privateRepository, Repo(), 3, log).RunAsync();

        Assert.Equal(new StatusSync.Counts(3, 0, 0, 0, 3), counts);
        Assert.Equal(new StatusSync.Counts(3, 0, 0, 0, 3), timedOut);
    }

    [Fact]
    public async Task RemovingALabelTheIssueDoesNotHaveIsNotAFailure()
    {
        _stub.Answer = (_, _, _) => (HttpStatusCode.NotFound, "{\"message\":\"Label does not exist\"}");

        await Repo().RemoveLabelAsync(42, "status:in-progress");

        Assert.Equal("/repos/Kainor-LLC/tenantkeep-feedback/issues/42/labels/status%3Ain-progress", _stub.Requests[0].Path);
    }

    [Fact]
    public async Task AFailureNamesTheStatusOnlyNeverTheTokenOrTheAnswer()
    {
        _stub.Answer = (_, _, _) => (HttpStatusCode.Forbidden, "{\"message\":\"secret answer text\"}");

        var e = await Assert.ThrowsAsync<GitHubException>(() => Repo().CreateIssueAsync("t", "b"));

        Assert.Equal(403, e.Status);
        Assert.DoesNotContain(Token, e.Message);
        Assert.DoesNotContain("secret answer text", e.Message);
    }

    [Fact]
    public async Task PullRequestsAreNotIssues()
    {
        _stub.Answer = (_, _, _) => (HttpStatusCode.OK,
            "[{\"number\":1,\"title\":\"a\",\"state\":\"open\",\"labels\":[{\"name\":\"published\"}]},{\"number\":2,\"title\":\"b\",\"state\":\"closed\",\"labels\":[],\"pull_request\":{}}]");

        var issues = await Repo().IssuesWithLabelAsync("published");

        var issue = Assert.Single(issues);
        Assert.Equal(1, issue.Number);
        Assert.Contains("state=all", _stub.Requests[0].Path);
    }

    [Theory]
    [InlineData("Kainor-LLC")]
    [InlineData("Kainor-LLC/a/b")]
    [InlineData("Kainor-LLC/../x")]
    [InlineData("Kainor-LLC/a?b")]
    public void ARepositoryThatIsNotOwnerAndNameIsRefused(string name) =>
        Assert.Throws<ArgumentException>(() => Repo(name));
}
