using System.Net;
using System.Text.Json.Nodes;
using Kainor.TenantKeep.Feedback;

namespace Kainor.TenantKeep.FeedbackActions.Tests;

/// <summary>The command line end to end, from an event payload fixture through the HTTP client to a stand-in for GitHub.</summary>
public sealed class ProgramTests : IDisposable
{
    const string Token = "stand-in-token-for-the-private-repository";
    const string PublicToken = "stand-in-token-for-the-public-repository";
    readonly string _folder = Path.Combine(Path.GetTempPath(), "feedback-actions-cli-" + Guid.NewGuid().ToString("N"));
    readonly StubGitHub _stub = new();
    readonly StringWriter _output = new();

    public ProgramTests() => Directory.CreateDirectory(_folder);

    public void Dispose() => Directory.Delete(_folder, recursive: true);

    Dictionary<string, string?> _env = new()
    {
        ["GITHUB_TOKEN"] = Token,
        ["GITHUB_REPOSITORY"] = "Kainor-LLC/tenantkeep-feedback-private",
        ["PUBLIC_TOKEN"] = PublicToken,
        ["PUBLIC_REPOSITORY"] = "Kainor-LLC/tenantkeep-feedback",
        ["GITHUB_API_URL"] = "https://api.github.com",
    };

    Task<int> Run(params string[] args) =>
        Program.RunAsync(args, name => _env.GetValueOrDefault(name), new HttpClient(_stub), _output);

    string EventFile(string fixture)
    {
        var path = Path.Combine(_folder, fixture);
        File.WriteAllText(path, Samples.Fixture(fixture));
        return path;
    }

    [Theory]
    [InlineData("issues-labeled-publish.json", "publish", 42)]
    [InlineData("issues-labeled-publish-confirm.json", "publish-confirm", 42)]
    [InlineData("issues-labeled-security.json", "publish", 7)]
    [InlineData("issues-labeled-publish.json", "publish-confirm", null)]
    [InlineData("issues-labeled-other.json", "publish", null)]
    public void TheEventGivesTheIssueOnlyForItsOwnLabel(string fixture, string label, int? expected) =>
        Assert.Equal(expected, Program.ReadEvent(Samples.Fixture(fixture), label));

    [Fact]
    public async Task ASecurityIssueIsRefusedThroughTheWholeCommandLine()
    {
        var issue = new JsonObject
        {
            ["number"] = 7,
            ["title"] = "Security problem: The reveal screen shows the key",
            ["body"] = Samples.ServiceBody(FeedbackKind.Security, "The reveal screen shows the key."),
            ["state"] = "open",
            ["labels"] = new JsonArray(new JsonObject { ["name"] = "security" }, new JsonObject { ["name"] = "publish" }),
        };
        _stub.Answer = (method, path, _) => (method.Method, path) switch
        {
            ("GET", "/repos/Kainor-LLC/tenantkeep-feedback-private/issues/7") => (HttpStatusCode.OK, issue.ToJsonString()),
            ("POST", "/repos/Kainor-LLC/tenantkeep-feedback-private/issues/7/comments") => (HttpStatusCode.Created, "{}"),
            ("DELETE", "/repos/Kainor-LLC/tenantkeep-feedback-private/issues/7/labels/publish") => (HttpStatusCode.OK, "[]"),
            _ => (HttpStatusCode.NotImplemented, "{}"),
        };
        var patterns = Samples.PatternsFile(_folder);

        var code = await Run("publish", "--event", EventFile("issues-labeled-security.json"), "--patterns", patterns);

        Assert.Equal(Program.Done, code);
        Assert.Equal(["GET", "POST", "DELETE"], _stub.Requests.Select(r => r.Method.Method));
        Assert.Contains(PublishFlow.SecurityRefusal, JsonNode.Parse(_stub.Requests[1].Body!)!["body"]!.GetValue<string>());
        Assert.All(_stub.Requests, r => Assert.Equal("Bearer " + Token, r.Authorization));
        Assert.Equal("Issue 7: refused (security).", _output.ToString().Trim());
    }

    [Fact]
    public async Task PublishNeverSendsThePublicToken()
    {
        _stub.Answer = (_, _, _) => (HttpStatusCode.InternalServerError, "{}");

        var code = await Run("publish", "--event", EventFile("issues-labeled-publish.json"), "--patterns", Samples.PatternsFile(_folder));

        Assert.Equal(Program.Failed, code);
        Assert.All(_stub.Requests, r => Assert.Equal("Bearer " + Token, r.Authorization));
        Assert.DoesNotContain(Token, _output.ToString());
        Assert.Contains("GitHub failed: GitHub answered 500.", _output.ToString());
    }

    [Fact]
    public async Task AnEventForAnotherLabelIsRefused()
    {
        var code = await Run("confirm", "--event", EventFile("issues-labeled-publish.json"), "--patterns", Samples.PatternsFile(_folder));

        Assert.Equal(Program.BadUsage, code);
        Assert.Empty(_stub.Requests);
    }

    [Fact]
    public async Task ConfirmAndSyncNeedThePublicRepositoryAndRefuseThePrivateOne()
    {
        _env["PUBLIC_REPOSITORY"] = "kainor-llc/TENANTKEEP-FEEDBACK-PRIVATE";
        Assert.Equal(Program.BadUsage, await Run("sync"));
        Assert.Contains("is the private repository", _output.ToString());

        _env.Remove("PUBLIC_TOKEN");
        Assert.Equal(Program.BadUsage, await Run("confirm", "--event", EventFile("issues-labeled-publish-confirm.json"), "--patterns", "x"));
        Assert.Empty(_stub.Requests);
    }

    [Fact]
    public async Task ASyncWithAFailedReadExitsOne()
    {
        _env["FEEDBACK_PROJECT_NUMBER"] = "3";
        _stub.Answer = (method, path, _) => path switch
        {
            var p when p.StartsWith("/repos/Kainor-LLC/tenantkeep-feedback-private/issues?") =>
                (HttpStatusCode.OK, "[{\"number\":42,\"title\":\"a\",\"state\":\"open\",\"labels\":[{\"name\":\"published\"}]}]"),
            var p when p.StartsWith("/repos/Kainor-LLC/tenantkeep-feedback-private/issues/42/comments") =>
                (HttpStatusCode.OK, "[" + new JsonObject
                {
                    ["id"] = 1,
                    ["body"] = Comments.Published("Kainor-LLC/tenantkeep-feedback", 5),
                    ["user"] = new JsonObject { ["login"] = Comments.WorkflowLogin },
                    ["author_association"] = "NONE",
                    ["performed_via_github_app"] = new JsonObject { ["slug"] = "github-actions" },
                    ["created_at"] = "2026-12-09T12:00:00Z",
                }.ToJsonString() + "]"),
            "/graphql" => (HttpStatusCode.BadGateway, "{}"),
            _ => (HttpStatusCode.NotImplemented, "{}"),
        };

        var code = await Run("sync");

        Assert.Equal(Program.Failed, code);
        Assert.Equal("Bearer " + PublicToken, _stub.Requests.Single(r => r.Path == "/graphql").Authorization);
        Assert.Contains("failed=1", _output.ToString());
        Assert.DoesNotContain(PublicToken, _output.ToString());
    }

    [Fact]
    public async Task AProjectNumberThatIsNotANumberIsRefused()
    {
        _env["FEEDBACK_PROJECT_NUMBER"] = "three";
        Assert.Equal(Program.BadUsage, await Run("sync"));
    }
}
