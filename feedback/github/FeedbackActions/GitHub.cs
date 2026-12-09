using System.Net;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Kainor.TenantKeep.FeedbackActions;

/// <summary>An issue as the workflows read it. Pull requests are never returned as issues.</summary>
public sealed record Issue(int Number, string Title, string? Body, IReadOnlyList<string> Labels, bool Closed);

/// <summary>
/// A comment: who wrote it (login and their association with the repository), whether it was
/// posted through an app (GitHub's performed_via_github_app), and when.
/// </summary>
public sealed record Comment(long Id, string Body, string Login, string Association, bool ViaApp, DateTimeOffset Created);

/// <summary>What the status sync reads from a public issue: its state, labels, and Status in the Project.</summary>
public sealed record PublicIssueState(bool Closed, string? StateReason, IReadOnlyList<string> Labels, string? ProjectStatus);

public sealed class GitHubException(int status, string message) : Exception(message)
{
    /// <summary>GitHub's HTTP status, or 0 when no answer came.</summary>
    public int Status { get; } = status;
}

/// <summary>One repository, through one token. The workflows hold two: the private one (the workflow's own token) and the public one.</summary>
public interface IRepository
{
    string FullName { get; }
    Task<Issue?> GetIssueAsync(int number);
    Task<IReadOnlyList<Comment>> CommentsAsync(int number);
    Task AddCommentAsync(int number, string body);
    Task AddLabelsAsync(int number, IReadOnlyList<string> labels);
    /// <summary>Removes a label; one the issue does not have is not an error.</summary>
    Task RemoveLabelAsync(int number, string label);
    Task<int> CreateIssueAsync(string title, string body);
    Task<IReadOnlyList<Issue>> IssuesWithLabelAsync(string label);
    /// <summary>The issue's state, labels and Status in the given Project (by number), or null when there is no such issue.</summary>
    Task<PublicIssueState?> StateAsync(int number, int? projectNumber);
}

/// <summary>
/// The REST and GraphQL calls, with a token from the environment. The token goes in the
/// Authorization header and nowhere else: no message, log line or exception carries it, or
/// anything GitHub answered beyond its status.
/// </summary>
public sealed class GitHubRepository : IRepository
{
    readonly HttpClient _http;
    readonly Uri _api;
    readonly string _token;
    readonly string _owner;
    readonly string _name;

    public GitHubRepository(HttpClient http, Uri api, string token, string fullName)
    {
        var parts = fullName.Split('/');
        if (parts.Length != 2 || parts.Any(p => p.Length == 0 || p.Any(c => !(char.IsAsciiLetterOrDigit(c) || c is '-' or '_' or '.'))))
        {
            throw new ArgumentException("A repository is owner/name.");
        }
        _http = http;
        _api = api.AbsoluteUri.EndsWith('/') ? api : new Uri(api.AbsoluteUri + "/");
        _token = token;
        _owner = parts[0];
        _name = parts[1];
    }

    /// <summary>At most this many pages of 100 are read from one list, so an answer that never ends cannot hold a run.</summary>
    public const int MaxPages = 50;

    public string FullName => _owner + "/" + _name;

    string Repo => "repos/" + _owner + "/" + _name;

    public async Task<Issue?> GetIssueAsync(int number)
    {
        var (status, node) = await SendAsync(HttpMethod.Get, $"{Repo}/issues/{number}", null, notFoundIsNull: true);
        if (node is null || status == 404) return null;
        return node["pull_request"] is null ? ReadIssue(node) : null;
    }

    public async Task<IReadOnlyList<Comment>> CommentsAsync(int number)
    {
        var comments = new List<Comment>();
        for (var page = 1; page <= MaxPages; page++)
        {
            var (_, node) = await SendAsync(HttpMethod.Get, $"{Repo}/issues/{number}/comments?per_page=100&page={page}", null);
            var items = node as JsonArray ?? [];
            foreach (var c in items)
            {
                if (c is null) continue;
                comments.Add(new Comment(
                    c["id"]!.GetValue<long>(),
                    c["body"]?.GetValue<string>() ?? "",
                    c["user"]?["login"]?.GetValue<string>() ?? "",
                    c["author_association"]?.GetValue<string>() ?? "",
                    c["performed_via_github_app"] is JsonObject,
                    DateTimeOffset.Parse(c["created_at"]!.GetValue<string>(), System.Globalization.CultureInfo.InvariantCulture)));
            }
            if (items.Count < 100) return comments;
        }
        throw new GitHubException(0, "More than " + MaxPages + " pages.");
    }

    public Task AddCommentAsync(int number, string body) =>
        SendAsync(HttpMethod.Post, $"{Repo}/issues/{number}/comments", new JsonObject { ["body"] = body });

    public Task AddLabelsAsync(int number, IReadOnlyList<string> labels) =>
        SendAsync(HttpMethod.Post, $"{Repo}/issues/{number}/labels", new JsonObject { ["labels"] = new JsonArray([.. labels.Select(l => (JsonNode)JsonValue.Create(l))]) });

    public Task RemoveLabelAsync(int number, string label) =>
        SendAsync(HttpMethod.Delete, $"{Repo}/issues/{number}/labels/{Uri.EscapeDataString(label)}", null, notFoundIsNull: true);

    public async Task<int> CreateIssueAsync(string title, string body)
    {
        var (_, node) = await SendAsync(HttpMethod.Post, $"{Repo}/issues", new JsonObject { ["title"] = title, ["body"] = body });
        return node?["number"]?.GetValue<int>() ?? throw new GitHubException(0, "GitHub answered without an issue number.");
    }

    public async Task<IReadOnlyList<Issue>> IssuesWithLabelAsync(string label)
    {
        var issues = new List<Issue>();
        for (var page = 1; page <= MaxPages; page++)
        {
            var (_, node) = await SendAsync(HttpMethod.Get, $"{Repo}/issues?state=all&labels={Uri.EscapeDataString(label)}&per_page=100&page={page}", null);
            var items = node as JsonArray ?? [];
            foreach (var i in items)
            {
                if (i is null || i["pull_request"] is not null) continue;
                issues.Add(ReadIssue(i));
            }
            if (items.Count < 100) return issues;
        }
        throw new GitHubException(0, "More than " + MaxPages + " pages.");
    }

    public const string StateQuery =
        "query($owner:String!,$name:String!,$number:Int!){repository(owner:$owner,name:$name){issue(number:$number){" +
        "state stateReason labels(first:100){nodes{name}} " +
        "projectItems(first:20){nodes{project{number} fieldValueByName(name:\"Status\"){... on ProjectV2ItemFieldSingleSelectValue{name}}}}}}}";

    public async Task<PublicIssueState?> StateAsync(int number, int? projectNumber)
    {
        var request = new JsonObject
        {
            ["query"] = StateQuery,
            ["variables"] = new JsonObject { ["owner"] = _owner, ["name"] = _name, ["number"] = number },
        };
        var (_, node) = await SendAsync(HttpMethod.Post, "graphql", request);
        if (node?["errors"] is JsonArray errors && errors.Count > 0)
        {
            // An issue that does not exist answers NOT_FOUND with a null issue; anything else is a failure.
            var notFound = errors.All(e => e?["type"]?.GetValue<string>() == "NOT_FOUND");
            if (!notFound) throw new GitHubException(200, "GitHub's GraphQL answered with errors.");
        }
        // A repository the token cannot see also answers NOT_FOUND, with a null repository: that
        // is a failure, not a missing issue.
        var repository = node?["data"]?["repository"] ?? throw new GitHubException(200, "The repository could not be read.");
        var issue = repository["issue"];
        if (issue is null) return null;
        var labels = (issue["labels"]?["nodes"] as JsonArray ?? []).Select(l => l?["name"]?.GetValue<string>()).OfType<string>().ToList();
        string? status = null;
        if (projectNumber is { } wanted)
        {
            foreach (var item in issue["projectItems"]?["nodes"] as JsonArray ?? [])
            {
                if (item?["project"]?["number"]?.GetValue<int>() == wanted)
                {
                    status = item["fieldValueByName"]?["name"]?.GetValue<string>();
                }
            }
        }
        return new PublicIssueState(
            issue["state"]?.GetValue<string>() == "CLOSED",
            issue["stateReason"]?.GetValue<string>() switch { "NOT_PLANNED" => "not_planned", "COMPLETED" => "completed", "REOPENED" => "reopened", _ => null },
            labels,
            status);
    }

    static Issue ReadIssue(JsonNode node) => new(
        node["number"]!.GetValue<int>(),
        node["title"]?.GetValue<string>() ?? "",
        node["body"]?.GetValue<string>(),
        (node["labels"] as JsonArray ?? []).Select(l => l?["name"]?.GetValue<string>()).OfType<string>().ToList(),
        node["state"]?.GetValue<string>() == "closed");

    async Task<(int Status, JsonNode? Node)> SendAsync(HttpMethod method, string path, JsonNode? body, bool notFoundIsNull = false)
    {
        using var request = new HttpRequestMessage(method, new Uri(_api, path));
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", _token);
        request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/vnd.github+json"));
        request.Headers.Add("X-GitHub-Api-Version", "2022-11-28");
        request.Headers.UserAgent.Add(new ProductInfoHeaderValue("tenantkeep-feedback-actions", "1"));
        if (body is not null)
        {
            request.Content = new StringContent(body.ToJsonString(), Encoding.UTF8, "application/json");
        }
        HttpResponseMessage response;
        try
        {
            response = await _http.SendAsync(request);
        }
        catch (HttpRequestException)
        {
            throw new GitHubException(0, "GitHub could not be reached.");
        }
        catch (TaskCanceledException)
        {
            throw new GitHubException(0, "GitHub did not answer in time.");
        }
        using (response)
        {
            var status = (int)response.StatusCode;
            if (notFoundIsNull && response.StatusCode == HttpStatusCode.NotFound) return (404, null);
            if (status is < 200 or > 299) throw new GitHubException(status, "GitHub answered " + status + ".");
            var text = await response.Content.ReadAsStringAsync();
            try
            {
                return (status, text.Length == 0 ? null : JsonNode.Parse(text));
            }
            catch (JsonException)
            {
                throw new GitHubException(status, "GitHub's answer was not JSON.");
            }
        }
    }
}
