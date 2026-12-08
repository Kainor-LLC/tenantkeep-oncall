using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Kainor.TenantKeep.Feedback;

/// <summary>
/// An issue as the service reads it: its state, its labels and when it was last closed, nothing
/// of its text. <paramref name="ClosedAt"/> is GitHub's closed_at, null while the issue is open.
/// <paramref name="Locked"/> is GitHub's locked: the conversation on the issue is locked.
/// </summary>
public sealed record GitHubIssue(int Number, bool Closed, string? StateReason, IReadOnlyList<string> Labels, DateTimeOffset? ClosedAt = null, bool Locked = false);

/// <summary>
/// An issue as GitHub answered for it: the issue, or, when GitHub does not show it, GitHub's
/// status. 410 is an issue deleted from the repository (or a repository with issues turned
/// off), 301 an issue transferred to another repository (or a renamed repository), 404 an
/// issue GitHub will not show (or a wrong repository, or a lost access).
/// </summary>
public sealed record IssueRead(GitHubIssue? Issue, int Status);

/// <summary>
/// A comment as the service reads it. <paramref name="Association"/> is GitHub's
/// author_association (OWNER, MEMBER, COLLABORATOR, NONE...). <paramref name="ViaAppId"/> is the
/// GitHub App the comment was posted through, when it was.
/// </summary>
public sealed record GitHubComment(string Body, DateTimeOffset Created, string Association, long? ViaAppId);

/// <summary>GitHub answered with something other than success, or could not be reached.</summary>
public sealed class GitHubException(int status, string message) : Exception(message)
{
    /// <summary>GitHub's HTTP status, or 0 when no answer came.</summary>
    public int Status { get; } = status;
}

/// <summary>
/// The one repository the service reads and writes, through one installation token. Every
/// method names an issue by its number only: the owner and the repository come from the
/// settings, never from a request.
/// </summary>
public interface IGitHubRepository
{
    Task<int> CreateIssueAsync(string title, string body, IReadOnlyList<string> labels, CancellationToken cancel);
    Task AddCommentAsync(int issue, string body, CancellationToken cancel);
    /// <summary>The issue, or null when GitHub says it is not there (deleted or transferred).</summary>
    Task<GitHubIssue?> GetIssueAsync(int issue, CancellationToken cancel);
    /// <summary>The issue, or GitHub's status for one it does not show (see <see cref="IssueRead"/>).</summary>
    Task<IssueRead> ReadIssueAsync(int issue, CancellationToken cancel);
    /// <summary>
    /// Whether the repository answers at its configured name with issues turned on (GitHub's
    /// has_issues). Throws when it cannot be read, a 301 for a renamed repository included.
    /// </summary>
    Task<bool> IssuesEnabledAsync(CancellationToken cancel);
    Task<IReadOnlyList<GitHubComment>> CommentsAsync(int issue, CancellationToken cancel);
}

/// <summary>Opens the repository for one request: in the service, mints the installation token.</summary>
public interface IGitHub
{
    /// <summary>The GitHub App's numeric ID, by which the service knows the comments it posted itself.</summary>
    long AppId { get; }
    Task<IGitHubRepository> OpenAsync(CancellationToken cancel);
}

/// <summary>Where the App's private key comes from: in the service, a Key Vault secret.</summary>
public interface IPrivateKeySource
{
    Task<string> ReadPemAsync(CancellationToken cancel);
}

/// <summary>
/// GitHub through the TenantKeep Feedback App. Each request to the service opens the
/// repository once: the App's private key is read, a JWT signed with it for ten minutes at
/// most, and an installation token asked for, limited to the one configured repository and to
/// Issues. The token lives as long as that request's object and is never stored or logged.
/// </summary>
public sealed class GitHubApp : IGitHub
{
    public const string Api = "https://api.github.com";
    const string ApiVersion = "2022-11-28";

    readonly FeedbackOptions _options;
    readonly IPrivateKeySource _key;
    readonly HttpClient _http;
    readonly TimeProvider _time;

    public GitHubApp(FeedbackOptions options, IPrivateKeySource key, HttpClient http, TimeProvider time)
    {
        _options = options;
        _key = key;
        _http = http;
        _time = time;
        AppId = long.TryParse(options.GitHubAppId, out var id) ? id : 0;
    }

    public long AppId { get; }

    public async Task<IGitHubRepository> OpenAsync(CancellationToken cancel)
    {
        var jwt = AppJwt(await _key.ReadPemAsync(cancel), _options.GitHubAppId, _time.GetUtcNow());
        var body = new JsonObject
        {
            ["repositories"] = new JsonArray(_options.GitHubRepository),
            ["permissions"] = new JsonObject { ["issues"] = "write" },
        };
        using var request = Request(HttpMethod.Post, $"{Api}/app/installations/{_options.GitHubInstallationId}/access_tokens", jwt, body);
        var answer = await SendAsync(_http, request, cancel);
        var token = answer?["token"]?.GetValue<string>();
        if (string.IsNullOrEmpty(token)) throw new GitHubException(0, "GitHub gave no installation token.");
        return new Repository(_http, token, $"{Api}/repos/{Uri.EscapeDataString(_options.GitHubOwner)}/{Uri.EscapeDataString(_options.GitHubRepository)}");
    }

    /// <summary>
    /// The App's JWT, RS256: issued a minute in the past for clock drift, expiring nine
    /// minutes from now (GitHub refuses more than ten).
    /// </summary>
    internal static string AppJwt(string pem, string appId, DateTimeOffset now)
    {
        using var rsa = RSA.Create();
        rsa.ImportFromPem(pem);
        var header = Base64Url(JsonSerializer.SerializeToUtf8Bytes(new { alg = "RS256", typ = "JWT" }));
        var payload = Base64Url(JsonSerializer.SerializeToUtf8Bytes(new
        {
            iat = now.AddSeconds(-60).ToUnixTimeSeconds(),
            exp = now.AddSeconds(540).ToUnixTimeSeconds(),
            iss = appId,
        }));
        var signed = header + "." + payload;
        var signature = rsa.SignData(Encoding.ASCII.GetBytes(signed), HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        return signed + "." + Base64Url(signature);
    }

    static string Base64Url(byte[] bytes) => Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    static HttpRequestMessage Request(HttpMethod method, string uri, string bearer, JsonNode? body = null)
    {
        var request = new HttpRequestMessage(method, uri);
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", bearer);
        request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/vnd.github+json"));
        request.Headers.UserAgent.Add(new ProductInfoHeaderValue("TenantKeep-Feedback", "1.0"));
        request.Headers.Add("X-GitHub-Api-Version", ApiVersion);
        if (body is not null) request.Content = new StringContent(body.ToJsonString(), Encoding.UTF8, "application/json");
        return request;
    }

    /// <summary>
    /// The answer's JSON, or null for a 404, a 410 or a 301 when asked (the client follows no
    /// redirect, and GitHub answers 301 for an issue moved to another repository, which is
    /// not one the service reads). Anything else that is not success throws with the status
    /// only: GitHub's error text can quote what was sent, so it is not kept. A 403 that is
    /// GitHub's rate limit (it carries Retry-After, or no requests remaining) throws as 429,
    /// so it is not taken for a refusal.
    /// </summary>
    static async Task<JsonNode?> SendAsync(HttpClient http, HttpRequestMessage request, CancellationToken cancel, bool notFoundIsNull = false) =>
        (await SendWithStatusAsync(http, request, cancel, notFoundIsNull)).Json;

    /// <summary>As <see cref="SendAsync"/>, with the status GitHub answered.</summary>
    static async Task<(int Status, JsonNode? Json)> SendWithStatusAsync(HttpClient http, HttpRequestMessage request, CancellationToken cancel, bool notFoundIsNull)
    {
        HttpResponseMessage response;
        try
        {
            response = await http.SendAsync(request, cancel);
        }
        catch (HttpRequestException)
        {
            throw new GitHubException(0, "GitHub could not be reached.");
        }
        catch (TaskCanceledException) when (!cancel.IsCancellationRequested)
        {
            throw new GitHubException(0, "GitHub did not answer in time.");
        }
        using (response)
        {
            var status = (int)response.StatusCode;
            if (notFoundIsNull && status is 301 or 404 or 410) return (status, null);
            if (status == 403 && IsRateLimit(response)) status = 429;
            if (status is < 200 or > 299) throw new GitHubException(status, "GitHub answered " + status + ".");
            var text = await response.Content.ReadAsStringAsync(cancel);
            return (status, text.Length == 0 ? null : JsonNode.Parse(text));
        }
    }

    static bool IsRateLimit(HttpResponseMessage response) =>
        response.Headers.RetryAfter is not null
        || (response.Headers.TryGetValues("x-ratelimit-remaining", out var remaining) && remaining.FirstOrDefault() == "0");

    /// <summary>The client the service uses: it follows no redirect, so every call stays at the address the service built.</summary>
    public static HttpClient NewHttpClient() =>
        new(new HttpClientHandler { AllowAutoRedirect = false }) { Timeout = TimeSpan.FromSeconds(15) };

    sealed class Repository(HttpClient http, string token, string root) : IGitHubRepository
    {
        public async Task<int> CreateIssueAsync(string title, string body, IReadOnlyList<string> labels, CancellationToken cancel)
        {
            var json = new JsonObject
            {
                ["title"] = title,
                ["body"] = body,
                ["labels"] = new JsonArray([.. labels.Select(l => (JsonNode)l)]),
            };
            using var request = Request(HttpMethod.Post, root + "/issues", token, json);
            var answer = await SendAsync(http, request, cancel);
            return answer?["number"]?.GetValue<int>() is int number and > 0
                ? number
                : throw new GitHubException(0, "GitHub gave no issue number.");
        }

        public async Task AddCommentAsync(int issue, string body, CancellationToken cancel)
        {
            using var request = Request(HttpMethod.Post, $"{root}/issues/{issue}/comments", token, new JsonObject { ["body"] = body });
            await SendAsync(http, request, cancel);
        }

        public async Task<GitHubIssue?> GetIssueAsync(int issue, CancellationToken cancel) =>
            (await ReadIssueAsync(issue, cancel)).Issue;

        public async Task<IssueRead> ReadIssueAsync(int issue, CancellationToken cancel)
        {
            using var request = Request(HttpMethod.Get, $"{root}/issues/{issue}", token);
            var (status, answer) = await SendWithStatusAsync(http, request, cancel, notFoundIsNull: true);
            if (answer is null) return new IssueRead(null, status is 301 or 410 ? status : 404);
            var labels = answer["labels"]?.AsArray().Select(l => l?["name"]?.GetValue<string>()).OfType<string>().ToList() ?? [];
            var closed = answer["state"]?.GetValue<string>() == "closed";
            DateTimeOffset? closedAt = closed && answer["closed_at"] is JsonValue at && at.TryGetValue<DateTimeOffset>(out var when) ? when : null;
            var locked = answer["locked"] is JsonValue lockedValue && lockedValue.TryGetValue<bool>(out var isLocked) && isLocked;
            return new IssueRead(new GitHubIssue(issue, closed, answer["state_reason"]?.GetValue<string>(), labels, closedAt, locked), status);
        }

        public async Task<bool> IssuesEnabledAsync(CancellationToken cancel)
        {
            using var request = Request(HttpMethod.Get, root, token);
            var answer = await SendAsync(http, request, cancel);
            return answer?["has_issues"] is JsonValue on && on.TryGetValue<bool>(out var enabled) && enabled;
        }

        /// <summary>Up to 300 comments, oldest first, three pages of GitHub's largest page.</summary>
        public async Task<IReadOnlyList<GitHubComment>> CommentsAsync(int issue, CancellationToken cancel)
        {
            var all = new List<GitHubComment>();
            for (var page = 1; page <= 3; page++)
            {
                using var request = Request(HttpMethod.Get, $"{root}/issues/{issue}/comments?per_page=100&page={page}", token);
                var answer = await SendAsync(http, request, cancel, notFoundIsNull: true);
                if (answer is not JsonArray comments) break;
                foreach (var c in comments)
                {
                    if (c is null) continue;
                    all.Add(new GitHubComment(
                        c["body"]?.GetValue<string>() ?? "",
                        c["created_at"]?.GetValue<DateTimeOffset>() ?? DateTimeOffset.MinValue,
                        c["author_association"]?.GetValue<string>() ?? "NONE",
                        c["performed_via_github_app"]?["id"]?.GetValue<long>()));
                }
                if (comments.Count < 100) break;
            }
            return all;
        }
    }
}
