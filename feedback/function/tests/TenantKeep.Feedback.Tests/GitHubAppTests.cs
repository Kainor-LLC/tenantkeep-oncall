using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Kainor.TenantKeep.Feedback;

namespace Kainor.TenantKeep.Feedback.Tests;

/// <summary>
/// The GitHub App client against a stand-in for api.github.com: no request leaves the
/// machine. The App's key is made for the test and never written anywhere.
/// </summary>
public sealed class GitHubAppTests : IDisposable
{
    readonly RSA _rsa = RSA.Create(2048);
    readonly Clock _clock = new(new DateTimeOffset(2026, 12, 7, 12, 0, 0, TimeSpan.Zero));
    readonly List<(HttpMethod Method, string Uri, string? Authorization, string Body)> _asked = [];
    Func<HttpRequestMessage, HttpResponseMessage> _answer = _ => new HttpResponseMessage(HttpStatusCode.OK);

    public void Dispose() => _rsa.Dispose();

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

    sealed class Pem(string pem) : IPrivateKeySource
    {
        public int Reads { get; private set; }
        public Task<string> ReadPemAsync(CancellationToken cancel) { Reads++; return Task.FromResult(pem); }
    }

    sealed class Handler(Func<HttpRequestMessage, HttpResponseMessage> answer, List<(HttpMethod, string, string?, string)> asked) : HttpMessageHandler
    {
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancel)
        {
            var body = request.Content is null ? "" : await request.Content.ReadAsStringAsync(cancel);
            asked.Add((request.Method, request.RequestUri!.ToString(), request.Headers.Authorization?.ToString(), body));
            return answer(request);
        }
    }

    static HttpResponseMessage Ok(object value, HttpStatusCode status = HttpStatusCode.OK) =>
        new(status) { Content = new StringContent(JsonSerializer.Serialize(value), Encoding.UTF8, "application/json") };

    (GitHubApp App, Pem Key) Make()
    {
        var key = new Pem(_rsa.ExportRSAPrivateKeyPem());
        var http = new HttpClient(new Handler(r => _answer(r), _asked));
        return (new GitHubApp(Options, key, http, _clock), key);
    }

    HttpResponseMessage Routed(HttpRequestMessage request)
    {
        var path = request.RequestUri!.AbsolutePath;
        if (path.EndsWith("/access_tokens")) return Ok(new { token = "installation-token" }, HttpStatusCode.Created);
        if (path.EndsWith("/issues") && request.Method == HttpMethod.Post) return Ok(new { number = 142 }, HttpStatusCode.Created);
        if (path.EndsWith("/comments") && request.Method == HttpMethod.Post) return Ok(new { id = 1 }, HttpStatusCode.Created);
        if (path.EndsWith("/issues/404")) return new HttpResponseMessage(HttpStatusCode.NotFound);
        if (path.EndsWith("/issues/142")) return Ok(new { number = 142, state = "closed", state_reason = "not_planned", closed_at = "2026-09-08T09:30:00Z", locked = true, labels = new[] { new { name = "bug" }, new { name = "status:planned" } } });
        if (path.EndsWith("/issues/143")) return Ok(new { number = 143, state = "open", state_reason = "reopened", closed_at = (string?)null, locked = false, labels = Array.Empty<object>() });
        if (path.EndsWith("/issues/142/comments"))
            return Ok(new object[]
            {
                new { body = "From Connor", created_at = "2026-12-07T10:00:00Z", author_association = "OWNER", performed_via_github_app = (object?)null },
                new { body = "From the App", created_at = "2026-12-07T11:00:00Z", author_association = "NONE", performed_via_github_app = new { id = 123456 } },
            });
        return new HttpResponseMessage(HttpStatusCode.InternalServerError);
    }

    [Fact]
    public async Task OpeningMintsAnInstallationTokenForTheOneRepositoryWithASignedJwt()
    {
        _answer = Routed;
        var (app, key) = Make();
        await app.OpenAsync(default);

        Assert.Equal(1, key.Reads);
        var (method, uri, authorization, body) = Assert.Single(_asked);
        Assert.Equal(HttpMethod.Post, method);
        Assert.Equal("https://api.github.com/app/installations/777/access_tokens", uri);
        var request = JsonDocument.Parse(body).RootElement;
        Assert.Equal(["tenantkeep-feedback-private"], request.GetProperty("repositories").EnumerateArray().Select(r => r.GetString()));
        Assert.Equal("write", request.GetProperty("permissions").GetProperty("issues").GetString());
        Assert.Single(request.GetProperty("permissions").EnumerateObject());

        Assert.StartsWith("Bearer ", authorization);
        var jwt = authorization!["Bearer ".Length..].Split('.');
        Assert.Equal(3, jwt.Length);
        Assert.True(_rsa.VerifyData(Encoding.ASCII.GetBytes(jwt[0] + "." + jwt[1]), FromBase64Url(jwt[2]), HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1));
        var header = JsonDocument.Parse(FromBase64Url(jwt[0])).RootElement;
        Assert.Equal("RS256", header.GetProperty("alg").GetString());
        var claims = JsonDocument.Parse(FromBase64Url(jwt[1])).RootElement;
        Assert.Equal("123456", claims.GetProperty("iss").GetString());
        var iat = claims.GetProperty("iat").GetInt64();
        var exp = claims.GetProperty("exp").GetInt64();
        Assert.True(iat <= _clock.Now.ToUnixTimeSeconds());
        Assert.True(exp > _clock.Now.ToUnixTimeSeconds());
        Assert.True(exp - iat <= 600);
    }

    [Fact]
    public async Task EachOpenReadsTheKeyAgainAndMintsAFreshToken()
    {
        _answer = Routed;
        var (app, key) = Make();
        await app.OpenAsync(default);
        await app.OpenAsync(default);
        Assert.Equal(2, key.Reads);
        Assert.Equal(2, _asked.Count(a => a.Uri.EndsWith("/access_tokens")));
    }

    [Fact]
    public async Task IssuesAreWrittenAndReadInTheConfiguredRepositoryWithTheInstallationToken()
    {
        _answer = Routed;
        var (app, _) = Make();
        var repository = await app.OpenAsync(default);

        Assert.Equal(142, await repository.CreateIssueAsync("Bug: title", "body", ["bug"], default));
        await repository.AddCommentAsync(142, "comment", default);
        var issue = await repository.GetIssueAsync(142, default);
        var comments = await repository.CommentsAsync(142, default);

        var calls = _asked.Skip(1).ToList();
        Assert.All(calls, c => Assert.StartsWith("https://api.github.com/repos/Kainor-LLC/tenantkeep-feedback-private/issues", c.Uri));
        Assert.All(calls, c => Assert.Equal("Bearer installation-token", c.Authorization));
        var created = JsonDocument.Parse(calls[0].Body).RootElement;
        Assert.Equal(("Bug: title", "body", "bug"), (created.GetProperty("title").GetString(), created.GetProperty("body").GetString(), created.GetProperty("labels")[0].GetString()));

        Assert.NotNull(issue);
        Assert.True(issue.Closed);
        Assert.Equal("not_planned", issue.StateReason);
        Assert.Equal(["bug", "status:planned"], issue.Labels);
        Assert.Equal(new DateTimeOffset(2026, 9, 8, 9, 30, 0, TimeSpan.Zero), issue.ClosedAt);
        Assert.True(issue.Locked, "GitHub's locked");
        Assert.Equal([("From Connor", "OWNER", (long?)null), ("From the App", "NONE", 123456L)], comments.Select(c => (c.Body, c.Association, c.ViaAppId)));
    }

    [Fact]
    public async Task AReopenedIssueIsOpenWithNoClosedDate()
    {
        _answer = Routed;
        var repository = await Make().App.OpenAsync(default);
        var issue = await repository.GetIssueAsync(143, default);
        Assert.NotNull(issue);
        Assert.False(issue.Closed);
        Assert.Null(issue.ClosedAt);
        Assert.False(issue.Locked);
    }

    [Fact]
    public async Task AnIssueGitHubDoesNotHaveIsNull()
    {
        _answer = Routed;
        var repository = await Make().App.OpenAsync(default);
        Assert.Null(await repository.GetIssueAsync(404, default));
    }

    [Fact]
    public async Task AFailureCarriesTheStatusAndNotGitHubsText()
    {
        _answer = r => r.RequestUri!.AbsolutePath.EndsWith("/access_tokens")
            ? Ok(new { token = "installation-token" }, HttpStatusCode.Created)
            : new HttpResponseMessage(HttpStatusCode.UnprocessableEntity) { Content = new StringContent("{\"message\":\"body quoted: secret words\"}") };
        var repository = await Make().App.OpenAsync(default);

        var e = await Assert.ThrowsAsync<GitHubException>(() => repository.CreateIssueAsync("t", "secret words", ["bug"], default));
        Assert.Equal(422, e.Status);
        Assert.DoesNotContain("secret", e.Message);
    }

    [Fact]
    public async Task AnIssueMovedToAnotherRepositoryIsNull()
    {
        _answer = r => r.RequestUri!.AbsolutePath.EndsWith("/access_tokens")
            ? Ok(new { token = "installation-token" }, HttpStatusCode.Created)
            : new HttpResponseMessage(HttpStatusCode.MovedPermanently) { Headers = { Location = new Uri("https://api.github.com/repositories/9/issues/1") } };
        var repository = await Make().App.OpenAsync(default);
        Assert.Null(await repository.GetIssueAsync(142, default));
    }

    [Theory]
    [InlineData(HttpStatusCode.Gone, 410)]
    [InlineData(HttpStatusCode.MovedPermanently, 301)]
    [InlineData(HttpStatusCode.NotFound, 404)]
    public async Task AnIssueGitHubDoesNotShowReadsWithItsStatus(HttpStatusCode answer, int status)
    {
        _answer = r => r.RequestUri!.AbsolutePath.EndsWith("/access_tokens")
            ? Ok(new { token = "installation-token" }, HttpStatusCode.Created)
            : new HttpResponseMessage(answer);
        var repository = await Make().App.OpenAsync(default);

        var read = await repository.ReadIssueAsync(142, default);

        Assert.Null(read.Issue);
        Assert.Equal(status, read.Status);
        Assert.Null(await repository.GetIssueAsync(142, default));
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task IssuesTurnedOnIsReadFromTheConfiguredRepository(bool on)
    {
        _answer = r => r.RequestUri!.AbsolutePath.EndsWith("/access_tokens")
            ? Ok(new { token = "installation-token" }, HttpStatusCode.Created)
            : Ok(new { has_issues = on });
        var repository = await Make().App.OpenAsync(default);

        Assert.Equal(on, await repository.IssuesEnabledAsync(default));
        Assert.Equal("https://api.github.com/repos/Kainor-LLC/tenantkeep-feedback-private", _asked[^1].Uri);
    }

    [Fact]
    public async Task ARenamedRepositoryIsNotReadAsIssuesTurnedOn()
    {
        _answer = r => r.RequestUri!.AbsolutePath.EndsWith("/access_tokens")
            ? Ok(new { token = "installation-token" }, HttpStatusCode.Created)
            : new HttpResponseMessage(HttpStatusCode.MovedPermanently);
        var repository = await Make().App.OpenAsync(default);

        var e = await Assert.ThrowsAsync<GitHubException>(() => repository.IssuesEnabledAsync(default));
        Assert.Equal(301, e.Status);
    }

    [Theory]
    [InlineData("retry-after", "60", 429)]
    [InlineData("x-ratelimit-remaining", "0", 429)]
    [InlineData("x-ratelimit-remaining", "12", 403)]
    public async Task GitHubsRateLimitIsNotTakenForARefusal(string header, string value, int status)
    {
        _answer = r =>
        {
            if (r.RequestUri!.AbsolutePath.EndsWith("/access_tokens")) return Ok(new { token = "installation-token" }, HttpStatusCode.Created);
            var refused = new HttpResponseMessage(HttpStatusCode.Forbidden);
            refused.Headers.TryAddWithoutValidation(header, value);
            return refused;
        };
        var repository = await Make().App.OpenAsync(default);
        var e = await Assert.ThrowsAsync<GitHubException>(() => repository.AddCommentAsync(142, "x", default));
        Assert.Equal(status, e.Status);
    }

    [Fact]
    public async Task ARefusedTokenRequestOpensNothing()
    {
        _answer = _ => new HttpResponseMessage(HttpStatusCode.Unauthorized);
        var e = await Assert.ThrowsAsync<GitHubException>(() => Make().App.OpenAsync(default));
        Assert.Equal(401, e.Status);
    }

    static byte[] FromBase64Url(string value)
    {
        var s = value.Replace('-', '+').Replace('_', '/');
        return Convert.FromBase64String(s + new string('=', (4 - s.Length % 4) % 4));
    }
}
