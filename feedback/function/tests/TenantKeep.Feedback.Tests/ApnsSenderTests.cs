using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Kainor.TenantKeep.Feedback;

namespace Kainor.TenantKeep.Feedback.Tests;

/// <summary>
/// The APNs sender (loop F7a) against a stand-in for Apple's servers: no request leaves the
/// machine. The APNs key is a P-256 key made for the test and never written anywhere.
/// </summary>
public sealed class ApnsSenderTests : IDisposable
{
    const string Device = "ab12cd34ef56ab12cd34ef56ab12cd34ef56ab12cd34ef56ab12cd34ef56abcd";
    const string KeyId = "ABC123DEFG";
    const string TeamId = "72C7PQBP52";

    readonly ECDsa _key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
    readonly Clock _clock = new(new DateTimeOffset(2026, 12, 8, 12, 0, 0, TimeSpan.Zero));
    readonly List<Asked> _asked = [];
    Func<int, HttpResponseMessage> _answer = _ => new HttpResponseMessage(HttpStatusCode.OK);

    public void Dispose() => _key.Dispose();

    sealed record Asked(HttpMethod Method, string Uri, Version Version, HttpVersionPolicy Policy, Dictionary<string, string> Headers, string Body);

    sealed class Pem(string pem) : IPrivateKeySource
    {
        public int Reads { get; private set; }
        public Task<string> ReadPemAsync(CancellationToken cancel) { Reads++; return Task.FromResult(pem); }
    }

    sealed class Handler(Func<int, HttpResponseMessage> answer, List<Asked> asked) : HttpMessageHandler
    {
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancel)
        {
            var body = request.Content is null ? "" : await request.Content.ReadAsStringAsync(cancel);
            var headers = request.Headers.ToDictionary(h => h.Key.ToLowerInvariant(), h => string.Join(",", h.Value));
            asked.Add(new Asked(request.Method, request.RequestUri!.ToString(), request.Version, request.VersionPolicy, headers, body));
            return answer(asked.Count);
        }
    }

    static HttpResponseMessage Refused(HttpStatusCode status, string reason) =>
        new(status) { Content = new StringContent(JsonSerializer.Serialize(new { reason }), Encoding.UTF8, "application/json") };

    (ApnsSender Sender, Pem Key) Make()
    {
        // A .p8 file holds the key as PKCS#8 in PEM, which is what this exports.
        var key = new Pem(_key.ExportPkcs8PrivateKeyPem());
        return (new ApnsSender(new HttpClient(new Handler(n => _answer(n), _asked)), key, KeyId, TeamId, _clock), key);
    }

    [Fact]
    public void ThePayloadIsTheReferenceAndAGenericAlertAndNothingElse()
    {
        Assert.Equal("{\"aps\":{\"alert\":{\"body\":\"Kainor replied to your request.\"}},\"reference\":\"TK-142\"}", ApnsSender.Payload("TK-142"));
    }

    [Fact]
    public async Task APushGoesOverHttp2ToProductionWithThePayloadAndApplesHeaders()
    {
        var (sender, _) = Make();

        var result = await sender.SendAsync(Device, "production", "TK-142", default);

        Assert.True(result.Sent);
        var asked = Assert.Single(_asked);
        Assert.Equal(HttpMethod.Post, asked.Method);
        Assert.Equal("https://api.push.apple.com/3/device/" + Device, asked.Uri);
        Assert.Equal(HttpVersion.Version20, asked.Version);
        Assert.Equal(HttpVersionPolicy.RequestVersionExact, asked.Policy);
        Assert.Equal(ApnsSender.Payload("TK-142"), asked.Body);
        Assert.Equal("com.kainor.tenantkeep.oncall", asked.Headers["apns-topic"]);
        Assert.Equal("alert", asked.Headers["apns-push-type"]);
        Assert.Equal((_clock.Now + TimeSpan.FromDays(1)).ToUnixTimeSeconds().ToString(), asked.Headers["apns-expiration"]);
        Assert.StartsWith("bearer ", asked.Headers["authorization"]);
    }

    [Fact]
    public async Task ASandboxAddressGoesToTheSandboxHost()
    {
        var (sender, _) = Make();

        await sender.SendAsync(Device, "sandbox", "TK-142", default);

        Assert.Equal("https://api.sandbox.push.apple.com/3/device/" + Device, Assert.Single(_asked).Uri);
    }

    [Fact]
    public async Task TheProviderTokenIsAnEs256JwtWithTheKeyIdAndTeamIdSignedByTheKey()
    {
        var (sender, _) = Make();

        await sender.SendAsync(Device, "production", "TK-142", default);

        var jwt = Assert.Single(_asked).Headers["authorization"]["bearer ".Length..];
        var parts = jwt.Split('.');
        Assert.Equal(3, parts.Length);
        static byte[] Unb64(string s) => Convert.FromBase64String(s.Replace('-', '+').Replace('_', '/').PadRight(s.Length + (4 - s.Length % 4) % 4, '='));
        using var header = JsonDocument.Parse(Unb64(parts[0]));
        Assert.Equal("ES256", header.RootElement.GetProperty("alg").GetString());
        Assert.Equal(KeyId, header.RootElement.GetProperty("kid").GetString());
        using var claims = JsonDocument.Parse(Unb64(parts[1]));
        Assert.Equal(TeamId, claims.RootElement.GetProperty("iss").GetString());
        Assert.Equal(_clock.Now.ToUnixTimeSeconds(), claims.RootElement.GetProperty("iat").GetInt64());
        Assert.True(_key.VerifyData(Encoding.ASCII.GetBytes(parts[0] + "." + parts[1]), Unb64(parts[2]), HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation));
    }

    [Fact]
    public async Task TheProviderTokenIsReusedFor40MinutesThenSignedAgain()
    {
        var (sender, key) = Make();

        await sender.SendAsync(Device, "production", "TK-142", default);
        _clock.Now += TimeSpan.FromMinutes(39);
        await sender.SendAsync(Device, "production", "TK-142", default);
        Assert.Equal(1, key.Reads);
        Assert.Equal(_asked[0].Headers["authorization"], _asked[1].Headers["authorization"]);

        _clock.Now += TimeSpan.FromMinutes(1);
        await sender.SendAsync(Device, "production", "TK-142", default);
        Assert.Equal(2, key.Reads);
        Assert.NotEqual(_asked[0].Headers["authorization"], _asked[2].Headers["authorization"]);
    }

    [Fact]
    public async Task ARefusedProviderTokenAtLeast20MinutesOldIsSignedAgainAndThePushSentOnceMore()
    {
        var (sender, key) = Make();
        await sender.SendAsync(Device, "production", "TK-142", default);
        _clock.Now += TimeSpan.FromMinutes(25);
        _answer = n => n == 2 ? Refused(HttpStatusCode.Forbidden, "ExpiredProviderToken") : new HttpResponseMessage(HttpStatusCode.OK);

        var result = await sender.SendAsync(Device, "production", "TK-142", default);

        Assert.True(result.Sent);
        Assert.Equal(3, _asked.Count);
        Assert.Equal(2, key.Reads);
        Assert.NotEqual(_asked[1].Headers["authorization"], _asked[2].Headers["authorization"]);

        // The new token is minutes old, so a refusal of it is passed back and nothing is signed.
        _answer = _ => Refused(HttpStatusCode.Forbidden, "InvalidProviderToken");
        _clock.Now += TimeSpan.FromMinutes(5);
        var refused = await sender.SendAsync(Device, "production", "TK-142", default);
        Assert.Equal(new ApnsResult(403, "InvalidProviderToken"), refused);
        Assert.Equal(4, _asked.Count);
        Assert.Equal(2, key.Reads);
    }

    [Fact]
    public async Task ATokenRefusedWithinTwentyMinutesOfBeingMadeIsNotSignedAgain()
    {
        // Review finding F7a R1-3: two tokens within 20 minutes is more often than Apple accepts.
        var (sender, key) = Make();
        await sender.SendAsync(Device, "production", "TK-142", default);
        _clock.Now += TimeSpan.FromMinutes(1);
        _answer = _ => Refused(HttpStatusCode.Forbidden, "ExpiredProviderToken");

        var refused = await sender.SendAsync(Device, "production", "TK-142", default);

        Assert.Equal(new ApnsResult(403, "ExpiredProviderToken"), refused);
        Assert.Equal(2, _asked.Count);
        Assert.Equal(1, key.Reads);
    }

    [Fact]
    public async Task APushRefusedAfterAnotherHasSignedANewTokenIsSentAgainWithThatOne()
    {
        // Review finding F7a R1-3: two pushes refused at the same moment; the second is not lost.
        var (sender, key) = Make();
        await sender.SendAsync(Device, "production", "TK-1", default);
        _clock.Now += TimeSpan.FromMinutes(30);
        ApnsResult? other = null;
        _answer = n =>
        {
            if (n == 2)
            {
                // While the first push waits for Apple, a second is refused and signs a new token.
                other = sender.SendAsync(Device, "production", "TK-2", default).GetAwaiter().GetResult();
                return Refused(HttpStatusCode.Forbidden, "ExpiredProviderToken");
            }
            return n == 3 ? Refused(HttpStatusCode.Forbidden, "ExpiredProviderToken") : new HttpResponseMessage(HttpStatusCode.OK);
        };

        var first = await sender.SendAsync(Device, "production", "TK-142", default);

        Assert.True(other!.Sent);
        Assert.True(first.Sent);
        Assert.Equal(5, _asked.Count);
        Assert.Equal(2, key.Reads);
        Assert.Equal(_asked[1].Headers["authorization"], _asked[2].Headers["authorization"]);
        Assert.Equal(_asked[3].Headers["authorization"], _asked[4].Headers["authorization"]);
        Assert.NotEqual(_asked[1].Headers["authorization"], _asked[4].Headers["authorization"]);
        Assert.Contains("TK-142", _asked[4].Body);
    }

    [Theory]
    [InlineData("BadDeviceToken", "BadDeviceToken")]
    [InlineData("Bad Device Token", null)]
    [InlineData("ab12cd34ef56ab12cd34ef56ab12cd34ef56ab12cd34ef56ab12cd34ef56abcd!", null)]
    [InlineData("", null)]
    public async Task ApplesReasonIsTakenOnlyAsLettersAndAtMost64OfThem(string sent, string? taken)
    {
        // Review finding F7a R1-5: what reaches the log is held to Apple's documented shape.
        var (sender, _) = Make();
        _answer = _ => Refused(HttpStatusCode.BadRequest, sent);

        Assert.Equal(new ApnsResult(400, taken), await sender.SendAsync(Device, "production", "TK-142", default));
        Assert.Null(ApnsSender.PlainReason(new string('a', 65)));
        Assert.Equal(new string('a', 64), ApnsSender.PlainReason(new string('a', 64)));
    }

    [Theory]
    [InlineData(HttpStatusCode.BadRequest, "BadDeviceToken", true)]
    [InlineData(HttpStatusCode.Gone, "Unregistered", true)]
    [InlineData(HttpStatusCode.BadRequest, "BadTopic", false)]
    [InlineData(HttpStatusCode.TooManyRequests, "TooManyRequests", false)]
    [InlineData(HttpStatusCode.InternalServerError, "InternalServerError", false)]
    public async Task ApplesAnswerComesBackWithItsReason(HttpStatusCode status, string reason, bool gone)
    {
        var (sender, _) = Make();
        _answer = _ => Refused(status, reason);

        var result = await sender.SendAsync(Device, "production", "TK-142", default);

        Assert.Equal(new ApnsResult((int)status, reason), result);
        Assert.False(result.Sent);
        Assert.Equal(gone, result.AddressGone);
    }

    [Fact]
    public async Task AnAnswerWithNoReadableReasonComesBackWithNone()
    {
        var (sender, _) = Make();
        _answer = _ => new HttpResponseMessage(HttpStatusCode.ServiceUnavailable) { Content = new StringContent("<html>") };

        Assert.Equal(new ApnsResult(503, null), await sender.SendAsync(Device, "production", "TK-142", default));
    }

    [Fact]
    public async Task NoAnswerFromAppleIsNoAnswerAndKeepsTheAddress()
    {
        var (sender, _) = Make();
        _answer = _ => throw new HttpRequestException("no route");

        var result = await sender.SendAsync(Device, "production", "TK-142", default);

        Assert.Equal(ApnsResult.NoAnswer, result);
        Assert.False(result.AddressGone);
    }
}
