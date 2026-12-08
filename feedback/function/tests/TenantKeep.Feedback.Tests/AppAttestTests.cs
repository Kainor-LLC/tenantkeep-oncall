using System.Formats.Cbor;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Kainor.TenantKeep.Feedback;

namespace Kainor.TenantKeep.Feedback.Tests;

/// <summary>
/// AppAttestService against attestations and assertions made here with generated keys and a
/// stand-in for Apple's certificate authority.
/// </summary>
public sealed class AppAttestTests : IDisposable
{
    readonly Clock _clock = new(new DateTimeOffset(2026, 12, 7, 12, 0, 0, TimeSpan.Zero));
    readonly MemoryAttestStore _store = new();
    readonly FixedChallengeKey _challengeKey = new();
    readonly TestAuthority _authority;
    readonly TestDevice _device = new();

    public AppAttestTests() { _authority = new TestAuthority(_clock.Now); }

    public void Dispose()
    {
        _authority.Dispose();
        _device.Dispose();
    }

    AppAttestService Service() => new(_store, _challengeKey, _clock, _authority.Root, AppAttestService.KainorAppIds);

    async Task<AttestationOutcome> Attest(AppAttestService service, TestDevice device, Func<string, string> attestation, string? challenge = null)
    {
        challenge ??= await service.NewChallengeAsync(default);
        return await service.AttestAsync(new AttestationInput(device.KeyId, challenge, attestation(challenge)), default);
    }

    async Task Attested(AppAttestService service, TestDevice? device = null, string appId = TestDevice.OnCall)
    {
        device ??= _device;
        Assert.Equal(AttestationOutcome.Attested, await Attest(service, device, c => device.Attestation(_authority, c, appId)));
    }

    // The attestation.

    [Fact]
    public async Task AValidAttestationStoresTheKeyIdPublicKeyAndCounterOnly()
    {
        await Attested(Service());

        var key = Assert.Single(_store.Keys).Value;
        Assert.Equal(Convert.ToHexStringLower(_device.KeyIdBytes), key.RowKey);
        Assert.Equal(Convert.ToBase64String(_device.Point), key.PublicKey);
        Assert.Equal(0, key.Counter);
        Assert.Equal(TestDevice.OnCall, key.AppId);
        Assert.Equal("production", key.Environment);
        Assert.Equal(_clock.Now, key.Created);
        // Nothing else is kept: not the certificate, not Apple's receipt.
        Assert.Equal(
            ["AppId", "Counter", "Created", "ETag", "Environment", "PartitionKey", "PublicKey", "RowKey", "Timestamp"],
            typeof(AttestedKey).GetProperties().Select(p => p.Name).Order(StringComparer.Ordinal));
    }

    [Fact]
    public async Task TheMenuBarAppAndTheDevelopmentEnvironmentAreTaken()
    {
        var service = Service();
        Assert.Equal(AttestationOutcome.Attested, await Attest(service, _device, c => _device.Attestation(_authority, c, TestDevice.MenuBar, AppAttestService.DevelopmentAaguid)));

        var key = Assert.Single(_store.Keys).Value;
        Assert.Equal((TestDevice.MenuBar, "development"), (key.AppId, key.Environment));
    }

    [Theory]
    [InlineData(AppAttestService.TeamId + ".com.kainor.tenantkeep.posture")]
    [InlineData("ABCDE12345.com.kainor.tenantkeep.oncall")]
    [InlineData("com.kainor.tenantkeep.oncall")]
    public async Task AWrongAppIdIsRefused(string appId)
    {
        Assert.Equal(AttestationOutcome.NotGenuine, await Attest(Service(), _device, c => _device.Attestation(_authority, c, appId)));
        Assert.Empty(_store.Keys);
    }

    [Theory]
    [InlineData("appattestproduct")]
    [InlineData("appattestdevelo\0")]
    [InlineData("\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0")]
    public async Task AWrongEnvironmentIsRefused(string aaguid)
    {
        var bytes = Encoding.ASCII.GetBytes(aaguid);
        Assert.Equal(AttestationOutcome.NotGenuine, await Attest(Service(), _device, c => _device.Attestation(_authority, c, aaguid: bytes)));
        Assert.Empty(_store.Keys);
    }

    [Fact]
    public async Task AReplayedChallengeIsRefused()
    {
        var service = Service();
        var challenge = await service.NewChallengeAsync(default);
        Assert.Equal(AttestationOutcome.Attested, await Attest(service, _device, c => _device.Attestation(_authority, c), challenge));

        using var other = new TestDevice();
        Assert.Equal(AttestationOutcome.ChallengeRefused, await Attest(service, other, c => other.Attestation(_authority, c), challenge));
        Assert.Single(_store.Keys);
    }

    [Fact]
    public async Task AChallengeIsUsedUpEvenByAnAttestationThatFails()
    {
        var service = Service();
        var challenge = await service.NewChallengeAsync(default);
        Assert.Equal(AttestationOutcome.NotGenuine, await Attest(service, _device, c => _device.Attestation(_authority, c, aaguid: new byte[16]), challenge));
        Assert.Equal(AttestationOutcome.ChallengeRefused, await Attest(service, _device, c => _device.Attestation(_authority, c), challenge));
    }

    [Fact]
    public async Task AChallengeExpiresAfterFiveMinutes()
    {
        var service = Service();
        var challenge = await service.NewChallengeAsync(default);
        _clock.Now = _clock.Now.AddSeconds(AppAttestService.ChallengeSeconds);
        Assert.Equal(AttestationOutcome.ChallengeRefused, await Attest(service, _device, c => _device.Attestation(_authority, c), challenge));

        _clock.Now = _clock.Now.AddSeconds(-1);
        var fresh = await service.NewChallengeAsync(default);
        _clock.Now = _clock.Now.AddSeconds(AppAttestService.ChallengeSeconds - 1);
        Assert.Equal(AttestationOutcome.Attested, await Attest(service, _device, c => _device.Attestation(_authority, c), fresh));
    }

    [Fact]
    public async Task AChallengeFromAnInstanceWhoseClockIsALittleAheadIsTaken()
    {
        var ahead = new Clock(_clock.Now.AddSeconds(AppAttestService.ClockAllowanceSeconds));
        var issuer = new AppAttestService(_store, _challengeKey, ahead, _authority.Root, AppAttestService.KainorAppIds);
        var challenge = await issuer.NewChallengeAsync(default);
        Assert.Equal(AttestationOutcome.Attested, await Attest(Service(), _device, c => _device.Attestation(_authority, c), challenge));

        // Further ahead than the allowance is not a challenge any instance should have issued.
        ahead.Now = _clock.Now.AddSeconds(AppAttestService.ClockAllowanceSeconds + 1);
        using var other = new TestDevice();
        var tooFar = await issuer.NewChallengeAsync(default);
        Assert.Equal(AttestationOutcome.ChallengeRefused, await Attest(Service(), other, c => other.Attestation(_authority, c), tooFar));
    }

    [Fact]
    public void TheChainIsBuiltFromThePinnedRootAndTheAttestationAloneAndFetchesNothing()
    {
        using var chain = Service().NewChain([]);
        var policy = chain.ChainPolicy;
        Assert.True(policy.DisableCertificateDownloads);
        Assert.Equal(X509ChainTrustMode.CustomRootTrust, policy.TrustMode);
        Assert.Equal(X509RevocationMode.NoCheck, policy.RevocationMode);
        var root = Assert.Single(policy.CustomTrustStore);
        Assert.Equal(_authority.Root.RawData, root.RawData);
        Assert.Empty(policy.ExtraStore);
        Assert.Equal(_clock.Now.UtcDateTime, policy.VerificationTime);
    }

    [Fact]
    public async Task AChallengeTheServiceDidNotIssueIsRefused()
    {
        var service = Service();
        var issued = await service.NewChallengeAsync(default);
        var otherKey = new AppAttestService(_store, new FixedChallengeKey { Bytes = new byte[32] }, _clock, _authority.Root, AppAttestService.KainorAppIds);
        var foreign = await otherKey.NewChallengeAsync(default);
        // One character of the issued challenge's random part changed.
        var edited = issued[..20] + (issued[20] == 'A' ? 'B' : 'A') + issued[21..];

        foreach (var challenge in new[] { foreign, edited, "not-a-challenge" })
            Assert.Equal(AttestationOutcome.ChallengeRefused, await Attest(service, _device, c => _device.Attestation(_authority, c), challenge));
        Assert.Empty(_store.Used);
    }

    [Fact]
    public async Task AChainToAnotherRootIsRefused()
    {
        // The service as it runs, pinned to Apple's root, refuses the stand-in authority's chain.
        var pinned = new AppAttestService(_store, _challengeKey, _clock, allowDevelopment: true);
        Assert.Equal(AttestationOutcome.NotGenuine, await Attest(pinned, _device, c => _device.Attestation(_authority, c)));

        // And a chain from another authority is refused by a service pinned to this one.
        using var stranger = new TestAuthority(_clock.Now, "Someone Else's Root");
        Assert.Equal(AttestationOutcome.NotGenuine, await Attest(Service(), _device, c => _device.Attestation(stranger, c)));
        Assert.Empty(_store.Keys);
    }

    [Fact]
    public async Task ACredentialCertificateWithoutItsIntermediateIsRefused()
    {
        Assert.Equal(AttestationOutcome.NotGenuine, await Attest(Service(), _device, c => _device.Attestation(_authority, c, withIntermediate: false)));
    }

    [Fact]
    public async Task ACredentialCertificateThatHasExpiredIsRefused()
    {
        // The stand-in authority dates each credential certificate from when it was made, so
        // four days on, a certificate it issues for a fresh challenge has already expired.
        _clock.Now = _clock.Now.AddDays(4);
        Assert.Equal(AttestationOutcome.NotGenuine, await Attest(Service(), _device, c => _device.Attestation(_authority, c)));

        // The same, made by an authority of today, is taken.
        using var current = new TestAuthority(_clock.Now);
        var service = new AppAttestService(_store, _challengeKey, _clock, current.Root, AppAttestService.KainorAppIds);
        Assert.Equal(AttestationOutcome.Attested, await Attest(service, _device, c => _device.Attestation(current, c)));
    }

    [Fact]
    public async Task ANonceForAnotherChallengeIsRefused()
    {
        var service = Service();
        var other = await service.NewChallengeAsync(default);
        Assert.Equal(AttestationOutcome.NotGenuine, await Attest(service, _device, c => _device.Attestation(_authority, c, nonceChallenge: other)));
    }

    [Fact]
    public async Task AKeyIdThatIsNotTheCertificatesKeyIsRefused()
    {
        using var other = new TestDevice();
        var service = Service();
        var challenge = await service.NewChallengeAsync(default);
        // The other device's key ID with this device's attestation.
        var outcome = await service.AttestAsync(new AttestationInput(other.KeyId, challenge, _device.Attestation(_authority, challenge, credentialId: other.KeyIdBytes)), default);
        Assert.Equal(AttestationOutcome.NotGenuine, outcome);
        Assert.Empty(_store.Keys);
    }

    [Fact]
    public async Task ACredentialIdThatIsNotTheKeyIdIsRefused()
    {
        Assert.Equal(AttestationOutcome.NotGenuine, await Attest(Service(), _device, c => _device.Attestation(_authority, c, credentialId: new byte[32])));
    }

    [Fact]
    public async Task AnAttestationWithACounterIsRefused()
    {
        Assert.Equal(AttestationOutcome.NotGenuine, await Attest(Service(), _device, c => _device.Attestation(_authority, c, counter: 1)));
    }

    [Theory]
    [InlineData("packed")]
    [InlineData("none")]
    public async Task AnotherFormatIsRefused(string format)
    {
        Assert.Equal(AttestationOutcome.NotGenuine, await Attest(Service(), _device, c => _device.Attestation(_authority, c, format: format)));
    }

    [Theory]
    [InlineData("AAEC")]
    [InlineData("not base64 at all!")]
    [InlineData("oA==")]
    public async Task AnAttestationThatIsNotCborIsRefused(string attestation)
    {
        Assert.Equal(AttestationOutcome.NotGenuine, await Attest(Service(), _device, _ => attestation));
    }

    [Fact]
    public async Task AttestingTheSameKeyAgainKeepsItsCounter()
    {
        var service = Service();
        await Attested(service);
        Assert.True((await service.VerifyAsync(new AttestInput(_device.KeyId, _device.Assertion("POST /feedback", [1], 7), "POST /feedback", [1]), default)).Genuine);

        await Attested(service);
        Assert.Equal(7, Assert.Single(_store.Keys).Value.Counter);
    }

    [Fact]
    public void ApplesRootIsPinnedAsDownloaded()
    {
        using var root = AppleAppAttestRoot.Load();
        Assert.Equal(AppleAppAttestRoot.Sha256Fingerprint, Convert.ToHexString(SHA256.HashData(root.RawData)));
        Assert.Equal("Apple App Attestation Root CA", root.GetNameInfo(X509NameType.SimpleName, forIssuer: false));
        Assert.Equal(root.SubjectName.RawData, root.IssuerName.RawData);
    }

    // The assertion on every call.

    static readonly byte[] SendBody = Encoding.UTF8.GetBytes("""{"kind":"bug","text":"hi"}""");

    Task<AttestVerdict> Verify(AppAttestService service, string assertion, string request = "POST /feedback", byte[]? signed = null, string? keyId = null) =>
        service.VerifyAsync(new AttestInput(keyId ?? _device.KeyId, assertion, request, signed ?? SendBody), default);

    [Fact]
    public async Task AValidAssertionIsGenuineAndItsCounterIsStored()
    {
        var service = Service();
        await Attested(service);

        var verdict = await Verify(service, _device.Assertion("POST /feedback", SendBody, 1));

        Assert.True(verdict.Genuine);
        Assert.Equal(Convert.ToHexStringLower(_device.KeyIdBytes), verdict.CallerKey);
        Assert.Equal(1, Assert.Single(_store.Keys).Value.Counter);
    }

    [Fact]
    public async Task AFallingOrRepeatedCounterIsRefused()
    {
        var service = Service();
        await Attested(service);
        Assert.True((await Verify(service, _device.Assertion("POST /feedback", SendBody, 5))).Genuine);

        Assert.False((await Verify(service, _device.Assertion("POST /feedback", SendBody, 4))).Genuine);
        // The same assertion again: its counter is no longer above the stored one.
        Assert.False((await Verify(service, _device.Assertion("POST /feedback", SendBody, 5))).Genuine);
        Assert.Equal(5, Assert.Single(_store.Keys).Value.Counter);
        Assert.True((await Verify(service, _device.Assertion("POST /feedback", SendBody, 6))).Genuine);
    }

    [Fact]
    public async Task TheSameAssertionIsTakenOnce()
    {
        var service = Service();
        await Attested(service);
        var assertion = _device.Assertion("POST /feedback", SendBody, 1);
        Assert.True((await Verify(service, assertion)).Genuine);
        Assert.False((await Verify(service, assertion)).Genuine);
    }

    [Fact]
    public async Task ABadSignatureIsRefused()
    {
        var service = Service();
        await Attested(service);
        using var stranger = ECDsa.Create(ECCurve.NamedCurves.nistP256);

        Assert.False((await Verify(service, _device.Assertion("POST /feedback", SendBody, 1, signWith: stranger))).Genuine);
        Assert.Equal(0, Assert.Single(_store.Keys).Value.Counter);
    }

    [Fact]
    public async Task AnAssertionCoversTheRequestAndWhatItSigns()
    {
        var service = Service();
        await Attested(service);
        var assertion = _device.Assertion("POST /feedback", SendBody, 1);

        Assert.False((await Verify(service, assertion, signed: [.. SendBody, (byte)' '])).Genuine);
        Assert.False((await Verify(service, assertion, request: "POST /feedback/threads/TK-1/reply")).Genuine);
        var tokens = Encoding.UTF8.GetBytes("aaaa,bbbb");
        Assert.False((await Verify(service, _device.Assertion("GET /feedback/threads", tokens, 2), "GET /feedback/threads", Encoding.UTF8.GetBytes("aaaa,cccc"))).Genuine);
        Assert.Equal(0, Assert.Single(_store.Keys).Value.Counter);
    }

    [Fact]
    public async Task AnUnknownKeyIsRefused()
    {
        var service = Service();
        await Attested(service);
        using var unknown = new TestDevice();

        var verdict = await Verify(service, unknown.Assertion("POST /feedback", SendBody, 1), keyId: unknown.KeyId);
        Assert.False(verdict.Genuine);
        Assert.Null(verdict.CallerKey);
    }

    [Fact]
    public async Task AnAssertionNamingAnotherKeyIsRefused()
    {
        var service = Service();
        await Attested(service);
        using var other = new TestDevice();
        await Attested(service, other);

        // This device's assertion, sent under the other device's key ID.
        Assert.False((await Verify(service, _device.Assertion("POST /feedback", SendBody, 1), keyId: other.KeyId)).Genuine);
    }

    [Fact]
    public async Task AnAssertionForTheOtherAppIsRefused()
    {
        var service = Service();
        await Attested(service);
        Assert.False((await Verify(service, _device.Assertion("POST /feedback", SendBody, 1, appId: TestDevice.MenuBar))).Genuine);
    }

    [Theory]
    [InlineData(null, "assertion")]
    [InlineData("key", null)]
    [InlineData("AAAA", "AAAA")]
    [InlineData("not base64!", "not base64!")]
    public async Task MissingOrUnreadableHeadersAreRefused(string? keyId, string? assertion)
    {
        var service = Service();
        await Attested(service);
        Assert.False((await service.VerifyAsync(new AttestInput(keyId, assertion, "POST /feedback", SendBody), default)).Genuine);
    }

    [Fact]
    public async Task AnAssertionThatIsNotTheRightCborIsRefused()
    {
        var service = Service();
        await Attested(service);
        var writer = new CborWriter();
        writer.WriteStartMap(1);
        writer.WriteTextString("signature");
        writer.WriteByteString([1, 2, 3]);
        writer.WriteEndMap();
        Assert.False((await Verify(service, Convert.ToBase64String(writer.Encode()))).Genuine);
    }

    [Fact]
    public async Task ACounterWriteThatLosesARaceReadsTheKeyAgain()
    {
        var service = Service();
        await Attested(service);
        var keyId = Convert.ToHexStringLower(_device.KeyIdBytes);

        // Another call with counter 3 is written first: this call's 5 is still above it.
        var raced = false;
        _store.BeforeUpdate = _ => { if (!raced) { raced = true; _store.WriteCounter(keyId, 3); } };
        Assert.True((await Verify(service, _device.Assertion("POST /feedback", SendBody, 5))).Genuine);
        Assert.Equal(5, _store.Keys[keyId].Counter);

        // Another call with counter 9 is written first: this call's 7 is now below it.
        raced = false;
        _store.BeforeUpdate = _ => { if (!raced) { raced = true; _store.WriteCounter(keyId, 9); } };
        Assert.False((await Verify(service, _device.Assertion("POST /feedback", SendBody, 7))).Genuine);
        Assert.Equal(9, _store.Keys[keyId].Counter);
    }

    [Fact]
    public async Task TheChallengeKeyIsDerivedAndNotTheEmailKey()
    {
        var derived = await new DerivedChallengeKey(new EmailKey()).ReadAsync(default);
        Assert.Equal(32, derived.Length);
        Assert.NotEqual(EmailKey.Bytes, derived);
        Assert.Equal(derived, await new DerivedChallengeKey(new EmailKey()).ReadAsync(default));
    }
}
