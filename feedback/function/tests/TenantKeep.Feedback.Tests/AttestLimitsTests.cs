using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Kainor.TenantKeep.Feedback;

namespace Kainor.TenantKeep.Feedback.Tests;

/// <summary>
/// F2b's leftovers (loop F2c): the certificate limit, disposing certificates already loaded,
/// and the setting that refuses App Attest's development environment in production.
/// </summary>
public sealed class AttestLimitsTests : IDisposable
{
    readonly Clock _clock = new(new DateTimeOffset(2026, 12, 8, 12, 0, 0, TimeSpan.Zero));
    readonly MemoryAttestStore _store = new();
    readonly TestAuthority _authority;
    readonly TestDevice _device = new();

    public AttestLimitsTests() { _authority = new TestAuthority(_clock.Now); }

    public void Dispose()
    {
        _authority.Dispose();
        _device.Dispose();
    }

    AppAttestService Service(bool allowDevelopment = true) =>
        new(_store, new FixedChallengeKey(), _clock, _authority.Root, AppAttestService.KainorAppIds, allowDevelopment);

    async Task<AttestationOutcome> Attest(AppAttestService service, Func<string, string> attestation)
    {
        var challenge = await service.NewChallengeAsync(default);
        return await service.AttestAsync(new AttestationInput(_device.KeyId, challenge, attestation(challenge)), default);
    }

    // The certificate limit.

    [Fact]
    public async Task AnAttestationAtTheCertificateLimitIsStillTaken()
    {
        var extra = AppAttestService.MaxCertificates - 2;
        Assert.Equal(AttestationOutcome.Attested, await Attest(Service(), c => _device.Attestation(_authority, c, extraCertificates: extra)));
    }

    [Fact]
    public async Task AnAttestationOverTheCertificateLimitIsRefused()
    {
        var extra = AppAttestService.MaxCertificates - 1;
        Assert.Equal(AttestationOutcome.NotGenuine, await Attest(Service(), c => _device.Attestation(_authority, c, extraCertificates: extra)));
        Assert.Empty(_store.Keys);
    }

    [Fact]
    public void TheCertificateLimitIsHeldWhileReadingBeforeAnyCertificateIsLoaded()
    {
        var over = Convert.FromBase64String(_device.Attestation(_authority, "c", extraCertificates: AppAttestService.MaxCertificates - 1));
        Assert.Throws<FormatException>(() => AppAttestFormat.ReadAttestation(over));

        var at = Convert.FromBase64String(_device.Attestation(_authority, "c", extraCertificates: AppAttestService.MaxCertificates - 2));
        Assert.Equal(AppAttestService.MaxCertificates, AppAttestFormat.ReadAttestation(at).Certificates.Count);
    }

    // Disposing what was loaded.

    [Fact]
    public void CertificatesAlreadyLoadedAreDisposedWhenALaterOneFails()
    {
        var loaded = new List<X509Certificate2>();
        X509Certificate2 Load(byte[] raw)
        {
            if (raw.Length == 1) throw new CryptographicException("unreadable");
            var certificate = X509CertificateLoader.LoadCertificate(raw);
            loaded.Add(certificate);
            return certificate;
        }

        Assert.Throws<CryptographicException>(() =>
            AppAttestService.LoadAll([_authority.Intermediate.RawData, _authority.Root.RawData, [0]], Load));

        Assert.Equal(2, loaded.Count);
        Assert.All(loaded, c => Assert.Equal(IntPtr.Zero, c.Handle));
    }

    [Fact]
    public void CertificatesThatAllLoadAreHandedBackUndisposed()
    {
        var all = AppAttestService.LoadAll([_authority.Intermediate.RawData, _authority.Root.RawData], X509CertificateLoader.LoadCertificate);
        try
        {
            Assert.All(all, c => Assert.NotEqual(IntPtr.Zero, c.Handle));
        }
        finally
        {
            foreach (var c in all) c.Dispose();
        }
    }

    [Fact]
    public async Task AnUnreadableSecondCertificateIsNotGenuine()
    {
        // The attestation with a certificate that cannot be loaded after the credential one.
        var outcome = await Attest(Service(), c => Corrupt(_device.Attestation(_authority, c)));
        Assert.Equal(AttestationOutcome.NotGenuine, outcome);
    }

    /// The attestation with its intermediate certificate's first byte changed, so it no longer loads.
    string Corrupt(string attestation)
    {
        var bytes = Convert.FromBase64String(attestation);
        var intermediate = _authority.Intermediate.RawData;
        var at = bytes.AsSpan().IndexOf(intermediate);
        Assert.True(at > 0);
        bytes[at] = 0x00;
        return Convert.ToBase64String(bytes);
    }

    // The development environment.

    [Fact]
    public async Task TheDevelopmentEnvironmentIsRefusedWhenNotAllowed()
    {
        var outcome = await Attest(Service(allowDevelopment: false), c => _device.Attestation(_authority, c, aaguid: AppAttestService.DevelopmentAaguid));
        Assert.Equal(AttestationOutcome.NotGenuine, outcome);
        Assert.Empty(_store.Keys);
    }

    [Fact]
    public async Task TheProductionEnvironmentIsTakenWhenDevelopmentIsNotAllowed()
    {
        Assert.Equal(AttestationOutcome.Attested, await Attest(Service(allowDevelopment: false), c => _device.Attestation(_authority, c)));
    }

    [Fact]
    public async Task TheDevelopmentEnvironmentIsTakenWhenAllowed()
    {
        var outcome = await Attest(Service(allowDevelopment: true), c => _device.Attestation(_authority, c, aaguid: AppAttestService.DevelopmentAaguid));
        Assert.Equal(AttestationOutcome.Attested, outcome);
    }

    [Fact]
    public async Task ADevelopmentKeyStoredWhileAllowedIsRefusedOnceItIsNot()
    {
        await Attest(Service(allowDevelopment: true), c => _device.Attestation(_authority, c, aaguid: AppAttestService.DevelopmentAaguid));
        Assert.Equal("development", Assert.Single(_store.Keys).Value.Environment);

        var call = new AttestInput(_device.KeyId, _device.Assertion("POST /feedback", [1], 1), "POST /feedback", [1]);
        Assert.False((await Service(allowDevelopment: false).VerifyAsync(call, default)).Genuine);
        Assert.True((await Service(allowDevelopment: true).VerifyAsync(call, default)).Genuine);
    }

    [Theory]
    [InlineData(null, null, false)]
    [InlineData(null, "Production", false)]
    [InlineData("", "Production", false)]
    [InlineData(null, "Development", true)]
    [InlineData(null, "development", true)]
    [InlineData("false", "Development", false)]
    [InlineData("true", null, true)]
    [InlineData("True", "Production", true)]
    [InlineData(" false ", null, false)]
    public void TheSettingDefaultsToRefusingOutsideDevelopment(string? setting, string? functionsEnvironment, bool allowed)
    {
        Assert.Equal(allowed, FeedbackOptions.AllowDevelopment(setting, functionsEnvironment));
    }

    [Theory]
    [InlineData("yes")]
    [InlineData("1")]
    public void ASettingThatIsNotTrueOrFalseStopsTheService(string setting)
    {
        Assert.Throws<InvalidOperationException>(() => FeedbackOptions.AllowDevelopment(setting, "Development"));
    }
}
