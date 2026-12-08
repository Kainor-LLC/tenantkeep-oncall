using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace Kainor.TenantKeep.Feedback;

/// <summary>
/// What the phone sends with every call to prove it is the genuine app: its App Attest key ID
/// and an assertion over the call. <paramref name="Request"/> is the method and path, for
/// example "POST /feedback" or "POST /feedback/threads/TK-142/reply"; <paramref name="Signed"/>
/// is the body, or for GET /feedback/threads the X-Feedback-Tokens header's value, so the
/// tokens are covered too. <see cref="AppAttestService.ClientData"/> says how they are joined.
/// </summary>
public sealed record AttestInput(string? KeyId, string? Assertion, string Request, byte[] Signed);

/// <summary>
/// The answer. <paramref name="CallerKey"/> is the attested key, which the rate limit counts
/// by; set only when <paramref name="Genuine"/>.
/// </summary>
public sealed record AttestVerdict(bool Genuine, string? CallerKey = null);

/// <summary>POST /feedback/attest: the key ID, the challenge it was attested over, and Apple's attestation object, base64.</summary>
public sealed record AttestationInput(string? KeyId, string? Challenge, string? Attestation);

public enum AttestationOutcome
{
    /// <summary>The key is verified and stored (or was already).</summary>
    Attested,
    /// <summary>The challenge is not one the service issued, has expired, or was used.</summary>
    ChallengeRefused,
    /// <summary>The attestation is not the genuine app's.</summary>
    NotGenuine,
}

/// <summary>Apple App Attest (FEEDBACK-PLAN.md, "The service"; loop F2b). Every endpoint asks it before doing anything with what was sent.</summary>
public interface IAppAttest
{
    /// <summary>A new challenge: single use, valid for <see cref="AppAttestService.ChallengeSeconds"/>.</summary>
    Task<string> NewChallengeAsync(CancellationToken cancel);
    /// <summary>Verifies a key's one-time attestation and stores the key.</summary>
    Task<AttestationOutcome> AttestAsync(AttestationInput input, CancellationToken cancel);
    /// <summary>Verifies an assertion with a stored key, and takes its counter.</summary>
    Task<AttestVerdict> VerifyAsync(AttestInput input, CancellationToken cancel);
}

/// <summary>The key challenges are signed with, so any instance of the service can check one another issued.</summary>
public interface IChallengeKey
{
    Task<byte[]> ReadAsync(CancellationToken cancel);
}

/// <summary>
/// The challenge key, derived with HKDF-SHA256 from the email HMAC's key in Key Vault under
/// its own label, so it needs no secret of its own and an HMAC under one key says nothing
/// about the other.
/// </summary>
public sealed class DerivedChallengeKey(IEmailKey master) : IChallengeKey
{
    static readonly byte[] Label = "tenantkeep-feedback-challenge-v1"u8.ToArray();

    public async Task<byte[]> ReadAsync(CancellationToken cancel) =>
        HKDF.DeriveKey(HashAlgorithmName.SHA256, await master.ReadAsync(cancel), 32, salt: null, info: Label);
}

/// <summary>
/// Apple App Attest, as Apple's "Validating apps that connect to your server" describes it.
///
/// Once per install: the app asks for a challenge, has DCAppAttestService attest its key over
/// the SHA-256 of the challenge's UTF-8, and posts the attestation. The service checks the
/// certificate chain to Apple's pinned root, the nonce in the credential certificate against
/// SHA-256(authenticator data || client data hash), that the key ID is the SHA-256 of the
/// certificate's public key and is the credential ID, that the app ID is one of Kainor's two,
/// that the counter is 0 and the AAGUID is App Attest's production or development one. It
/// keeps the key ID, the public key, the counter, the app ID and the environment.
///
/// On every call after that: an assertion over the call (<see cref="ClientData"/>), whose
/// signature the stored public key must verify, whose app ID hash must be the key's app's, and
/// whose counter must be above the stored one; the new counter is stored before the call goes
/// on, so the same assertion is taken once.
/// </summary>
public sealed class AppAttestService : IAppAttest
{
    /// <summary>Kainor LLC's Apple team ID, as the app projects' DEVELOPMENT_TEAM has it.</summary>
    public const string TeamId = "72C7PQBP52";
    public static readonly IReadOnlyList<string> KainorAppIds = [TeamId + ".com.kainor.tenantkeep.oncall", TeamId + ".com.kainor.tenantkeep.menubar"];

    /// <summary>App Attest's AAGUIDs: "appattest" and seven zero bytes for production, "appattestdevelop" for development.</summary>
    public static readonly byte[] ProductionAaguid = [.. "appattest"u8, 0, 0, 0, 0, 0, 0, 0];
    public static readonly byte[] DevelopmentAaguid = [.. "appattestdevelop"u8];

    public const int ChallengeSeconds = 300;
    /// <summary>How far ahead of this instance's clock another instance's may be when it issued a challenge.</summary>
    public const int ClockAllowanceSeconds = 30;
    const byte ChallengeVersion = 1;
    const int ChallengeRandomBytes = 16;
    /// <summary>How often a counter write that lost a race with another call of the same key is tried again.</summary>
    const int CounterAttempts = 3;
    /// <summary>
    /// The most certificates an attestation may carry. Apple's carries two, the credential
    /// certificate and its intermediate; more is refused before any is loaded or a chain built.
    /// </summary>
    public const int MaxCertificates = 4;

    readonly IAttestStore _store;
    readonly IChallengeKey _challengeKey;
    readonly TimeProvider _time;
    readonly X509Certificate2 _root;
    readonly IReadOnlyList<string> _appIds;
    readonly bool _allowDevelopment;

    /// <param name="allowDevelopment">
    /// Whether App Attest's development environment (an Xcode build's keys) is taken, from
    /// <see cref="FeedbackOptions.AllowDevelopmentAppAttest"/>: refused in production unless
    /// the setting says otherwise.
    /// </param>
    public AppAttestService(IAttestStore store, IChallengeKey challengeKey, TimeProvider time, bool allowDevelopment)
        : this(store, challengeKey, time, AppleAppAttestRoot.Load(), KainorAppIds, allowDevelopment) { }

    /// <summary>Another root and app IDs, so a test can attest with keys and certificates it made.</summary>
    internal AppAttestService(IAttestStore store, IChallengeKey challengeKey, TimeProvider time, X509Certificate2 root, IReadOnlyList<string> appIds, bool allowDevelopment = true)
    {
        _store = store;
        _challengeKey = challengeKey;
        _time = time;
        _root = root;
        _appIds = appIds;
        _allowDevelopment = allowDevelopment;
    }

    /// <summary>
    /// What an assertion's client data hash is the SHA-256 of: the method and path, a line
    /// feed, then the signed bytes, for example "POST /feedback\n" followed by the body.
    /// </summary>
    public static byte[] ClientData(string request, byte[] signed) => [.. Encoding.UTF8.GetBytes(request + "\n"), .. signed];

    // Challenges. A challenge is version (1 byte) || expiry, Unix seconds (8, big-endian) ||
    // random (16) || HMAC-SHA256 of the first 25 bytes under the challenge key, base64url. It
    // is stored only once it is used, keyed by its random part, so issuing one writes nothing.

    public async Task<string> NewChallengeAsync(CancellationToken cancel)
    {
        var body = new byte[1 + 8 + ChallengeRandomBytes];
        body[0] = ChallengeVersion;
        BinaryPrimitives.WriteInt64BigEndian(body.AsSpan(1, 8), _time.GetUtcNow().ToUnixTimeSeconds() + ChallengeSeconds);
        RandomNumberGenerator.Fill(body.AsSpan(9));
        var mac = HMACSHA256.HashData(await _challengeKey.ReadAsync(cancel), body);
        return Base64Url([.. body, .. mac]);
    }

    /// <summary>The challenge's random part and expiry when the service issued it and it has not expired; null otherwise.</summary>
    async Task<(string Id, DateTimeOffset Expires)?> ReadChallengeAsync(string? challenge, CancellationToken cancel)
    {
        if (challenge is null || FromBase64Url(challenge) is not { Length: 1 + 8 + ChallengeRandomBytes + 32 } raw || raw[0] != ChallengeVersion) return null;
        var body = raw[..(1 + 8 + ChallengeRandomBytes)];
        var mac = HMACSHA256.HashData(await _challengeKey.ReadAsync(cancel), body);
        if (!CryptographicOperations.FixedTimeEquals(mac, raw[body.Length..])) return null;
        var expires = DateTimeOffset.FromUnixTimeSeconds(BinaryPrimitives.ReadInt64BigEndian(body.AsSpan(1, 8)));
        var now = _time.GetUtcNow();
        if (expires <= now || expires > now.AddSeconds(ChallengeSeconds + ClockAllowanceSeconds)) return null;
        return (Convert.ToHexStringLower(body.AsSpan(9)), expires);
    }

    public async Task<AttestationOutcome> AttestAsync(AttestationInput input, CancellationToken cancel)
    {
        if (await ReadChallengeAsync(input.Challenge, cancel) is not { } challenge) return AttestationOutcome.ChallengeRefused;
        // Used from here on, whatever the attestation turns out to be.
        if (!await _store.UseChallengeAsync(challenge.Id, challenge.Expires, cancel)) return AttestationOutcome.ChallengeRefused;

        if (FromBase64(input.KeyId) is not { Length: 32 } keyId || FromBase64(input.Attestation) is not { } raw) return AttestationOutcome.NotGenuine;
        AttestedKey key;
        try
        {
            key = Verify(keyId, Encoding.UTF8.GetBytes(input.Challenge!), AppAttestFormat.ReadAttestation(raw)) ?? throw new FormatException();
        }
        catch (Exception e) when (e is FormatException or CryptographicException)
        {
            return AttestationOutcome.NotGenuine;
        }
        // A key already there is the same key (its ID is its public key's hash), attested again
        // over a new challenge. Its counter is left as it is.
        await _store.AddKeyAsync(key, cancel);
        return AttestationOutcome.Attested;
    }

    /// <summary>The key to store when the attestation holds, or null.</summary>
    AttestedKey? Verify(byte[] keyId, byte[] challenge, AttestationObject attestation)
    {
        if (attestation.Format != "apple-appattest" || attestation.Certificates.Count < 2) return null;

        // 1. The chain, from the credential certificate through Apple's intermediate to the
        //    pinned root, at the service's time. No other root and no revocation check: Apple
        //    publishes none for App Attest.
        var certificates = LoadAll(attestation.Certificates, X509CertificateLoader.LoadCertificate);
        try
        {
            var leaf = certificates[0];
            using var chain = NewChain(certificates.Skip(1));
            if (!chain.Build(leaf)) return null;
            if (!chain.ChainElements[^1].Certificate.RawDataMemory.Span.SequenceEqual(_root.RawDataMemory.Span)) return null;

            // 2 to 4. The nonce: SHA-256(authenticator data || SHA-256(challenge)), in the
            //    credential certificate.
            var nonce = SHA256.HashData([.. attestation.AuthenticatorData, .. SHA256.HashData(challenge)]);
            if (!CryptographicOperations.FixedTimeEquals(nonce, AppAttestFormat.ReadNonce(leaf))) return null;

            // 5. The key ID is the SHA-256 of the certificate's public key, the uncompressed point.
            using var publicKey = leaf.GetECDsaPublicKey();
            if (publicKey is null) return null;
            var point = UncompressedPoint(publicKey);
            if (point is null || !CryptographicOperations.FixedTimeEquals(SHA256.HashData(point), keyId)) return null;

            // 6 to 9. The authenticator data: one of Kainor's app IDs, a counter of 0, App
            //    Attest's production or development AAGUID, and the key ID as the credential ID.
            var data = AppAttestFormat.ReadAuthenticatorData(attestation.AuthenticatorData, attested: true);
            var appId = _appIds.FirstOrDefault(id => CryptographicOperations.FixedTimeEquals(SHA256.HashData(Encoding.UTF8.GetBytes(id)), data.RpIdHash));
            if (appId is null || data.Counter != 0) return null;
            var environment = data.Aaguid!.AsSpan().SequenceEqual(ProductionAaguid) ? "production"
                : data.Aaguid.AsSpan().SequenceEqual(DevelopmentAaguid) ? "development"
                : null;
            if (environment is null || !data.CredentialId!.AsSpan().SequenceEqual(keyId)) return null;
            if (environment == "development" && !_allowDevelopment) return null;

            return new AttestedKey
            {
                RowKey = Convert.ToHexStringLower(keyId),
                PublicKey = Convert.ToBase64String(point),
                Counter = 0,
                AppId = appId,
                Environment = environment,
                Created = _time.GetUtcNow(),
            };
        }
        finally
        {
            foreach (var c in certificates) c.Dispose();
        }
    }

    /// <summary>
    /// Every certificate, loaded. When one fails to load, the ones already loaded are disposed
    /// before the failure goes on to the caller.
    /// </summary>
    internal static List<X509Certificate2> LoadAll(IReadOnlyList<byte[]> raw, Func<byte[], X509Certificate2> load)
    {
        var loaded = new List<X509Certificate2>(raw.Count);
        try
        {
            foreach (var bytes in raw) loaded.Add(load(bytes));
            return loaded;
        }
        catch
        {
            foreach (var c in loaded) c.Dispose();
            throw;
        }
    }

    /// <summary>
    /// The chain the credential certificate must build: the pinned root as the only trust,
    /// the attestation's own certificates as the only intermediates, no revocation check, at
    /// the service's time, and no certificate fetched from anywhere. The credential
    /// certificate comes from the caller, and on Linux .NET would otherwise follow its
    /// Authority Information Access address to look for a missing issuer.
    /// </summary>
    internal X509Chain NewChain(IEnumerable<X509Certificate2> intermediates)
    {
        var chain = new X509Chain();
        chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
        chain.ChainPolicy.CustomTrustStore.Add(_root);
        foreach (var intermediate in intermediates) chain.ChainPolicy.ExtraStore.Add(intermediate);
        chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
        chain.ChainPolicy.DisableCertificateDownloads = true;
        chain.ChainPolicy.VerificationTime = _time.GetUtcNow().UtcDateTime;
        return chain;
    }

    public async Task<AttestVerdict> VerifyAsync(AttestInput input, CancellationToken cancel)
    {
        var refused = new AttestVerdict(false);
        if (FromBase64(input.KeyId) is not { Length: 32 } keyIdBytes || FromBase64(input.Assertion) is not { } raw) return refused;
        AssertionObject assertion;
        AuthenticatorData data;
        try
        {
            assertion = AppAttestFormat.ReadAssertion(raw);
            data = AppAttestFormat.ReadAuthenticatorData(assertion.AuthenticatorData, attested: false);
        }
        catch (FormatException)
        {
            return refused;
        }

        var keyId = Convert.ToHexStringLower(keyIdBytes);
        var key = await _store.FindKeyAsync(keyId, cancel);
        if (key is null) return refused;
        // A key attested in the development environment while that was allowed is refused once it is not.
        if (key.Environment == "development" && !_allowDevelopment) return refused;

        // The signature is ECDSA P-256 with SHA-256 over the nonce, SHA-256(authenticator data
        // || SHA-256(client data)), as Apple's step 3 has it: the nonce is the signed message.
        var nonce = SHA256.HashData([.. assertion.AuthenticatorData, .. SHA256.HashData(ClientData(input.Request, input.Signed))]);
        try
        {
            using var publicKey = ImportPoint(Convert.FromBase64String(key.PublicKey));
            if (!publicKey.VerifyData(nonce, assertion.Signature, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence)) return refused;
        }
        catch (Exception e) when (e is CryptographicException or FormatException)
        {
            return refused;
        }
        if (!CryptographicOperations.FixedTimeEquals(SHA256.HashData(Encoding.UTF8.GetBytes(key.AppId)), data.RpIdHash)) return refused;

        // The counter, strictly rising. Written with the key's ETag, so two calls carrying the
        // same counter cannot both pass; a write that lost to another call reads the key again.
        for (var attempt = 0; attempt < CounterAttempts && key is not null; attempt++)
        {
            if (data.Counter <= key.Counter) return refused;
            key.Counter = data.Counter;
            if (await _store.UpdateKeyAsync(key, cancel)) return new AttestVerdict(true, keyId);
            key = await _store.FindKeyAsync(keyId, cancel);
        }
        return refused;
    }

    static byte[]? UncompressedPoint(ECDsa key)
    {
        var parameters = key.ExportParameters(false);
        if (parameters.Curve.Oid?.Value != ECCurve.NamedCurves.nistP256.Oid.Value || parameters.Q.X is not { Length: 32 } x || parameters.Q.Y is not { Length: 32 } y) return null;
        return [0x04, .. x, .. y];
    }

    static ECDsa ImportPoint(byte[] point)
    {
        if (point.Length != 65 || point[0] != 0x04) throw new FormatException("Not an uncompressed P-256 point.");
        return ECDsa.Create(new ECParameters { Curve = ECCurve.NamedCurves.nistP256, Q = new ECPoint { X = point[1..33], Y = point[33..] } });
    }

    static byte[]? FromBase64(string? value)
    {
        if (string.IsNullOrEmpty(value)) return null;
        var buffer = new byte[value.Length];
        return Convert.TryFromBase64String(value, buffer, out var written) ? buffer[..written] : FromBase64Url(value);
    }

    static byte[]? FromBase64Url(string value)
    {
        if (value.Length == 0 || value.Any(c => !(char.IsAsciiLetterOrDigit(c) || c is '-' or '_'))) return null;
        var standard = value.Replace('-', '+').Replace('_', '/');
        standard += new string('=', (4 - standard.Length % 4) % 4);
        var buffer = new byte[standard.Length];
        return Convert.TryFromBase64String(standard, buffer, out var written) ? buffer[..written] : null;
    }

    static string Base64Url(byte[] bytes) => Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');
}
