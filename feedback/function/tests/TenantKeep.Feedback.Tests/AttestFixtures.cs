using System.Buffers.Binary;
using System.Formats.Asn1;
using System.Formats.Cbor;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Azure;
using Kainor.TenantKeep.Feedback;

namespace Kainor.TenantKeep.Feedback.Tests;

/// <summary>
/// A stand-in for Apple's App Attest certificate authority: a root and an intermediate made
/// here with generated keys, issuing credential certificates the way Apple's does, with the
/// nonce in extension 1.2.840.113635.100.8.2. No real device or person's data is used.
/// </summary>
sealed class TestAuthority : IDisposable
{
    public X509Certificate2 Root { get; }
    public X509Certificate2 Intermediate { get; }
    // Certificates are signed through signature generators rather than certificates holding
    // their private keys, which on macOS would each go through a temporary keychain.
    readonly ECDsa _rootKey = ECDsa.Create(ECCurve.NamedCurves.nistP384);
    readonly ECDsa _intermediateKey = ECDsa.Create(ECCurve.NamedCurves.nistP384);
    readonly DateTimeOffset _now;

    public TestAuthority(DateTimeOffset now, string name = "Test App Attestation Root CA")
    {
        _now = now;
        var rootName = new X500DistinguishedName("CN=" + name);
        var rootRequest = new CertificateRequest(rootName, _rootKey, HashAlgorithmName.SHA384);
        rootRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        rootRequest.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
        rootRequest.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(rootRequest.PublicKey, false));
        Root = rootRequest.Create(rootName, X509SignatureGenerator.CreateForECDsa(_rootKey), now.AddYears(-1), now.AddYears(20), Serial());

        var intermediateName = new X500DistinguishedName("CN=Test App Attestation CA 1");
        var intermediateRequest = new CertificateRequest(intermediateName, _intermediateKey, HashAlgorithmName.SHA384);
        intermediateRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, true, 0, true));
        intermediateRequest.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
        intermediateRequest.CertificateExtensions.Add(X509AuthorityKeyIdentifierExtension.CreateFromCertificate(Root, true, false));
        intermediateRequest.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(intermediateRequest.PublicKey, false));
        Intermediate = intermediateRequest.Create(rootName, X509SignatureGenerator.CreateForECDsa(_rootKey), now.AddMonths(-6), now.AddYears(10), Serial());
    }

    /// <summary>A credential certificate for the device's key carrying this nonce, valid for a few days around now.</summary>
    public byte[] CredentialCertificate(ECDsa deviceKey, byte[] nonce)
    {
        var request = new CertificateRequest("CN=" + Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(16)), deviceKey, HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(new X509Extension(AppAttestFormat.NonceExtensionOid, NonceExtension(nonce), false));
        request.CertificateExtensions.Add(X509AuthorityKeyIdentifierExtension.CreateFromCertificate(Intermediate, true, false));
        using var leaf = request.Create(Intermediate.SubjectName, X509SignatureGenerator.CreateForECDsa(_intermediateKey), _now.AddDays(-1), _now.AddDays(3), Serial());
        return leaf.RawData;
    }

    /// <summary>SEQUENCE { [1] EXPLICIT OCTET STRING nonce }, as Apple encodes it.</summary>
    public static byte[] NonceExtension(byte[] nonce)
    {
        var writer = new AsnWriter(AsnEncodingRules.DER);
        using (writer.PushSequence())
        using (writer.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 1, isConstructed: true)))
            writer.WriteOctetString(nonce);
        return writer.Encode();
    }

    static byte[] Serial() => RandomNumberGenerator.GetBytes(16);

    public void Dispose()
    {
        Root.Dispose();
        Intermediate.Dispose();
        _rootKey.Dispose();
        _intermediateKey.Dispose();
    }
}

/// <summary>
/// One install's App Attest key, generated here, making attestations and assertions in
/// Apple's formats. Each part can be made wrong on purpose.
/// </summary>
sealed class TestDevice : IDisposable
{
    public const string OnCall = AppAttestService.TeamId + ".com.kainor.tenantkeep.oncall";
    public const string MenuBar = AppAttestService.TeamId + ".com.kainor.tenantkeep.menubar";

    public ECDsa Key { get; } = ECDsa.Create(ECCurve.NamedCurves.nistP256);
    public byte[] Point { get; }
    public byte[] KeyIdBytes { get; }
    /// <summary>The key ID as Apple's API hands it to the app, base64.</summary>
    public string KeyId => Convert.ToBase64String(KeyIdBytes);

    public TestDevice()
    {
        var q = Key.ExportParameters(false).Q;
        Point = [0x04, .. q.X!, .. q.Y!];
        KeyIdBytes = SHA256.HashData(Point);
    }

    /// <summary>The attestation object, base64, as DCAppAttestService.attestKey would return it for SHA-256(challenge).</summary>
    public string Attestation(TestAuthority authority, string challenge, string appId = OnCall, byte[]? aaguid = null,
        uint counter = 0, byte[]? credentialId = null, string? nonceChallenge = null, string format = "apple-appattest", bool withIntermediate = true, int extraCertificates = 0)
    {
        var authData = AttestedAuthData(appId, aaguid ?? AppAttestService.ProductionAaguid, counter, credentialId ?? KeyIdBytes);
        var nonce = SHA256.HashData([.. authData, .. SHA256.HashData(Encoding.UTF8.GetBytes(nonceChallenge ?? challenge))]);
        var writer = new CborWriter();
        writer.WriteStartMap(3);
        writer.WriteTextString("fmt");
        writer.WriteTextString(format);
        writer.WriteTextString("attStmt");
        writer.WriteStartMap(2);
        writer.WriteTextString("x5c");
        writer.WriteStartArray((withIntermediate ? 2 : 1) + extraCertificates);
        writer.WriteByteString(authority.CredentialCertificate(Key, nonce));
        if (withIntermediate) writer.WriteByteString(authority.Intermediate.RawData);
        for (var i = 0; i < extraCertificates; i++) writer.WriteByteString(authority.Intermediate.RawData);
        writer.WriteEndArray();
        writer.WriteTextString("receipt");
        writer.WriteByteString([1, 2, 3]);
        writer.WriteEndMap();
        writer.WriteTextString("authData");
        writer.WriteByteString(authData);
        writer.WriteEndMap();
        return Convert.ToBase64String(writer.Encode());
    }

    byte[] AttestedAuthData(string appId, byte[] aaguid, uint counter, byte[] credentialId)
    {
        var data = new List<byte>();
        data.AddRange(SHA256.HashData(Encoding.UTF8.GetBytes(appId)));
        data.Add(0x40);
        data.AddRange(BigEndian(counter));
        data.AddRange(aaguid);
        data.Add((byte)(credentialId.Length >> 8));
        data.Add((byte)credentialId.Length);
        data.AddRange(credentialId);
        // The COSE key, which the service does not read: it takes the key from the certificate.
        var cose = new CborWriter();
        cose.WriteStartMap(1);
        cose.WriteInt32(1);
        cose.WriteInt32(2);
        cose.WriteEndMap();
        data.AddRange(cose.Encode());
        return [.. data];
    }

    /// <summary>The assertion, base64, as DCAppAttestService.generateAssertion would return it for the call.</summary>
    public string Assertion(string request, byte[] signed, uint counter, string appId = OnCall, ECDsa? signWith = null)
    {
        byte[] authData = [.. SHA256.HashData(Encoding.UTF8.GetBytes(appId)), 0x00, .. BigEndian(counter)];
        var nonce = SHA256.HashData([.. authData, .. SHA256.HashData(AppAttestService.ClientData(request, signed))]);
        var signature = (signWith ?? Key).SignData(nonce, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence);
        var writer = new CborWriter();
        writer.WriteStartMap(2);
        writer.WriteTextString("signature");
        writer.WriteByteString(signature);
        writer.WriteTextString("authenticatorData");
        writer.WriteByteString(authData);
        writer.WriteEndMap();
        return Convert.ToBase64String(writer.Encode());
    }

    static byte[] BigEndian(uint value)
    {
        var bytes = new byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(bytes, value);
        return bytes;
    }

    public void Dispose() => Key.Dispose();
}

/// <summary>The keys and used challenges in memory, with ETags as the table keeps them.</summary>
sealed class MemoryAttestStore : IAttestStore
{
    public Dictionary<string, AttestedKey> Keys { get; } = [];
    public HashSet<string> Used { get; } = [];
    /// <summary>Runs before a counter write, so a test can have another call write first.</summary>
    public Action<AttestedKey> BeforeUpdate { get; set; } = _ => { };
    int _version;

    static AttestedKey Copy(AttestedKey k) => new()
    {
        RowKey = k.RowKey, ETag = k.ETag, PublicKey = k.PublicKey, Counter = k.Counter, AppId = k.AppId, Environment = k.Environment, Created = k.Created,
    };

    public Task<AttestedKey?> FindKeyAsync(string keyId, CancellationToken cancel) =>
        Task.FromResult(Keys.TryGetValue(keyId, out var k) ? Copy(k) : null);

    public Task<bool> AddKeyAsync(AttestedKey key, CancellationToken cancel)
    {
        if (Keys.ContainsKey(key.RowKey)) return Task.FromResult(false);
        var stored = Copy(key);
        stored.ETag = new ETag((++_version).ToString());
        Keys[key.RowKey] = stored;
        return Task.FromResult(true);
    }

    public Task<bool> UpdateKeyAsync(AttestedKey key, CancellationToken cancel)
    {
        BeforeUpdate(key);
        if (!Keys.TryGetValue(key.RowKey, out var held) || held.ETag != key.ETag) return Task.FromResult(false);
        var stored = Copy(key);
        stored.ETag = new ETag((++_version).ToString());
        Keys[key.RowKey] = stored;
        return Task.FromResult(true);
    }

    /// <summary>Another call's counter written straight to the store, as if it had won a race.</summary>
    public void WriteCounter(string keyId, long counter)
    {
        Keys[keyId].Counter = counter;
        Keys[keyId].ETag = new ETag((++_version).ToString());
    }

    public Task<bool> UseChallengeAsync(string id, DateTimeOffset expires, CancellationToken cancel)
    {
        if (!Used.Add(id)) return Task.FromResult(false);
        Expiries[id] = expires;
        return Task.FromResult(true);
    }

    /// <summary>Each used challenge's expiry.</summary>
    public Dictionary<string, DateTimeOffset> Expiries { get; } = [];
    /// <summary>The table's Timestamp for each key, as the service would set it on its last write; set by a test.</summary>
    public Dictionary<string, DateTimeOffset> LastWritten { get; } = [];

    public Task<IReadOnlyList<AttestedKey>> KeysAsync(CancellationToken cancel) =>
        Task.FromResult<IReadOnlyList<AttestedKey>>([.. Keys.Values.Select(k =>
        {
            var copy = Copy(k);
            copy.Timestamp = LastWritten.TryGetValue(k.RowKey, out var at) ? at : null;
            return copy;
        })]);

    public Task<IReadOnlyList<UsedChallenge>> ChallengesAsync(CancellationToken cancel) =>
        Task.FromResult<IReadOnlyList<UsedChallenge>>([.. Used.Select(id => new UsedChallenge { RowKey = id, Expires = Expiries.GetValueOrDefault(id) })]);

    /// <summary>Runs before a key is deleted, so a test can have an assertion use it first.</summary>
    public Action<AttestedKey> BeforeDelete { get; set; } = _ => { };

    public Task<bool> DeleteKeyAsync(AttestedKey key, CancellationToken cancel)
    {
        BeforeDelete(key);
        if (!Keys.TryGetValue(key.RowKey, out var held) || held.ETag != key.ETag) return Task.FromResult(false);
        Keys.Remove(key.RowKey);
        return Task.FromResult(true);
    }

    public Task DeleteChallengeAsync(string id, CancellationToken cancel)
    {
        Used.Remove(id);
        Expiries.Remove(id);
        return Task.CompletedTask;
    }
}

sealed class FixedChallengeKey : IChallengeKey
{
    public byte[] Bytes { get; init; } = Enumerable.Range(100, 32).Select(i => (byte)i).ToArray();
    public Task<byte[]> ReadAsync(CancellationToken cancel) => Task.FromResult(Bytes);
}
