using System.Buffers.Binary;
using System.Formats.Asn1;
using System.Formats.Cbor;
using System.Security.Cryptography.X509Certificates;

namespace Kainor.TenantKeep.Feedback;

/// <summary>An attestation object as Apple's DCAppAttestService.attestKey returns it, parsed.</summary>
public sealed record AttestationObject(string Format, IReadOnlyList<byte[]> Certificates, byte[] AuthenticatorData);

/// <summary>An assertion as DCAppAttestService.generateAssertion returns it, parsed.</summary>
public sealed record AssertionObject(byte[] Signature, byte[] AuthenticatorData);

/// <summary>
/// The authenticator data's fixed part (WebAuthn's layout, which App Attest uses): the SHA-256
/// of the app ID, a flags byte, the counter; then, in an attestation only, the AAGUID and the
/// credential ID.
/// </summary>
public sealed record AuthenticatorData(byte[] RpIdHash, uint Counter, byte[]? Aaguid, byte[]? CredentialId);

/// <summary>
/// Reading Apple's App Attest formats. CBOR through Microsoft's System.Formats.Cbor, the
/// certificate's nonce extension through System.Formats.Asn1; nothing third-party. Every
/// method throws <see cref="FormatException"/> on input it cannot read, and nothing else for
/// bad input, so the caller has one thing to catch.
/// </summary>
public static class AppAttestFormat
{
    /// <summary>Apple's OID for the nonce in the credential certificate.</summary>
    public const string NonceExtensionOid = "1.2.840.113635.100.8.2";

    public static AttestationObject ReadAttestation(byte[] cbor) => Guard(() =>
    {
        var reader = new CborReader(cbor, CborConformanceMode.Strict);
        string? format = null;
        List<byte[]>? certificates = null;
        byte[]? authData = null;
        reader.ReadStartMap();
        while (reader.PeekState() != CborReaderState.EndMap)
        {
            switch (reader.ReadTextString())
            {
                case "fmt":
                    format = reader.ReadTextString();
                    break;
                case "authData":
                    authData = reader.ReadByteString();
                    break;
                case "attStmt":
                    reader.ReadStartMap();
                    while (reader.PeekState() != CborReaderState.EndMap)
                    {
                        if (reader.ReadTextString() == "x5c")
                        {
                            certificates = [];
                            reader.ReadStartArray();
                            while (reader.PeekState() != CborReaderState.EndArray)
                            {
                                if (certificates.Count == AppAttestService.MaxCertificates) throw new FormatException("More certificates than an attestation carries.");
                                certificates.Add(reader.ReadByteString());
                            }
                            reader.ReadEndArray();
                        }
                        else reader.SkipValue();
                    }
                    reader.ReadEndMap();
                    break;
                default:
                    reader.SkipValue();
                    break;
            }
        }
        reader.ReadEndMap();
        if (reader.BytesRemaining != 0) throw new FormatException("Data after the attestation object.");
        if (format is null || certificates is null || authData is null) throw new FormatException("The attestation object is missing a part.");
        return new AttestationObject(format, certificates, authData);
    });

    public static AssertionObject ReadAssertion(byte[] cbor) => Guard(() =>
    {
        var reader = new CborReader(cbor, CborConformanceMode.Strict);
        byte[]? signature = null, authData = null;
        reader.ReadStartMap();
        while (reader.PeekState() != CborReaderState.EndMap)
        {
            switch (reader.ReadTextString())
            {
                case "signature":
                    signature = reader.ReadByteString();
                    break;
                case "authenticatorData":
                    authData = reader.ReadByteString();
                    break;
                default:
                    reader.SkipValue();
                    break;
            }
        }
        reader.ReadEndMap();
        if (reader.BytesRemaining != 0) throw new FormatException("Data after the assertion.");
        if (signature is null || authData is null) throw new FormatException("The assertion is missing a part.");
        return new AssertionObject(signature, authData);
    });

    /// <summary>
    /// The authenticator data. With <paramref name="attested"/>, the attested credential data
    /// must follow the counter (the AAGUID and the credential ID); without, only the fixed 37
    /// bytes are read.
    /// </summary>
    public static AuthenticatorData ReadAuthenticatorData(byte[] data, bool attested)
    {
        const int fixedLength = 32 + 1 + 4;
        if (data.Length < fixedLength) throw new FormatException("The authenticator data is too short.");
        var rpIdHash = data[..32];
        var counter = BinaryPrimitives.ReadUInt32BigEndian(data.AsSpan(33, 4));
        if (!attested) return new AuthenticatorData(rpIdHash, counter, null, null);
        if (data.Length < fixedLength + 16 + 2) throw new FormatException("The authenticator data has no attested credential.");
        var aaguid = data[fixedLength..(fixedLength + 16)];
        var idLength = BinaryPrimitives.ReadUInt16BigEndian(data.AsSpan(fixedLength + 16, 2));
        var idStart = fixedLength + 16 + 2;
        if (data.Length < idStart + idLength) throw new FormatException("The credential ID runs past the authenticator data.");
        return new AuthenticatorData(rpIdHash, counter, aaguid, data[idStart..(idStart + idLength)]);
    }

    /// <summary>
    /// The nonce in the credential certificate: the extension's value is a DER SEQUENCE holding
    /// one explicitly tagged [1] OCTET STRING.
    /// </summary>
    public static byte[] ReadNonce(X509Certificate2 certificate)
    {
        var extension = certificate.Extensions[NonceExtensionOid] ?? throw new FormatException("The certificate has no nonce.");
        try
        {
            var reader = new AsnReader(extension.RawData, AsnEncodingRules.DER);
            var sequence = reader.ReadSequence();
            reader.ThrowIfNotEmpty();
            var tagged = sequence.ReadSequence(new Asn1Tag(TagClass.ContextSpecific, 1, isConstructed: true));
            sequence.ThrowIfNotEmpty();
            var nonce = tagged.ReadOctetString();
            tagged.ThrowIfNotEmpty();
            return nonce;
        }
        catch (AsnContentException)
        {
            throw new FormatException("The certificate's nonce cannot be read.");
        }
    }

    static T Guard<T>(Func<T> read)
    {
        try
        {
            return read();
        }
        catch (Exception e) when (e is CborContentException or InvalidOperationException or ArgumentException)
        {
            throw new FormatException("Not the CBOR App Attest sends.");
        }
    }
}
