// Dlp.Trust / P256.cs
// Purpose: ECDSA P-256 primitives shared by all verifiers. Contract (docs/contracts/agent-server-crypto.md):
// public keys are base64 SubjectPublicKeyInfo DER; signatures are base64 IEEE P1363 (r||s, 64 bytes)
// over SHA-256 of the exact file bytes. No canonicalisation step exists.
// Security: only named P-256 keys are accepted, signature length is checked before verification,
// and base64 must be strict (no whitespace) so one value has exactly one encoding.

using System.Security.Cryptography;

namespace Dlp.Trust;

/// <summary>ECDSA P-256 helpers.</summary>
public static class P256
{
    /// <summary>Length of a P1363 P-256 signature (r and s, 32 bytes each).</summary>
    public const int SignatureLength = 64;

    private const string NistP256Oid = "1.2.840.10045.3.1.7";

    /// <summary>
    /// Imports and validates a SubjectPublicKeyInfo. Throws if the key is not a named P-256 key
    /// or if trailing bytes follow the DER structure.
    /// </summary>
    /// <param name="spki">DER-encoded SubjectPublicKeyInfo.</param>
    /// <returns>An ECDsa instance owned by the caller.</returns>
    /// <exception cref="TrustVerificationException">If the key is invalid.</exception>
    public static ECDsa ImportPublicKey(ReadOnlySpan<byte> spki)
    {
        var ecdsa = ECDsa.Create();
        try
        {
            ecdsa.ImportSubjectPublicKeyInfo(spki, out int bytesRead);
            if (bytesRead != spki.Length || !IsP256(ecdsa))
            {
                throw new TrustVerificationException(TrustFailure.Malformed, "Public key is not a P-256 SubjectPublicKeyInfo.");
            }

            return ecdsa;
        }
        catch (CryptographicException ex)
        {
            ecdsa.Dispose();
            throw new TrustVerificationException("Public key could not be imported.", ex);
        }
        catch
        {
            ecdsa.Dispose();
            throw;
        }
    }

    /// <summary>Validates that <paramref name="spki"/> is a usable P-256 public key.</summary>
    /// <param name="spki">DER-encoded SubjectPublicKeyInfo.</param>
    /// <exception cref="TrustVerificationException">If the key is invalid.</exception>
    public static void ValidatePublicKey(ReadOnlySpan<byte> spki)
    {
        using ECDsa _ = ImportPublicKey(spki);
    }

    /// <summary>
    /// Verifies a P1363 signature over SHA-256 of <paramref name="data"/>. Returns false (never
    /// throws) for wrong-length signatures or invalid keys, so a hostile sidecar cannot abort
    /// verification of the remaining signatures.
    /// </summary>
    /// <param name="spki">Signer public key (SubjectPublicKeyInfo DER).</param>
    /// <param name="data">Exact signed bytes.</param>
    /// <param name="signature">64-byte P1363 signature.</param>
    /// <returns>True if the signature is valid.</returns>
    public static bool Verify(ReadOnlySpan<byte> spki, ReadOnlySpan<byte> data, ReadOnlySpan<byte> signature)
    {
        if (signature.Length != SignatureLength)
        {
            return false;
        }

        try
        {
            using ECDsa key = ImportPublicKey(spki);
            return key.VerifyData(data, signature, HashAlgorithmName.SHA256,
                DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
        }
        catch (TrustVerificationException)
        {
            return false;
        }
    }

    /// <summary>
    /// Decodes strict base64: standard alphabet, padding required, no whitespace, and canonical
    /// (unused trailing bits zero), so each byte string has exactly one accepted spelling.
    /// </summary>
    /// <param name="value">Base64 text.</param>
    /// <returns>Decoded bytes.</returns>
    /// <exception cref="TrustVerificationException">If the text is not strict base64.</exception>
    public static byte[] DecodeBase64Strict(string value)
    {
        ArgumentNullException.ThrowIfNull(value);
        if (value.Length == 0 || value.Length % 4 != 0 || value.AsSpan().ContainsAny(" \t\r\n"))
        {
            throw new TrustVerificationException(TrustFailure.Malformed, "Value is not strict base64.");
        }

        byte[] buffer = new byte[value.Length / 4 * 3];
        if (!Convert.TryFromBase64String(value, buffer, out int written)
            || !string.Equals(Convert.ToBase64String(buffer, 0, written), value, StringComparison.Ordinal))
        {
            throw new TrustVerificationException(TrustFailure.Malformed, "Value is not strict base64.");
        }

        return buffer[..written];
    }

    /// <summary>Returns true if the key uses the NIST P-256 named curve.</summary>
    /// <param name="ecdsa">Imported key.</param>
    /// <returns>True for P-256.</returns>
    private static bool IsP256(ECDsa ecdsa)
    {
        if (ecdsa.KeySize != 256)
        {
            return false;
        }

        ECCurve curve = ecdsa.ExportParameters(includePrivateParameters: false).Curve;
        if (!curve.IsNamed)
        {
            return false;
        }

        string? oid = curve.Oid.Value;
        string? name = curve.Oid.FriendlyName;
        return oid == NistP256Oid
            || string.Equals(name, "nistP256", StringComparison.OrdinalIgnoreCase)
            || string.Equals(name, "ECDSA_P256", StringComparison.OrdinalIgnoreCase)
            || string.Equals(name, "secp256r1", StringComparison.OrdinalIgnoreCase);
    }
}
