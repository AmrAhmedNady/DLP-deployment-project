// Dlp.Trust / DelegatedVerifier.cs
// Purpose: verification of material signed by delegated keys (REV7.2 6.2 and 6.5.1 rule 5):
// policy bundles (policy.json + policy.sig) and agent release manifests (release.json +
// release.sig). Rules: trusted manifest not expired; a valid signature from a key listed in the
// manifest and not expired; signed_by equals that key; version strictly greater than installed.

using System.Text.Json;

namespace Dlp.Trust;

/// <summary>Header fields of a verified bundle or release.</summary>
/// <param name="Version">Global version of the signed file.</param>
/// <param name="SignedBy">Delegated key that signed it.</param>
/// <param name="Bytes">Exact verified bytes (parse the full content from these only).</param>
public sealed record VerifiedDocument(long Version, string SignedBy, byte[] Bytes);

/// <summary>Kind of delegated material, selecting which manifest key list applies.</summary>
public enum DelegatedKind
{
    /// <summary>Policy bundle, signed by a policy signing key.</summary>
    PolicyBundle,

    /// <summary>Agent release manifest, signed by a release signing key.</summary>
    Release,
}

/// <summary>Verifies bundles and releases.</summary>
public static class DelegatedVerifier
{
    /// <summary>Maximum policy bundle or release manifest size.</summary>
    public const int MaxDocumentBytes = 8 * 1024 * 1024;

    /// <summary>
    /// Full verification for a newly received bundle or release.
    /// </summary>
    /// <param name="kind">Bundle or release.</param>
    /// <param name="manifest">Currently trusted manifest.</param>
    /// <param name="document">Exact file bytes.</param>
    /// <param name="signature">Sidecar bytes.</param>
    /// <param name="installedVersion">Version currently installed (0 if none).</param>
    /// <param name="now">Current time.</param>
    /// <returns>The verified header and bytes.</returns>
    /// <exception cref="TrustVerificationException">If any rule fails.</exception>
    public static VerifiedDocument Verify(
        DelegatedKind kind,
        TrustManifest manifest,
        byte[] document,
        byte[] signature,
        long installedVersion,
        DateTimeOffset now)
    {
        ArgumentNullException.ThrowIfNull(manifest);
        ArgumentNullException.ThrowIfNull(document);
        ArgumentNullException.ThrowIfNull(signature);

        if (manifest.IsExpired(now))
        {
            throw new TrustVerificationException(TrustFailure.TrustedManifestExpired,
                "Trusted manifest is expired; new bundles and releases are frozen until a newer manifest is accepted.");
        }

        TrustedKey signer = FindValidSigner(KeysFor(kind, manifest), document, signature, ClaimedSigner(document));
        VerifiedDocument header = ReadHeader(document, signer);
        if (signer.Expires is { } expires && now >= expires)
        {
            throw new TrustVerificationException(TrustFailure.SigningKeyExpired, $"Signing key '{signer.Id}' has expired.");
        }

        if (header.Version <= installedVersion)
        {
            throw new TrustVerificationException(TrustFailure.Downgrade,
                $"Version {header.Version} is not newer than installed version {installedVersion}.");
        }

        return header;
    }

    /// <summary>
    /// Re-verifies an already installed bundle when the service starts. The signature must come
    /// from a key listed in any manifest of the verified chain; expiry and version are not
    /// re-checked because the agent keeps enforcing the last accepted policy (REV7.2 6.5.1 rule 4).
    /// This detects on-disk tampering without stranding the agent after a key rotation.
    /// </summary>
    /// <param name="kind">Bundle or release.</param>
    /// <param name="chain">Verified manifest chain.</param>
    /// <param name="document">Installed bytes.</param>
    /// <param name="signature">Installed sidecar bytes.</param>
    /// <returns>The verified header and bytes.</returns>
    /// <exception cref="TrustVerificationException">If no chain key verifies the file.</exception>
    public static VerifiedDocument VerifyInstalled(
        DelegatedKind kind, IReadOnlyList<TrustManifest> chain, byte[] document, byte[] signature)
    {
        ArgumentNullException.ThrowIfNull(chain);
        var keys = chain.SelectMany(m => KeysFor(kind, m)).ToList();
        TrustedKey signer = FindValidSigner(keys, document, signature, ClaimedSigner(document));
        return ReadHeader(document, signer);
    }

    /// <summary>Returns the key list of the manifest that applies to <paramref name="kind"/>.</summary>
    /// <param name="kind">Bundle or release.</param>
    /// <param name="manifest">Manifest.</param>
    /// <returns>Delegated keys.</returns>
    private static IReadOnlyList<TrustedKey> KeysFor(DelegatedKind kind, TrustManifest manifest) =>
        kind == DelegatedKind.PolicyBundle ? manifest.PolicySigningKeys : manifest.ReleaseSigningKeys;

    /// <summary>
    /// Returns the listed key named by <paramref name="claimedId"/> if it produced a valid
    /// signature, otherwise the first listed key that did (which then fails the signed_by check).
    /// Preferring the claimed signer means an extra signature from another or expired key in a
    /// multi-signature sidecar cannot cause a valid document to be rejected.
    /// </summary>
    /// <param name="keys">Candidate keys.</param>
    /// <param name="document">Signed bytes.</param>
    /// <param name="signature">Sidecar bytes.</param>
    /// <param name="claimedId">signed_by from the document, or null if it could not be read.</param>
    /// <returns>The signing key.</returns>
    private static TrustedKey FindValidSigner(
        IReadOnlyList<TrustedKey> keys, byte[] document, byte[] signature, string? claimedId)
    {
        if (document.Length > MaxDocumentBytes)
        {
            throw new TrustVerificationException(TrustFailure.TooLarge, "Signed document exceeds the size limit.");
        }

        TrustedKey? fallback = null;
        foreach (DetachedSignature entry in ManifestParser.ParseSignatures(signature))
        {
            bool claimed = string.Equals(entry.KeyId, claimedId, StringComparison.Ordinal);
            if (fallback is not null && !claimed)
            {
                continue;
            }

            foreach (TrustedKey key in keys)
            {
                if (string.Equals(key.Id, entry.KeyId, StringComparison.Ordinal)
                    && P256.Verify(key.Spki, document, entry.Signature))
                {
                    if (claimed)
                    {
                        return key;
                    }

                    fallback = key;
                    break;
                }
            }
        }

        return fallback ?? throw new TrustVerificationException(TrustFailure.UnknownSigner,
            "No valid signature from a delegated key listed in the trusted manifest.");
    }

    /// <summary>Reads signed_by before verification, only to choose which signature to check first.</summary>
    /// <param name="document">Unverified bytes (size-checked by the caller's limit).</param>
    /// <returns>The claimed key id, or null when the document is not readable JSON.</returns>
    private static string? ClaimedSigner(byte[] document)
    {
        if (document.Length > MaxDocumentBytes)
        {
            return null;
        }

        try
        {
            using JsonDocument doc = StrictJson.Parse(document);
            return doc.RootElement.TryGetProperty("signed_by", out JsonElement value) && value.ValueKind == JsonValueKind.String
                ? value.GetString()
                : null;
        }
        catch (TrustVerificationException)
        {
            return null;
        }
    }

    /// <summary>Reads <c>version</c> and <c>signed_by</c> and checks signed_by against the signer.</summary>
    /// <param name="document">Verified bytes.</param>
    /// <param name="signer">Key that verified.</param>
    /// <returns>The header.</returns>
    private static VerifiedDocument ReadHeader(byte[] document, TrustedKey signer)
    {
        using JsonDocument doc = StrictJson.Parse(document);
        long version = StrictJson.RequiredPositiveInt64(doc.RootElement, "version");
        string signedBy = StrictJson.RequiredString(doc.RootElement, "signed_by");
        if (!string.Equals(signedBy, signer.Id, StringComparison.Ordinal))
        {
            throw new TrustVerificationException(TrustFailure.SignerMismatch,
                "signed_by does not match the key that produced the signature.");
        }

        return new VerifiedDocument(version, signedBy, document);
    }
}
