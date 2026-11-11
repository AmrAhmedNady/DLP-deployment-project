// Dlp.Trust / ManifestVerifier.cs
// Purpose: threshold verification of trust manifests (REV7.2 6.5.1 agent rules 1-4, IMPL A.4):
// at least `threshold` valid signatures from distinct keys of the currently trusted root set, over
// the exact bytes of trust.json. Signatures are checked before the manifest is parsed.

namespace Dlp.Trust;

/// <summary>Verifies manifest signatures against a root set.</summary>
public static class ManifestVerifier
{
    /// <summary>
    /// Counts valid signatures from distinct trusted roots and throws if the threshold is not met.
    /// Unknown key IDs, repeated IDs and invalid signatures are ignored (they never count).
    /// </summary>
    /// <param name="trusted">Root set of the currently trusted manifest (or embedded roots).</param>
    /// <param name="manifestBytes">Exact trust.json bytes.</param>
    /// <param name="signatureBytes">trust.sig bytes.</param>
    /// <returns>Number of distinct valid root signatures.</returns>
    /// <exception cref="TrustVerificationException">If fewer than threshold signatures verify.</exception>
    public static int VerifyThreshold(RootSet trusted, ReadOnlyMemory<byte> manifestBytes, ReadOnlyMemory<byte> signatureBytes)
    {
        ArgumentNullException.ThrowIfNull(trusted);
        ManifestParser.EnsureSize(manifestBytes.Length);
        IReadOnlyList<DetachedSignature> signatures = ManifestParser.ParseSignatures(signatureBytes);

        var countedKeys = new HashSet<string>(StringComparer.Ordinal);
        foreach (DetachedSignature signature in signatures)
        {
            TrustedKey? root = trusted.Roots.FirstOrDefault(r => string.Equals(r.Id, signature.KeyId, StringComparison.Ordinal));
            if (root is null || countedKeys.Contains(root.Id))
            {
                continue;
            }

            if (P256.Verify(root.Spki, manifestBytes.Span, signature.Signature))
            {
                countedKeys.Add(root.Id);
            }
        }

        if (countedKeys.Count < trusted.Threshold)
        {
            throw new TrustVerificationException(TrustFailure.ThresholdNotMet,
                $"Manifest has {countedKeys.Count} valid root signature(s); {trusted.Threshold} required.");
        }

        return countedKeys.Count;
    }
}
