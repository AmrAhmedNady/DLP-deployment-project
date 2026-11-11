// Dlp.Trust / ManifestParser.cs
// Purpose: structural parsing and validation of trust.json and signature sidecars. Called only on
// bytes whose signatures already verified (or on embedded roots.json).
// Security: enforces unique key IDs and unique public keys (so one key cannot be listed twice to
// fake a threshold), a minimum threshold of two, valid P-256 keys and well-formed TLS pins.

using System.Text.Json;

namespace Dlp.Trust;

/// <summary>Parses manifests and signature files.</summary>
public static class ManifestParser
{
    /// <summary>Maximum size of trust.json, roots.json and signature sidecars.</summary>
    public const int MaxManifestBytes = 64 * 1024;

    /// <summary>
    /// Minimum signature threshold accepted in any manifest. REV7.2 specifies two of three; a
    /// manifest lowering the threshold to one would let a single stolen root medium take over.
    /// </summary>
    public const int MinimumThreshold = 2;

    private const int MaxSignatures = 16;
    private const int MaxKeys = 32;

    /// <summary>Parses and validates trust.json bytes.</summary>
    /// <param name="bytes">Exact file bytes.</param>
    /// <returns>The manifest.</returns>
    /// <exception cref="TrustVerificationException">On any structural problem.</exception>
    public static TrustManifest ParseManifest(ReadOnlyMemory<byte> bytes)
    {
        EnsureSize(bytes.Length);
        using JsonDocument doc = StrictJson.Parse(bytes);
        JsonElement root = doc.RootElement;

        long version = StrictJson.RequiredPositiveInt64(root, "version");
        DateTimeOffset expires = StrictJson.RequiredTimestamp(root, "expires");
        int threshold = (int)Math.Min(int.MaxValue, StrictJson.RequiredPositiveInt64(root, "threshold"));
        IReadOnlyList<TrustedKey> roots = ParseKeys(root, "roots", withExpiry: false);
        ValidateRootSet(roots, threshold);

        IReadOnlyList<TrustedKey> policyKeys = ParseKeys(root, "policy_signing_keys", withExpiry: true);
        IReadOnlyList<TrustedKey> releaseKeys = ParseKeys(root, "release_signing_keys", withExpiry: true);
        EnsureUnique(policyKeys);
        EnsureUnique(releaseKeys);

        JsonElement pins = StrictJson.Required(root, "tls_pins", JsonValueKind.Object);
        string current = StrictJson.RequiredString(pins, "current");
        string? backup = pins.TryGetProperty("backup", out JsonElement b) && b.ValueKind == JsonValueKind.String
            ? b.GetString()
            : null;
        ValidatePin(current);
        if (backup is not null)
        {
            ValidatePin(backup);
        }

        return new TrustManifest(version, expires, roots, threshold, policyKeys, releaseKeys,
            new TlsPins(current, backup), bytes.ToArray());
    }

    /// <summary>
    /// Parses a detached signature file: <c>{"signatures":[{"key":"r1","sig":"base64-p1363"}]}</c>.
    /// </summary>
    /// <param name="bytes">Sidecar bytes.</param>
    /// <returns>Signature entries.</returns>
    public static IReadOnlyList<DetachedSignature> ParseSignatures(ReadOnlyMemory<byte> bytes)
    {
        EnsureSize(bytes.Length);
        using JsonDocument doc = StrictJson.Parse(bytes);
        JsonElement array = StrictJson.Required(doc.RootElement, "signatures", JsonValueKind.Array);
        if (array.GetArrayLength() is 0 or > MaxSignatures)
        {
            throw new TrustVerificationException(TrustFailure.Malformed, "Signature count out of range.");
        }

        var result = new List<DetachedSignature>();
        foreach (JsonElement item in array.EnumerateArray())
        {
            if (item.ValueKind != JsonValueKind.Object)
            {
                throw new TrustVerificationException(TrustFailure.Malformed, "Signature entry must be an object.");
            }

            result.Add(new DetachedSignature(
                StrictJson.RequiredString(item, "key"),
                P256.DecodeBase64Strict(StrictJson.RequiredString(item, "sig"))));
        }

        return result;
    }

    /// <summary>Parses an array of keys (<c>id</c>, <c>pub</c> and optionally <c>expires</c>).</summary>
    /// <param name="parent">Object containing the array.</param>
    /// <param name="name">Array property name.</param>
    /// <param name="withExpiry">True for delegated keys, which must carry an expiry.</param>
    /// <returns>Validated keys.</returns>
    internal static IReadOnlyList<TrustedKey> ParseKeys(JsonElement parent, string name, bool withExpiry)
    {
        JsonElement array = StrictJson.Required(parent, name, JsonValueKind.Array);
        if (array.GetArrayLength() > MaxKeys)
        {
            throw new TrustVerificationException(TrustFailure.Malformed, $"Too many keys in '{name}'.");
        }

        var keys = new List<TrustedKey>();
        foreach (JsonElement item in array.EnumerateArray())
        {
            if (item.ValueKind != JsonValueKind.Object)
            {
                throw new TrustVerificationException(TrustFailure.Malformed, $"Entries of '{name}' must be objects.");
            }

            string id = StrictJson.RequiredString(item, "id");
            byte[] spki = P256.DecodeBase64Strict(StrictJson.RequiredString(item, "pub"));
            P256.ValidatePublicKey(spki);
            DateTimeOffset? expires = withExpiry ? StrictJson.RequiredTimestamp(item, "expires") : null;
            keys.Add(new TrustedKey(id, spki, expires));
        }

        return keys;
    }

    /// <summary>
    /// Validates a root set: unique IDs and keys, threshold at least <see cref="MinimumThreshold"/>
    /// and not larger than the number of roots.
    /// </summary>
    /// <param name="roots">Root keys.</param>
    /// <param name="threshold">Threshold.</param>
    internal static void ValidateRootSet(IReadOnlyList<TrustedKey> roots, int threshold)
    {
        EnsureUnique(roots);
        if (threshold < MinimumThreshold || threshold > roots.Count)
        {
            throw new TrustVerificationException(TrustFailure.Malformed,
                $"Threshold must be between {MinimumThreshold} and the number of roots.");
        }
    }

    /// <summary>Rejects files above <see cref="MaxManifestBytes"/>.</summary>
    /// <param name="length">File length.</param>
    internal static void EnsureSize(int length)
    {
        if (length > MaxManifestBytes)
        {
            throw new TrustVerificationException(TrustFailure.TooLarge, "Trust file exceeds the size limit.");
        }
    }

    /// <summary>Rejects duplicate key IDs and duplicate public keys.</summary>
    /// <param name="keys">Keys to check.</param>
    private static void EnsureUnique(IReadOnlyList<TrustedKey> keys)
    {
        var ids = new HashSet<string>(StringComparer.Ordinal);
        var spkis = new HashSet<string>(StringComparer.Ordinal);
        foreach (TrustedKey key in keys)
        {
            if (!ids.Add(key.Id) || !spkis.Add(Convert.ToBase64String(key.Spki)))
            {
                throw new TrustVerificationException(TrustFailure.Malformed, "Duplicate key identifier or public key.");
            }
        }
    }

    /// <summary>Validates the pin format <c>sha256/&lt;base64 of 32 bytes&gt;</c>.</summary>
    /// <param name="pin">Pin string.</param>
    private static void ValidatePin(string pin)
    {
        const string Prefix = "sha256/";
        if (!pin.StartsWith(Prefix, StringComparison.Ordinal)
            || P256.DecodeBase64Strict(pin[Prefix.Length..]).Length != 32)
        {
            throw new TrustVerificationException(TrustFailure.Malformed, "TLS pin must be sha256/<base64 SHA-256>.");
        }
    }
}
