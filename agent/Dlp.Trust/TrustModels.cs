// Dlp.Trust / TrustModels.cs
// Purpose: parsed forms of roots.json, trust.json and the detached signature file (REV7.2 6.5.1,
// Figure 2). Parsing happens only after signatures over the raw bytes have been verified, except
// for roots.json which is embedded in the signed installer.

using System.Text.Json;

namespace Dlp.Trust;

/// <summary>A public key listed in a manifest or root set.</summary>
/// <param name="Id">Key identifier (for example <c>r1</c> or <c>pol-2026-11</c>).</param>
/// <param name="Spki">SubjectPublicKeyInfo DER bytes.</param>
/// <param name="Expires">Expiry for delegated keys; null for root keys, which do not expire.</param>
public sealed record TrustedKey(string Id, byte[] Spki, DateTimeOffset? Expires);

/// <summary>TLS pins: base64 SHA-256 of the CA SubjectPublicKeyInfo, prefixed with "sha256/".</summary>
/// <param name="Current">Pin of the CA that currently issues the server certificate.</param>
/// <param name="Backup">Pin of the pre-published backup CA.</param>
public sealed record TlsPins(string Current, string? Backup);

/// <summary>One entry of a detached signature file.</summary>
/// <param name="KeyId">Identifier of the signing key.</param>
/// <param name="Signature">64-byte P1363 signature.</param>
public sealed record DetachedSignature(string KeyId, byte[] Signature);

/// <summary>Root key set and threshold embedded in the installer (roots.json).</summary>
public sealed class RootSet
{
    /// <summary>Creates a root set.</summary>
    /// <param name="roots">Root public keys.</param>
    /// <param name="threshold">Number of distinct root signatures required.</param>
    public RootSet(IReadOnlyList<TrustedKey> roots, int threshold)
    {
        Roots = roots;
        Threshold = threshold;
    }

    /// <summary>Root public keys.</summary>
    public IReadOnlyList<TrustedKey> Roots { get; }

    /// <summary>Required number of distinct valid root signatures.</summary>
    public int Threshold { get; }

    /// <summary>
    /// Parses roots.json: <c>{"threshold":2,"roots":[{"id":"r1","pub":"base64-spki"}, ...]}</c>.
    /// </summary>
    /// <param name="bytes">File bytes.</param>
    /// <returns>Validated root set.</returns>
    public static RootSet Parse(ReadOnlyMemory<byte> bytes)
    {
        using JsonDocument doc = StrictJson.Parse(bytes);
        JsonElement root = doc.RootElement;
        int threshold = (int)Math.Min(int.MaxValue, StrictJson.RequiredPositiveInt64(root, "threshold"));
        IReadOnlyList<TrustedKey> keys = ManifestParser.ParseKeys(root, "roots", withExpiry: false);
        ManifestParser.ValidateRootSet(keys, threshold);
        return new RootSet(keys, threshold);
    }
}

/// <summary>A verified trust manifest (trust.json).</summary>
public sealed class TrustManifest
{
    /// <summary>Creates a manifest instance; use <see cref="ManifestParser"/> to build one from bytes.</summary>
    /// <param name="version">Global, strictly increasing version.</param>
    /// <param name="expires">Manifest expiry.</param>
    /// <param name="roots">Root keys trusted for the next manifest.</param>
    /// <param name="threshold">Required root signatures for the next manifest.</param>
    /// <param name="policySigningKeys">Delegated policy signing keys.</param>
    /// <param name="releaseSigningKeys">Delegated release signing keys.</param>
    /// <param name="tlsPins">Server CA pins.</param>
    /// <param name="rawBytes">Exact signed bytes (kept for persistence).</param>
    public TrustManifest(
        long version,
        DateTimeOffset expires,
        IReadOnlyList<TrustedKey> roots,
        int threshold,
        IReadOnlyList<TrustedKey> policySigningKeys,
        IReadOnlyList<TrustedKey> releaseSigningKeys,
        TlsPins tlsPins,
        ReadOnlyMemory<byte> rawBytes)
    {
        Version = version;
        Expires = expires;
        Roots = roots;
        Threshold = threshold;
        PolicySigningKeys = policySigningKeys;
        ReleaseSigningKeys = releaseSigningKeys;
        TlsPins = tlsPins;
        RawBytes = rawBytes;
    }

    /// <summary>Global manifest version.</summary>
    public long Version { get; }

    /// <summary>Instant after which bundles and releases are no longer accepted under this manifest.</summary>
    public DateTimeOffset Expires { get; }

    /// <summary>Root keys that must sign the next manifest.</summary>
    public IReadOnlyList<TrustedKey> Roots { get; }

    /// <summary>Signature threshold for the next manifest.</summary>
    public int Threshold { get; }

    /// <summary>Keys allowed to sign policy bundles.</summary>
    public IReadOnlyList<TrustedKey> PolicySigningKeys { get; }

    /// <summary>Keys allowed to sign release manifests.</summary>
    public IReadOnlyList<TrustedKey> ReleaseSigningKeys { get; }

    /// <summary>TLS pins for the server certificate chain.</summary>
    public TlsPins TlsPins { get; }

    /// <summary>Exact signed bytes of trust.json.</summary>
    public ReadOnlyMemory<byte> RawBytes { get; }

    /// <summary>Returns the root set this manifest establishes for verifying its successor.</summary>
    /// <returns>Root keys and threshold.</returns>
    public RootSet ToRootSet() => new(Roots, Threshold);

    /// <summary>Returns true if the manifest is expired at <paramref name="now"/>.</summary>
    /// <param name="now">Current time.</param>
    /// <returns>True when expired.</returns>
    public bool IsExpired(DateTimeOffset now) => now >= Expires;
}
