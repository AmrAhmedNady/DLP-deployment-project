// Dlp.Trust.Tests / TrustTestSupport.cs
// Purpose: shared helpers for the trust tests: paths into the Spike 5 vectors copied to the output
// directory, a fixed clock, and signing of ad-hoc manifests and bundles with the TEST keys in
// tools/test-vectors/trust/keys (never production keys).

using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace Dlp.Trust.Tests;

/// <summary>Clock frozen at a given instant.</summary>
/// <param name="now">Instant returned by <see cref="GetUtcNow"/>.</param>
internal sealed class FixedTimeProvider(DateTimeOffset now) : TimeProvider
{
    /// <inheritdoc />
    public override DateTimeOffset GetUtcNow() => now;
}

/// <summary>Access to vectors and test keys.</summary>
internal static class TrustTestSupport
{
    /// <summary>"now" of vectors.json.</summary>
    public static readonly DateTimeOffset VectorNow = new(2026, 11, 11, 0, 0, 0, TimeSpan.Zero);

    /// <summary>Root directory of the copied trust vectors.</summary>
    public static string VectorRoot { get; } = Path.Combine(AppContext.BaseDirectory, "vectors");

    /// <summary>Reads a vector file relative to <see cref="VectorRoot"/>.</summary>
    /// <param name="relative">Relative path with forward slashes.</param>
    /// <returns>Exact bytes.</returns>
    public static byte[] Read(string relative) =>
        File.ReadAllBytes(Path.Combine(VectorRoot, relative.Replace('/', Path.DirectorySeparatorChar)));

    /// <summary>Reads trust.json and trust.sig from a vector directory.</summary>
    /// <param name="directory">Directory such as <c>v2</c>.</param>
    /// <returns>Envelope.</returns>
    public static ManifestEnvelope Envelope(string directory) =>
        new(Read(directory + "/trust.json"), Read(directory + "/trust.sig"));

    /// <summary>Bootstraps from roots.json and v1, then walks to <paramref name="trustedVersion"/>.</summary>
    /// <param name="trustedVersion">1, 2 or 3.</param>
    /// <returns>Chain whose current manifest has that version.</returns>
    public static TrustChain ChainTo(int trustedVersion)
    {
        TrustChain chain = TrustChain.Bootstrap(Read("roots.json"), Envelope("v1"));
        for (int v = 2; v <= trustedVersion; v++)
        {
            chain.AcceptNext(Envelope("v" + v.ToString(CultureInfo.InvariantCulture)), VectorNow);
        }

        return chain;
    }

    /// <summary>Loads a TEST private key from keys/.</summary>
    /// <param name="id">Key id (file name without extension).</param>
    /// <returns>Key owned by the caller.</returns>
    public static ECDsa LoadKey(string id)
    {
        var key = ECDsa.Create();
        key.ImportFromPem(Encoding.ASCII.GetString(Read("keys/" + id + ".pem")));
        return key;
    }

    /// <summary>Base64 SubjectPublicKeyInfo of a TEST key.</summary>
    /// <param name="id">Key id.</param>
    /// <returns>Base64 SPKI.</returns>
    public static string PublicKey(string id)
    {
        using ECDsa key = LoadKey(id);
        return Convert.ToBase64String(key.ExportSubjectPublicKeyInfo());
    }

    /// <summary>Builds a detached signature file signing <paramref name="document"/> with each key.</summary>
    /// <param name="document">Exact bytes.</param>
    /// <param name="keyIds">Signing keys, in order (repeats allowed).</param>
    /// <returns>Sidecar bytes.</returns>
    public static byte[] Sign(byte[] document, params string[] keyIds)
    {
        using var stream = new MemoryStream();
        using (var writer = new Utf8JsonWriter(stream))
        {
            writer.WriteStartObject();
            writer.WriteStartArray("signatures");
            foreach (string id in keyIds)
            {
                using ECDsa key = LoadKey(id);
                byte[] signature = key.SignData(document, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
                writer.WriteStartObject();
                writer.WriteString("key", id);
                writer.WriteString("sig", Convert.ToBase64String(signature));
                writer.WriteEndObject();
            }

            writer.WriteEndArray();
            writer.WriteEndObject();
        }

        return stream.ToArray();
    }

    /// <summary>
    /// Builds trust.json text. Roots r1-r3 by default, policy key pol-test-1, valid pins.
    /// </summary>
    /// <param name="version">Manifest version.</param>
    /// <param name="expires">Expiry (RFC 3339 text, so malformed spellings can be tested).</param>
    /// <param name="threshold">Threshold.</param>
    /// <param name="roots">Root ids (public keys from keys/).</param>
    /// <param name="policyKeyExpires">Expiry of pol-test-1.</param>
    /// <returns>JSON text.</returns>
    public static string ManifestJson(
        long version,
        string expires = "2029-01-01T00:00:00Z",
        int threshold = 2,
        string[]? roots = null,
        string policyKeyExpires = "2029-01-01T00:00:00Z")
    {
        roots ??= ["r1", "r2", "r3"];
        string rootList = string.Join(",", roots.Select(r => $$"""{"id":"{{r}}","pub":"{{PublicKey(r)}}"}"""));
        return $$"""
            {"version":{{version}},"expires":"{{expires}}","roots":[{{rootList}}],"threshold":{{threshold}},
             "policy_signing_keys":[{"id":"pol-test-1","pub":"{{PublicKey("pol-test-1")}}","expires":"{{policyKeyExpires}}"}],
             "release_signing_keys":[{"id":"rel-test-1","pub":"{{PublicKey("rel-test-1")}}","expires":"2029-01-01T00:00:00Z"}],
             "tls_pins":{"current":"sha256/k6yhZZxBB0BhcSCM718givNrNgeyeoBGER1awJ91dSo="}
            }
            """;
    }

    /// <summary>Builds a manifest and signs it with the given roots.</summary>
    /// <param name="json">Manifest text.</param>
    /// <param name="signers">Root key ids.</param>
    /// <returns>Envelope.</returns>
    public static ManifestEnvelope SignedManifest(string json, params string[] signers)
    {
        byte[] bytes = Encoding.UTF8.GetBytes(json);
        return new ManifestEnvelope(bytes, Sign(bytes, signers));
    }
}
