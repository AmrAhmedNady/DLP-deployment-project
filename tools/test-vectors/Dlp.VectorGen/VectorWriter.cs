// Dlp.VectorGen / VectorWriter.cs
// Purpose: writes the complete Spike 5 vector set: three roots (threshold 2), delegated keys,
// manifest chain v1 -> v2 (root r2 lost and replaced by r4, policy key rotated) -> v3, policy
// bundles, and negative cases (one signature, wrong version, tampered bytes, unknown signer,
// expired manifest, downgrade). vectors.json lists every case with the expected outcome so the
// C# tests and the Python dlp-sign tests assert the same results.

using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace Dlp.VectorGen;

/// <summary>A TEST signing key.</summary>
internal sealed class TestKey : IDisposable
{
    /// <summary>Creates a fresh P-256 key.</summary>
    /// <param name="id">Key identifier.</param>
    public TestKey(string id)
    {
        Id = id;
        Key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
    }

    /// <summary>Key identifier.</summary>
    public string Id { get; }

    /// <summary>Key pair.</summary>
    public ECDsa Key { get; }

    /// <summary>Base64 SubjectPublicKeyInfo.</summary>
    public string Pub => Convert.ToBase64String(Key.ExportSubjectPublicKeyInfo());

    /// <summary>Signs bytes (P1363, the .NET default format for ECDsa.SignData).</summary>
    /// <param name="data">Data to sign.</param>
    /// <returns>64-byte signature.</returns>
    public byte[] Sign(byte[] data) => Key.SignData(data, HashAlgorithmName.SHA256);

    /// <inheritdoc />
    public void Dispose() => Key.Dispose();
}

/// <summary>Generates the vector directory.</summary>
internal static class VectorWriter
{
    private const string Now = "2026-11-11T00:00:00Z";

    /// <summary>Writes all vectors under <paramref name="dir"/>.</summary>
    /// <param name="dir">Output directory (tools/test-vectors/trust).</param>
    public static void Generate(string dir)
    {
        Directory.CreateDirectory(dir);
        using var r1 = new TestKey("r1");
        using var r2 = new TestKey("r2");
        using var r3 = new TestKey("r3");
        using var r4 = new TestKey("r4");
        using var pol1 = new TestKey("pol-test-1");
        using var pol2 = new TestKey("pol-test-2");
        using var rel1 = new TestKey("rel-test-1");
        using var rogue = new TestKey("pol-rogue");

        string keysDir = Path.Combine(dir, "keys");
        Directory.CreateDirectory(keysDir);
        foreach (TestKey k in new[] { r1, r2, r3, r4, pol1, pol2, rel1, rogue })
        {
            File.WriteAllText(Path.Combine(keysDir, k.Id + ".pem"), k.Key.ExportPkcs8PrivateKeyPem(), new UTF8Encoding(false));
        }

        string pinA = "sha256/" + Convert.ToBase64String(SHA256.HashData("TEST-CA-A"u8));
        string pinB = "sha256/" + Convert.ToBase64String(SHA256.HashData("TEST-CA-B"u8));
        string pinC = "sha256/" + Convert.ToBase64String(SHA256.HashData("TEST-CA-C"u8));

        Write(dir, "roots.json", Json(new { threshold = 2, roots = Roots(r1, r2, r3) }));

        byte[] v1 = Json(Manifest(1, "2027-12-31T00:00:00Z", [r1, r2, r3], [pol1], [rel1], pinA, pinB));
        WriteManifest(dir, "v1", v1, r1, r2);

        // v2: custodian 2 lost r2 -> r1 and r3 sign a manifest replacing r2 by r4 and rotating the policy key (Flow 4).
        byte[] v2 = Json(Manifest(2, "2027-12-31T00:00:00Z", [r1, r3, r4], [pol2], [rel1], pinA, pinB));
        WriteManifest(dir, "v2", v2, r1, r3);

        // v3: CA rotation - backup pin becomes current, new backup published; signed by the new set.
        byte[] v3 = Json(Manifest(3, "2028-06-30T00:00:00Z", [r1, r3, r4], [pol2], [rel1], pinB, pinC));
        WriteManifest(dir, "v3", v3, r3, r4);

        // Bundles.
        byte[] bundle1 = Json(Bundle(1, "monitor", pol1.Id));
        WriteDocument(dir, "policy/v1", "policy", bundle1, (pol1.Id, pol1.Sign(bundle1)));
        byte[] bundle2 = Json(Bundle(2, "enforce", pol2.Id));
        WriteDocument(dir, "policy/v2", "policy", bundle2, (pol2.Id, pol2.Sign(bundle2)));

        // Negative cases.
        WriteManifest(dir, "negative/one-signature", v2, r1);
        byte[] skip = Json(Manifest(3, "2027-12-31T00:00:00Z", [r1, r2, r3], [pol1], [rel1], pinA, pinB));
        WriteManifest(dir, "negative/skips-version", skip, r1, r2);
        byte[] expired = Json(Manifest(2, "2026-01-01T00:00:00Z", [r1, r2, r3], [pol1], [rel1], pinA, pinB));
        WriteManifest(dir, "negative/expired-v2", expired, r1, r2);
        byte[] tampered = (byte[])v2.Clone();
        tampered[^3] ^= 0x01;
        WriteManifest(dir, "negative/tampered-v2", tampered, r1, r3, signOver: v2);
        WriteDocument(dir, "negative/bundle-unknown-signer", "policy", Json(Bundle(2, "enforce", rogue.Id)), (rogue.Id, null));
        byte[] tamperedBundle = Json(Bundle(2, "monitor", pol1.Id));
        byte[] tamperedSig = pol1.Sign(tamperedBundle);
        tamperedBundle = Encoding.UTF8.GetBytes(Encoding.UTF8.GetString(tamperedBundle).Replace("monitor", "enforce", StringComparison.Ordinal));
        WriteDocument(dir, "negative/bundle-tampered", "policy", tamperedBundle, (pol1.Id, tamperedSig));
        byte[] mismatch = Json(Bundle(2, "monitor", "pol-test-2"));
        WriteDocument(dir, "negative/bundle-signed-by-mismatch", "policy", mismatch, (pol1.Id, pol1.Sign(mismatch)));

        Write(dir, "vectors.json", Json(new
        {
            now = Now,
            note = "TEST VECTORS ONLY. Keys in keys/ are public test keys and must never be used in production.",
            manifests = new object[]
            {
                new { name = "bootstrap-v1", trusted = "roots.json", path = "v1", expect = "accept" },
                new { name = "walk-v2", trusted = "v1", path = "v2", expect = "accept" },
                new { name = "walk-v3", trusted = "v2", path = "v3", expect = "accept" },
                new { name = "one-signature", trusted = "v1", path = "negative/one-signature", expect = "ThresholdNotMet" },
                new { name = "skips-version", trusted = "v1", path = "negative/skips-version", expect = "VersionNotNext" },
                new { name = "expired", trusted = "v1", path = "negative/expired-v2", expect = "ManifestExpired" },
                new { name = "tampered", trusted = "v1", path = "negative/tampered-v2", expect = "ThresholdNotMet" },
                new { name = "v3-against-v1-roots", trusted = "v1", path = "v3", expect = "ThresholdNotMet" },
            },
            bundles = new object[]
            {
                new { name = "bundle-v1", trusted = "v1", path = "policy/v1", installed = 0, expect = "accept" },
                new { name = "bundle-v2-rotated-key", trusted = "v2", path = "policy/v2", installed = 1, expect = "accept" },
                new { name = "bundle-v2-old-manifest", trusted = "v1", path = "policy/v2", installed = 1, expect = "UnknownSigner" },
                new { name = "downgrade", trusted = "v1", path = "policy/v1", installed = 1, expect = "Downgrade" },
                new { name = "unknown-signer", trusted = "v1", path = "negative/bundle-unknown-signer", installed = 0, expect = "UnknownSigner" },
                new { name = "tampered", trusted = "v1", path = "negative/bundle-tampered", installed = 0, expect = "UnknownSigner" },
                new { name = "signed-by-mismatch", trusted = "v1", path = "negative/bundle-signed-by-mismatch", installed = 0, expect = "SignerMismatch" },
            },
        }));
    }

    /// <summary>Builds a trust.json object.</summary>
    private static object Manifest(long version, string expires, TestKey[] roots, TestKey[] pol, TestKey[] rel, string current, string backup) => new
    {
        version,
        expires,
        roots = Roots(roots),
        threshold = 2,
        policy_signing_keys = pol.Select(k => new { id = k.Id, pub = k.Pub, expires = "2027-06-30T00:00:00Z" }),
        release_signing_keys = rel.Select(k => new { id = k.Id, pub = k.Pub, expires = "2027-06-30T00:00:00Z" }),
        tls_pins = new { current, backup },
    };

    /// <summary>Builds a minimal valid policy bundle object (IMPL A.3 shape).</summary>
    private static object Bundle(long version, string mode, string signedBy) => new
    {
        version,
        created = "2026-11-10T09:00:00Z",
        mode,
        labels = new { thresholds = new { confidential = new { nid = 5, secret = 1 }, secret = new { nid = 50, canary = 1 } } },
        groups = new { finance = new[] { "S-1-5-21-1000000000-2000000000-3000000000-1001" }, @default = Array.Empty<string>() },
        usb = new Dictionary<string, string> { ["finance"] = "readonly", ["*"] = "block" },
        sanctioned = new { confidential = new[] { "drive.google.com", "company.sharepoint.com" } },
        rules = new object[]
        {
            new { id = "r1", min_label = "confidential", channel = "browser_upload", groups = new[] { "*" }, action = "block", pending_action = "warn", elevated_action = "block" },
            new { id = "r2", min_label = "confidential", channel = "browser_paste", groups = new[] { "*" }, action = "warn", elevated_action = "block" },
        },
        offline_fallback = "block",
        canaries_sha256 = new[] { Convert.ToHexStringLower(SHA256.HashData("29001010188889"u8)) },
        edge_allowlist = new[] { "file://*", "https://intranet.company.local" },
        panic_override = new { policy_version = version, max_hours = 72 },
        signed_by = signedBy,
    };

    /// <summary>Projects keys to <c>{id, pub}</c> objects.</summary>
    private static IEnumerable<object> Roots(params TestKey[] keys) => keys.Select(k => new { id = k.Id, pub = k.Pub });

    /// <summary>Writes trust.json and trust.sig signed by <paramref name="signers"/>.</summary>
    private static void WriteManifest(string dir, string sub, byte[] manifest, params TestKey[] signers) =>
        WriteManifest(dir, sub, manifest, signers[0], signers.Length > 1 ? signers[1] : null, manifest);

    /// <summary>Writes trust.json and a sidecar whose signatures cover <paramref name="signOver"/>.</summary>
    private static void WriteManifest(string dir, string sub, byte[] manifest, TestKey a, TestKey? b, byte[] signOver)
    {
        var sigs = new List<(string, byte[])> { (a.Id, a.Sign(signOver)) };
        if (b is not null)
        {
            sigs.Add((b.Id, b.Sign(signOver)));
        }

        Write(dir, Path.Combine(sub, "trust.json"), manifest);
        Write(dir, Path.Combine(sub, "trust.sig"), Encoding.UTF8.GetBytes(Sidecar.Create([.. sigs])));
    }

    /// <summary>Writes a bundle and its sidecar; a null signature produces a random 64-byte value.</summary>
    private static void WriteDocument(string dir, string sub, string stem, byte[] document, (string KeyId, byte[]? Sig) signature)
    {
        Write(dir, Path.Combine(sub, stem + ".json"), document);
        byte[] sig = signature.Sig ?? RandomNumberGenerator.GetBytes(64);
        Write(dir, Path.Combine(sub, stem + ".sig"), Encoding.UTF8.GetBytes(Sidecar.Create((signature.KeyId, sig))));
    }

    /// <summary>Serialises an object to indented UTF-8 JSON bytes.</summary>
    private static byte[] Json(object value) =>
        JsonSerializer.SerializeToUtf8Bytes(value, new JsonSerializerOptions { WriteIndented = true });

    /// <summary>Writes bytes under the output directory, creating folders.</summary>
    private static void Write(string dir, string relative, byte[] bytes)
    {
        string path = Path.Combine(dir, relative);
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        File.WriteAllBytes(path, bytes);
    }
}
