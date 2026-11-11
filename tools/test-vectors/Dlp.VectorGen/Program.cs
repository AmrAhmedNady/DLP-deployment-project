// Dlp.VectorGen / Program.cs
// Purpose: generates the shared trust test vectors in tools/test-vectors/trust (REV7.2 Spike 5,
// IMPL S8/A2 "shared test vectors with dlp-sign") and signs development policy bundles.
//   generate <dir>                          writes keys, roots, manifests v1..v3, bundles, negative cases, vectors.json
//   sign-bundle <policy.json> <key.pem> <key-id>   writes policy.sig next to policy.json (TEST keys only)
// Every key produced here is a TEST key, written in clear PEM, and must never be used in a real
// deployment; production keys are generated on hardware tokens at the key ceremony (IMPL App. C).

using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Dlp.VectorGen;

if (args.Length >= 2 && args[0] == "generate")
{
    VectorWriter.Generate(Path.GetFullPath(args[1]));
    Console.WriteLine($"Test vectors written to {Path.GetFullPath(args[1])}");
    return 0;
}

if (args.Length == 4 && args[0] == "sign-bundle")
{
    byte[] document = File.ReadAllBytes(args[1]);
    using ECDsa key = ECDsa.Create();
    key.ImportFromPem(File.ReadAllText(args[2]));
    string sidecar = Sidecar.Create((args[3], key.SignData(document, HashAlgorithmName.SHA256)));
    string target = Path.Combine(Path.GetDirectoryName(Path.GetFullPath(args[1]))!, "policy.sig");
    File.WriteAllText(target, sidecar, new UTF8Encoding(false));
    Console.WriteLine($"Wrote {target} (TEST signature)");
    return 0;
}

Console.Error.WriteLine("Usage: Dlp.VectorGen generate <dir> | sign-bundle <policy.json> <key.pem> <key-id>");
return 2;

namespace Dlp.VectorGen
{
    /// <summary>Builds detached signature files.</summary>
    internal static class Sidecar
    {
        /// <summary>Serialises <c>{"signatures":[{"key":..,"sig":..}]}</c> with base64 P1363 signatures.</summary>
        /// <param name="signatures">Key identifier and 64-byte signature pairs.</param>
        /// <returns>JSON text.</returns>
        public static string Create(params (string KeyId, byte[] Signature)[] signatures) =>
            JsonSerializer.Serialize(new
            {
                signatures = signatures.Select(s => new { key = s.KeyId, sig = Convert.ToBase64String(s.Signature) }),
            });
    }
}
