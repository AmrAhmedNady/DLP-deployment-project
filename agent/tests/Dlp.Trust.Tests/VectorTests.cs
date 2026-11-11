// Dlp.Trust.Tests / VectorTests.cs
// Purpose: Spike 5 shared vectors (tools/test-vectors/trust/vectors.json). The same file drives the
// Python server/CLI tests, so both implementations must reach the same verdict on every case.

using System.Text.Json;

namespace Dlp.Trust.Tests;

public class VectorTests
{
    /// <summary>Manifest cases: name, trusted state, candidate directory, expected outcome.</summary>
    /// <returns>Theory rows.</returns>
    public static TheoryData<string, string, string, string> ManifestCases() => Cases("manifests", includeInstalled: false);

    /// <summary>Bundle cases: name, trusted manifest, bundle directory, expected outcome (installed encoded in name).</summary>
    /// <returns>Theory rows.</returns>
    public static TheoryData<string, string, string, string> BundleCases() => Cases("bundles", includeInstalled: true);

    /// <summary>Each manifest vector is accepted or rejected with exactly the expected failure.</summary>
    /// <param name="name">Case name.</param>
    /// <param name="trusted">"roots.json" for bootstrap, else the trusted manifest directory.</param>
    /// <param name="path">Candidate directory.</param>
    /// <param name="expect">"accept" or a <see cref="TrustFailure"/> name.</param>
    [Theory]
    [MemberData(nameof(ManifestCases))]
    public void Manifest_Vector(string name, string trusted, string path, string expect)
    {
        Assert.False(string.IsNullOrEmpty(name));
        Action act = trusted == "roots.json"
            ? () => TrustChain.Bootstrap(TrustTestSupport.Read("roots.json"), TrustTestSupport.Envelope(path))
            : () => TrustTestSupport.ChainTo(VersionOf(trusted)).AcceptNext(TrustTestSupport.Envelope(path), TrustTestSupport.VectorNow);

        AssertOutcome(act, expect);
    }

    /// <summary>Each bundle vector is accepted or rejected with exactly the expected failure.</summary>
    /// <param name="name">Case name followed by "@installed".</param>
    /// <param name="trusted">Trusted manifest directory.</param>
    /// <param name="path">Bundle directory.</param>
    /// <param name="expect">"accept" or a <see cref="TrustFailure"/> name.</param>
    [Theory]
    [MemberData(nameof(BundleCases))]
    public void Bundle_Vector(string name, string trusted, string path, string expect)
    {
        long installed = long.Parse(name[(name.LastIndexOf('@') + 1)..], System.Globalization.CultureInfo.InvariantCulture);
        TrustManifest manifest = TrustTestSupport.ChainTo(VersionOf(trusted)).Current;
        AssertOutcome(
            () => DelegatedVerifier.Verify(DelegatedKind.PolicyBundle, manifest,
                TrustTestSupport.Read(path + "/policy.json"), TrustTestSupport.Read(path + "/policy.sig"),
                installed, TrustTestSupport.VectorNow),
            expect);
    }

    /// <summary>Runs <paramref name="act"/> and checks acceptance or the exact failure.</summary>
    /// <param name="act">Verification.</param>
    /// <param name="expect">"accept" or failure name.</param>
    private static void AssertOutcome(Action act, string expect)
    {
        if (expect == "accept")
        {
            act();
            return;
        }

        TrustVerificationException ex = Assert.Throws<TrustVerificationException>(act);
        Assert.Equal(Enum.Parse<TrustFailure>(expect), ex.Failure);
    }

    /// <summary>Maps "v2" to 2.</summary>
    /// <param name="directory">Manifest directory.</param>
    /// <returns>Version.</returns>
    private static int VersionOf(string directory) =>
        int.Parse(directory.AsSpan(1), System.Globalization.CultureInfo.InvariantCulture);

    /// <summary>Reads one section of vectors.json.</summary>
    /// <param name="section">"manifests" or "bundles".</param>
    /// <param name="includeInstalled">Append "@installed" to the case name.</param>
    /// <returns>Theory rows.</returns>
    private static TheoryData<string, string, string, string> Cases(string section, bool includeInstalled)
    {
        using JsonDocument doc = JsonDocument.Parse(TrustTestSupport.Read("vectors.json"));
        var data = new TheoryData<string, string, string, string>();
        foreach (JsonElement item in doc.RootElement.GetProperty(section).EnumerateArray())
        {
            string name = item.GetProperty("name").GetString()!;
            if (includeInstalled)
            {
                name += "@" + item.GetProperty("installed").GetInt64().ToString(System.Globalization.CultureInfo.InvariantCulture);
            }

            data.Add(name, item.GetProperty("trusted").GetString()!, item.GetProperty("path").GetString()!,
                item.GetProperty("expect").GetString()!);
        }

        return data;
    }
}
