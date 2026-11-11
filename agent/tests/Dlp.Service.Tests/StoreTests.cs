// Dlp.Service.Tests / StoreTests.cs
// Purpose: TrustStore bootstrap and persisted-chain replay (truncation on a bad link), and
// PolicyStore install/restart/tamper/rollback/downgrade behaviour, the built-in baseline, and the
// alert raised when the enforced bundle's signer is no longer in the current manifest (A3 "done
// when": loads a signed bundle from disk and rejects tampered copies).

using Dlp.Service.Policy;
using Dlp.Service.Trust;
using Dlp.Trust;
using Dlp.Trust.Tests;

namespace Dlp.Service.Tests;

public class StoreTests
{
    /// <summary>A clean install boots from the embedded manifest.</summary>
    [Fact]
    public void Trust_BootstrapsFromEmbedded()
    {
        using var env = new ServiceTestEnvironment();
        TrustStore trust = env.LoadTrust();
        Assert.Equal(1, trust.Current.Version);
        Assert.Equal(TrustSource.Embedded, trust.Source);
    }

    /// <summary>Persisted manifests are replayed in order.</summary>
    [Fact]
    public void Trust_ReplaysPersistedChain()
    {
        using var env = new ServiceTestEnvironment();
        env.PersistManifest(2);
        env.PersistManifest(3);
        TrustStore trust = env.LoadTrust();
        Assert.Equal(3, trust.Current.Version);
        Assert.Equal(TrustSource.Persisted, trust.Source);
        Assert.Equal(3, trust.Chain.Count);
    }

    /// <summary>A corrupt persisted link truncates the chain there; later files are not skipped to.</summary>
    [Fact]
    public void Trust_CorruptLink_TruncatesChain()
    {
        using var env = new ServiceTestEnvironment();
        env.PersistManifest(2);
        env.PersistManifest(3);
        string v2 = Path.Combine(env.Paths.PersistedTrustDirectory, "v2.json");
        byte[] bytes = File.ReadAllBytes(v2);
        bytes[^3] ^= 0x01;
        File.WriteAllBytes(v2, bytes);

        Assert.Equal(1, env.LoadTrust().Current.Version);
    }

    /// <summary>Missing embedded material fails closed.</summary>
    [Fact]
    public void Trust_MissingEmbedded_Throws()
    {
        using var env = new ServiceTestEnvironment();
        File.Delete(Path.Combine(env.Paths.EmbeddedTrustDirectory, "trust.sig"));
        Assert.Throws<FileNotFoundException>(() => env.LoadTrust());
    }

    /// <summary>AcceptNext persists the manifest so a restart resumes from it.</summary>
    [Fact]
    public void Trust_AcceptNext_Persists()
    {
        using var env = new ServiceTestEnvironment();
        env.LoadTrust().AcceptNext(TrustTestSupport.Envelope("v2"));
        Assert.Equal(2, env.LoadTrust().Current.Version);
    }

    /// <summary>Without any bundle the built-in Monitor baseline is effective.</summary>
    [Fact]
    public void Policy_NoBundle_UsesBaseline()
    {
        using var env = new ServiceTestEnvironment();
        PolicyStore policy = env.LoadPolicy();
        Assert.Null(policy.Current);
        Assert.Same(PolicyBundle.Baseline, policy.Effective);
    }

    /// <summary>An inbox bundle is installed atomically, the inbox emptied, and a restart reloads it.</summary>
    [Fact]
    public void Policy_InboxInstall_SurvivesRestart()
    {
        using var env = new ServiceTestEnvironment();
        env.DropInInbox("policy/v1");
        PolicyStore policy = env.LoadPolicy();
        Assert.Equal(1, policy.Current!.Header.Version);
        Assert.Empty(Directory.EnumerateFiles(env.Paths.PolicyInboxDirectory));
        Assert.True(File.Exists(Path.Combine(env.Paths.PolicyDirectory, "v1.json")));

        PolicyStore restarted = env.LoadPolicy();
        Assert.Equal(1, restarted.Current!.Header.Version);
        Assert.False(restarted.SignerNotInCurrentManifest);
        Assert.Equal(0, env.Cache.CountOutbox());
    }

    /// <summary>A tampered installed bundle is not enforced; the baseline applies and a tamper record is queued.</summary>
    [Fact]
    public void Policy_TamperedInstalled_FallsBackAndReports()
    {
        using var env = new ServiceTestEnvironment();
        env.DropInInbox("policy/v1");
        env.LoadPolicy();

        string installed = Path.Combine(env.Paths.PolicyDirectory, "v1.json");
        string json = File.ReadAllText(installed).Replace("\"block\"", "\"allow\"", StringComparison.Ordinal);
        File.WriteAllText(installed, json);

        PolicyStore restarted = env.LoadPolicy();
        Assert.Null(restarted.Current);
        Assert.Same(PolicyBundle.Baseline, restarted.Effective);
        Assert.Equal(1, restarted.CommittedVersion);
        Assert.Equal(1, env.Cache.CountOutbox());
    }

    /// <summary>Replacing the committed version's files with an older signed bundle is detected as rollback.</summary>
    [Fact]
    public void Policy_OnDiskRollback_IsDetected()
    {
        using var env = new ServiceTestEnvironment();
        env.PersistManifest(2);
        env.DropInInbox("policy/v1");
        PolicyStore first = env.LoadPolicy(env.LoadTrustAt(1));
        Assert.Equal(1, first.Current!.Header.Version);
        env.DropInInbox("policy/v2");
        Assert.True(env.LoadPolicy().Current!.Header.Version == 2);

        File.Copy(Path.Combine(TrustTestSupport.VectorRoot, "policy", "v1", "policy.json"), Path.Combine(env.Paths.PolicyDirectory, "v2.json"), overwrite: true);
        File.Copy(Path.Combine(TrustTestSupport.VectorRoot, "policy", "v1", "policy.sig"), Path.Combine(env.Paths.PolicyDirectory, "v2.sig"), overwrite: true);

        Assert.Null(env.LoadPolicy().Current);
    }

    /// <summary>The same or an older bundle from the inbox is refused and the installed one stays.</summary>
    [Fact]
    public void Policy_InboxDowngrade_IsRefused()
    {
        using var env = new ServiceTestEnvironment();
        env.DropInInbox("policy/v1");
        PolicyStore policy = env.LoadPolicy();

        env.DropInInbox("policy/v1");
        Assert.False(policy.ProcessInbox());
        Assert.Equal(1, policy.Current!.Header.Version);
        Assert.Empty(Directory.EnumerateFiles(env.Paths.PolicyInboxDirectory));
    }

    /// <summary>A bundle not signed by a listed key never installs.</summary>
    [Fact]
    public void Policy_UnknownSigner_IsRefused()
    {
        using var env = new ServiceTestEnvironment();
        env.DropInInbox("negative/bundle-unknown-signer");
        Assert.Null(env.LoadPolicy().Current);
    }

    /// <summary>
    /// After a manifest rotation removes the signer, the bundle is still enforced but flagged and
    /// reported once; a bundle from a current key clears the flag.
    /// </summary>
    [Fact]
    public void Policy_SignerRemovedFromManifest_IsFlagged()
    {
        using var env = new ServiceTestEnvironment();
        env.DropInInbox("policy/v1");
        env.LoadPolicy();

        env.PersistManifest(2);
        PolicyStore rotated = env.LoadPolicy();
        Assert.Equal(1, rotated.Current!.Header.Version);
        Assert.True(rotated.SignerNotInCurrentManifest);
        Assert.Equal(1, env.Cache.CountOutbox());

        rotated.CheckSignerCurrent();
        Assert.Equal(1, env.Cache.CountOutbox());

        env.DropInInbox("policy/v2");
        Assert.True(rotated.ProcessInbox());
        Assert.False(rotated.SignerNotInCurrentManifest);
    }
}

/// <summary>Helpers that only the store tests need.</summary>
internal static class ServiceTestEnvironmentExtensions
{
    /// <summary>Loads trust and, if needed, hides persisted manifests above <paramref name="version"/>.</summary>
    /// <param name="env">Environment.</param>
    /// <param name="version">Highest manifest to load.</param>
    /// <returns>Trust store at that version.</returns>
    public static TrustStore LoadTrustAt(this ServiceTestEnvironment env, int version)
    {
        string dir = env.Paths.PersistedTrustDirectory;
        string hidden = Path.Combine(env.Paths.DataRoot, "hidden-trust");
        Directory.CreateDirectory(hidden);
        var moved = new List<(string From, string To)>();
        foreach (string file in Directory.EnumerateFiles(dir, "v*.*"))
        {
            if (int.Parse(Path.GetFileNameWithoutExtension(file).AsSpan(1), System.Globalization.CultureInfo.InvariantCulture) > version)
            {
                string to = Path.Combine(hidden, Path.GetFileName(file));
                File.Move(file, to);
                moved.Add((file, to));
            }
        }

        try
        {
            return env.LoadTrust();
        }
        finally
        {
            foreach ((string from, string to) in moved)
            {
                File.Move(to, from);
            }
        }
    }
}
