// Dlp.Service.Tests / ServiceTestEnvironment.cs
// Purpose: an isolated agent installation per test: a temporary data root, a binary root whose
// trust\ folder holds the TEST bootstrap material (roots.json + manifest v1), a label cache with a
// random column key, and trust/policy stores on a fixed clock. Disposing removes everything.

using System.Security.Cryptography;
using Dlp.Service.Cache;
using Dlp.Service.Infrastructure;
using Dlp.Service.Policy;
using Dlp.Service.Trust;
using Dlp.Trust.Tests;
using Microsoft.Data.Sqlite;
using Microsoft.Extensions.Logging.Abstractions;

namespace Dlp.Service.Tests;

/// <summary>Temporary agent installation.</summary>
internal sealed class ServiceTestEnvironment : IDisposable
{
    private readonly string _root;
    private readonly ColumnProtector _protector;

    /// <summary>Creates the directories and copies the embedded TEST trust material.</summary>
    /// <param name="now">Clock for trust and policy decisions.</param>
    public ServiceTestEnvironment(DateTimeOffset? now = null)
    {
        _root = Path.Combine(Path.GetTempPath(), "dlp-tests", Guid.NewGuid().ToString("N"));
        string binary = Path.Combine(_root, "bin");
        Paths = new AgentPaths(Path.Combine(_root, "data"), binary);
        Directory.CreateDirectory(Paths.EmbeddedTrustDirectory);
        foreach (string dir in new[] { Paths.DataRoot, Paths.PersistedTrustDirectory, Paths.PolicyDirectory, Paths.PolicyInboxDirectory })
        {
            Directory.CreateDirectory(dir);
        }

        File.WriteAllBytes(Path.Combine(Paths.EmbeddedTrustDirectory, "roots.json"), TrustTestSupport.Read("roots.json"));
        File.WriteAllBytes(Path.Combine(Paths.EmbeddedTrustDirectory, "trust.json"), TrustTestSupport.Read("v1/trust.json"));
        File.WriteAllBytes(Path.Combine(Paths.EmbeddedTrustDirectory, "trust.sig"), TrustTestSupport.Read("v1/trust.sig"));

        Time = new FixedTimeProvider(now ?? TrustTestSupport.VectorNow);
        _protector = new ColumnProtector(RandomNumberGenerator.GetBytes(32));
        Cache = new LabelCache(Paths.CacheDatabase, _protector);
        Cache.Initialize();
    }

    /// <summary>Paths of this installation.</summary>
    public AgentPaths Paths { get; }

    /// <summary>Column protector of the cache (decrypts finding paths in tests).</summary>
    public IColumnProtector Protector => _protector;

    /// <summary>Writes a user file under the installation root and returns its full path.</summary>
    /// <param name="name">File name.</param>
    /// <param name="content">Bytes.</param>
    /// <returns>Absolute path.</returns>
    public string WriteUserFile(string name, byte[] content)
    {
        string directory = Path.Combine(_root, "files");
        Directory.CreateDirectory(directory);
        string path = Path.Combine(directory, name);
        File.WriteAllBytes(path, content);
        return path;
    }

    /// <summary>Fixed clock.</summary>
    public TimeProvider Time { get; }

    /// <summary>Initialised label cache.</summary>
    public LabelCache Cache { get; }

    /// <summary>Creates and loads a trust store, as the service does at start.</summary>
    /// <returns>The loaded store.</returns>
    public TrustStore LoadTrust()
    {
        var trust = new TrustStore(Paths, Time, NullLogger<TrustStore>.Instance);
        trust.Load();
        return trust;
    }

    /// <summary>Creates and loads a policy store on top of a freshly loaded trust store (a service restart).</summary>
    /// <returns>The loaded store.</returns>
    public PolicyStore LoadPolicy() => LoadPolicy(LoadTrust());

    /// <summary>Creates and loads a policy store.</summary>
    /// <param name="trust">Loaded trust store.</param>
    /// <returns>The loaded store.</returns>
    public PolicyStore LoadPolicy(TrustStore trust)
    {
        var policy = new PolicyStore(Paths, trust, Cache, Time, NullLogger<PolicyStore>.Instance);
        policy.Load();
        return policy;
    }

    /// <summary>Places a vector bundle in the inbox.</summary>
    /// <param name="vectorDirectory">For example <c>policy/v1</c>.</param>
    public void DropInInbox(string vectorDirectory)
    {
        File.WriteAllBytes(Path.Combine(Paths.PolicyInboxDirectory, "policy.json"), TrustTestSupport.Read(vectorDirectory + "/policy.json"));
        File.WriteAllBytes(Path.Combine(Paths.PolicyInboxDirectory, "policy.sig"), TrustTestSupport.Read(vectorDirectory + "/policy.sig"));
    }

    /// <summary>Persists a vector manifest as if it had been walked earlier.</summary>
    /// <param name="version">2 or 3.</param>
    public void PersistManifest(int version)
    {
        string v = version.ToString(System.Globalization.CultureInfo.InvariantCulture);
        File.WriteAllBytes(Path.Combine(Paths.PersistedTrustDirectory, $"v{v}.json"), TrustTestSupport.Read($"v{v}/trust.json"));
        File.WriteAllBytes(Path.Combine(Paths.PersistedTrustDirectory, $"v{v}.sig"), TrustTestSupport.Read($"v{v}/trust.sig"));
    }

    /// <inheritdoc />
    public void Dispose()
    {
        SqliteConnection.ClearAllPools();
        _protector.Dispose();
        try
        {
            Directory.Delete(_root, recursive: true);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // Best effort: a lingering handle or junction attribute must not fail the test.
        }
    }
}
