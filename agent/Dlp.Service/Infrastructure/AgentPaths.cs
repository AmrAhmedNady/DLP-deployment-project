// Dlp.Service / Infrastructure/AgentPaths.cs
// Purpose: every file-system location used by the service (IMPL-DLP-01 Appendix E):
// %ProgramData%\Dlp for data (cache, persisted trust, installed policy, keys, logs, policy inbox)
// and the binary directory for the embedded trust material written by the installer.
// Security: the data root can be redirected only in the Development environment (console runs on
// a developer machine); a production service always uses %ProgramData%\Dlp.

using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Options;

namespace Dlp.Service.Infrastructure;

/// <summary>Configuration section <c>Dlp</c> from appsettings.json.</summary>
public sealed class AgentOptions
{
    /// <summary>Configuration section name.</summary>
    public const string SectionName = "Dlp";

    /// <summary>Data directory override, honoured only in the Development environment.</summary>
    public string? DataDirectory { get; set; }

    /// <summary>Seconds between checks of the local policy inbox (until ServerLink exists, A6).</summary>
    public int PolicyInboxPollSeconds { get; set; } = 30;

    /// <summary>Days after which cache entries for files not seen are pruned (REV7.2 4.3: 90).</summary>
    public int CacheRetentionDays { get; set; } = 90;

    /// <summary>
    /// Local shared folders covered by the initial scan in addition to user profiles (REV7.2 4.3),
    /// for example a file-share root on a data volume. Absolute local paths only.
    /// </summary>
    public IList<string> SharedFolders { get; } = new List<string>();

#if DEBUG
    /// <summary>
    /// Debug builds only (tools/verify): directories that replace the initial walk of the fixed
    /// volume they are on, so a test VM does not inventory the whole disk. Change-journal
    /// monitoring is unaffected. Release builds do not have this setting.
    /// </summary>
    public IList<string> VerificationScanRoots { get; } = new List<string>();
#endif
}

/// <summary>Resolved absolute paths.</summary>
public sealed class AgentPaths
{
    /// <summary>Resolves paths from options and the host environment.</summary>
    /// <param name="options">Agent options.</param>
    /// <param name="environment">Host environment.</param>
    public AgentPaths(IOptions<AgentOptions> options, IHostEnvironment environment)
        : this(ResolveRoot(options.Value, environment), AppContext.BaseDirectory)
    {
    }

    /// <summary>Creates paths from explicit roots (used by tests).</summary>
    /// <param name="dataRoot">Data directory.</param>
    /// <param name="binaryRoot">Directory containing the service binaries.</param>
    public AgentPaths(string dataRoot, string binaryRoot)
    {
        DataRoot = Path.GetFullPath(dataRoot);
        BinaryRoot = Path.GetFullPath(binaryRoot);
    }

    /// <summary>%ProgramData%\Dlp (SYSTEM-only ACL).</summary>
    public string DataRoot { get; }

    /// <summary>Installation directory (%ProgramFiles%\Dlp).</summary>
    public string BinaryRoot { get; }

    /// <summary>Embedded trust material shipped with the installer: roots.json, trust.json, trust.sig.</summary>
    public string EmbeddedTrustDirectory => Path.Combine(BinaryRoot, "trust");

    /// <summary>Manifests accepted after bootstrap, persisted as v{N}.json and v{N}.sig.</summary>
    public string PersistedTrustDirectory => Path.Combine(DataRoot, "trust");

    /// <summary>Installed policy bundle (policy.json, policy.sig).</summary>
    public string PolicyDirectory => Path.Combine(DataRoot, "policy");

    /// <summary>
    /// Local drop folder for signed bundles, used until ServerLink polls the server (A6). Anything
    /// placed here is fully verified before installation, so write access does not bypass signing.
    /// </summary>
    public string PolicyInboxDirectory => Path.Combine(DataRoot, "inbox");

    /// <summary>DPAPI-protected key material (column key).</summary>
    public string KeysDirectory => Path.Combine(DataRoot, "keys");

    /// <summary>Rolling log files.</summary>
    public string LogsDirectory => Path.Combine(DataRoot, "logs");

    /// <summary>Label cache database (REV7.2 4.3).</summary>
    public string CacheDatabase => Path.Combine(DataRoot, "cache.db");

    /// <summary>Returns the data root for the current environment.</summary>
    /// <param name="options">Agent options.</param>
    /// <param name="environment">Host environment.</param>
    /// <returns>Absolute path of the data root.</returns>
    private static string ResolveRoot(AgentOptions options, IHostEnvironment environment)
    {
        if (environment.IsDevelopment() && !string.IsNullOrWhiteSpace(options.DataDirectory))
        {
            return options.DataDirectory;
        }

        return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "Dlp");
    }
}
