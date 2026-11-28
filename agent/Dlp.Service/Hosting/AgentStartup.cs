// Dlp.Service / Hosting/AgentStartup.cs
// Purpose: ordered startup of the service (build step A3 "done when": starts offline, bootstraps
// from the embedded manifest, loads a signed bundle from disk, rejects tampered copies):
// 1. report the data directory state (created and ACL'd in Program.cs before the host is built),
// 2. open the label cache, 3. bootstrap trust, 4. load and verify the installed policy and the inbox.
// No network access happens here; the agent is fully functional offline.
// Security: if the embedded trust material is missing or does not verify, the installer is broken
// and the service stops with a non-zero exit code (fail closed) so the problem is visible
// (IMPL section 7: "trust manifest rejected (embedded)").

using Dlp.Service.Cache;
using Dlp.Service.Infrastructure;
using Dlp.Service.Policy;
using Dlp.Service.Trust;
using Dlp.Trust;
using Microsoft.Data.Sqlite;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace Dlp.Service.Hosting;

/// <summary>Runs the startup sequence before other hosted services start.</summary>
public sealed partial class AgentStartup : IHostedService
{
    private readonly AgentPaths _paths;
    private readonly DataDirectoryStatus _directories;
    private readonly LabelCache _cache;
    private readonly IColumnProtector _protector;
    private readonly TrustStore _trust;
    private readonly PolicyStore _policy;
    private readonly AgentState _state;
    private readonly IHostApplicationLifetime _lifetime;
    private readonly ILogger<AgentStartup> _logger;

    /// <summary>Creates the startup service.</summary>
    /// <param name="paths">Agent paths.</param>
    /// <param name="directories">Result of directory preparation.</param>
    /// <param name="cache">Label cache.</param>
    /// <param name="protector">Column protector (reports a regenerated key).</param>
    /// <param name="trust">Trust store.</param>
    /// <param name="policy">Policy store.</param>
    /// <param name="state">Readiness state.</param>
    /// <param name="lifetime">Host lifetime, used to stop on fatal errors.</param>
    /// <param name="logger">Logger.</param>
    public AgentStartup(AgentPaths paths, DataDirectoryStatus directories, LabelCache cache, IColumnProtector protector,
        TrustStore trust, PolicyStore policy, AgentState state, IHostApplicationLifetime lifetime, ILogger<AgentStartup> logger)
    {
        _paths = paths;
        _directories = directories;
        _cache = cache;
        _protector = protector;
        _trust = trust;
        _policy = policy;
        _state = state;
        _lifetime = lifetime;
        _logger = logger;
    }

    /// <inheritdoc />
    public Task StartAsync(CancellationToken cancellationToken)
    {
        try
        {
            if (!_directories.AclsApplied)
            {
                LogNotSystem(_logger, _paths.DataRoot);
            }

            if (_protector is ColumnProtector { KeyRegenerated: true })
            {
                LogColumnKeyRegenerated(_logger);
            }

            _cache.Initialize();
            LogCacheOpened(_logger, _cache.CountFiles());

            _trust.Load();
            _policy.Load();

            _state.MarkReady();
            LogStarted(_logger, typeof(AgentStartup).Assembly.GetName().Version?.ToString() ?? "unknown");
        }
        catch (Exception ex) when (ex is TrustVerificationException or IOException or UnauthorizedAccessException
                                       or InvalidOperationException or SqliteException
                                       or System.Security.Cryptography.CryptographicException)
        {
            LogStartupFailed(_logger, ex.GetType().Name, ex.Message);
            Environment.ExitCode = 1;
            _lifetime.StopApplication();
        }

        return Task.CompletedTask;
    }

    /// <inheritdoc />
    public Task StopAsync(CancellationToken cancellationToken)
    {
        LogStopping(_logger);
        return Task.CompletedTask;
    }

    [LoggerMessage(EventId = EventIds.ServiceStarted, Level = LogLevel.Information,
        Message = "DLP service {Version} started (offline-capable; server link not yet enabled)")]
    private static partial void LogStarted(ILogger logger, string version);

    [LoggerMessage(EventId = EventIds.ServiceStopping, Level = LogLevel.Information, Message = "DLP service stopping")]
    private static partial void LogStopping(ILogger logger);

    [LoggerMessage(EventId = EventIds.StartupFailed, Level = LogLevel.Critical,
        Message = "DLP service startup failed ({ErrorType}): {Detail}")]
    private static partial void LogStartupFailed(ILogger logger, string errorType, string detail);

    [LoggerMessage(EventId = EventIds.CacheKeyRegenerated, Level = LogLevel.Warning,
        Message = "label cache column key could not be unprotected and was replaced; cached entries are rescanned")]
    private static partial void LogColumnKeyRegenerated(ILogger logger);

    [LoggerMessage(EventId = EventIds.CacheOpened, Level = LogLevel.Information,
        Message = "label cache opened ({Files} file entries)")]
    private static partial void LogCacheOpened(ILogger logger, long files);

    [LoggerMessage(EventId = EventIds.NotRunningAsSystem, Level = LogLevel.Warning,
        Message = "Not running as LocalSystem: data directory ACLs were not applied to {DataRoot} (development mode only).")]
    private static partial void LogNotSystem(ILogger logger, string dataRoot);
}
