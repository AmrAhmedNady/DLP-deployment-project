// Dlp.Service / Hosting/AgentStartup.cs
// Purpose: ordered startup of the service (build step A3 "done when": starts offline, bootstraps
// from the embedded manifest, loads a signed bundle from disk, rejects tampered copies):
// 1. create and secure the data directories, 2. open the label cache (creating the DPAPI column
// key on first start), 3. bootstrap trust, 4. load and verify the installed policy and the inbox.
// No network access happens here; the agent is fully functional offline.
// Security: if the embedded trust material is missing or does not verify, the installer is broken
// and the service stops with a non-zero exit code (fail closed) so the problem is visible
// (IMPL section 7: "trust manifest rejected (embedded)").

using Dlp.Service.Cache;
using Dlp.Service.Infrastructure;
using Dlp.Service.Policy;
using Dlp.Service.Trust;
using Dlp.Trust;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace Dlp.Service.Hosting;

/// <summary>Runs the startup sequence before other hosted services start.</summary>
public sealed partial class AgentStartup : IHostedService
{
    private readonly IServiceProvider _services;
    private readonly AgentPaths _paths;
    private readonly AgentState _state;
    private readonly IHostApplicationLifetime _lifetime;
    private readonly ILogger<AgentStartup> _logger;

    /// <summary>Creates the startup service.</summary>
    /// <param name="services">Service provider (singletons are resolved only after directories exist).</param>
    /// <param name="paths">Agent paths.</param>
    /// <param name="state">Readiness state.</param>
    /// <param name="lifetime">Host lifetime, used to stop on fatal errors.</param>
    /// <param name="logger">Logger.</param>
    public AgentStartup(IServiceProvider services, AgentPaths paths, AgentState state,
        IHostApplicationLifetime lifetime, ILogger<AgentStartup> logger)
    {
        _services = services;
        _paths = paths;
        _state = state;
        _lifetime = lifetime;
        _logger = logger;
    }

    /// <inheritdoc />
    public Task StartAsync(CancellationToken cancellationToken)
    {
        try
        {
            SecureDirectories.Prepare(_paths, _logger);

            LabelCache cache = _services.GetRequiredService<LabelCache>();
            cache.Initialize();
            LogCacheOpened(_logger, cache.CountFiles());

            _services.GetRequiredService<TrustStore>().Load();
            _services.GetRequiredService<PolicyStore>().Load();

            _state.MarkReady();
            LogStarted(_logger, typeof(AgentStartup).Assembly.GetName().Version?.ToString() ?? "unknown");
        }
        catch (Exception ex) when (ex is TrustVerificationException or IOException or UnauthorizedAccessException
                                       or InvalidOperationException or System.Security.Cryptography.CryptographicException)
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

    [LoggerMessage(EventId = EventIds.CacheOpened, Level = LogLevel.Information,
        Message = "label cache opened ({Files} file entries)")]
    private static partial void LogCacheOpened(ILogger logger, long files);
}
