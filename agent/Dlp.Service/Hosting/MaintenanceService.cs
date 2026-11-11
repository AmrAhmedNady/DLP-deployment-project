// Dlp.Service / Hosting/MaintenanceService.cs
// Purpose: periodic local jobs of the A3 skeleton: checking the policy inbox for a newly dropped
// signed bundle (until ServerLink polls the server in A6) and daily pruning of cache entries not
// seen for the configured retention (REV7.2 4.3: 90 days).
// Security: an exception in one cycle is logged and the loop continues, so a malformed inbox file
// cannot stop maintenance; the loop starts only after startup verification succeeded.

using Dlp.Service.Cache;
using Dlp.Service.Infrastructure;
using Dlp.Service.Policy;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace Dlp.Service.Hosting;

/// <summary>Background maintenance loop.</summary>
public sealed partial class MaintenanceService : BackgroundService
{
    private static readonly TimeSpan PruneInterval = TimeSpan.FromHours(24);

    private readonly AgentState _state;
    private readonly PolicyStore _policy;
    private readonly LabelCache _cache;
    private readonly TimeProvider _time;
    private readonly AgentOptions _options;
    private readonly ILogger<MaintenanceService> _logger;

    /// <summary>Creates the maintenance service.</summary>
    /// <param name="state">Readiness state.</param>
    /// <param name="policy">Policy store.</param>
    /// <param name="cache">Label cache.</param>
    /// <param name="time">Clock.</param>
    /// <param name="options">Agent options.</param>
    /// <param name="logger">Logger.</param>
    public MaintenanceService(AgentState state, PolicyStore policy, LabelCache cache, TimeProvider time,
        IOptions<AgentOptions> options, ILogger<MaintenanceService> logger)
    {
        _state = state;
        _policy = policy;
        _cache = cache;
        _time = time;
        _options = options.Value;
        _logger = logger;
    }

    /// <inheritdoc />
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        await _state.Ready.WaitAsync(stoppingToken).ConfigureAwait(false);
        TimeSpan pollInterval = TimeSpan.FromSeconds(Math.Clamp(_options.PolicyInboxPollSeconds, 5, 3600));
        DateTimeOffset nextPrune = _time.GetUtcNow();

        using var timer = new PeriodicTimer(pollInterval, _time);
        do
        {
            try
            {
                _policy.ProcessInbox();
                if (_time.GetUtcNow() >= nextPrune)
                {
                    int days = Math.Clamp(_options.CacheRetentionDays, 1, 3650);
                    int removed = _cache.PruneFiles(_time.GetUtcNow().AddDays(-days));
                    LogPruned(_logger, removed, days);
                    nextPrune = _time.GetUtcNow().Add(PruneInterval);
                }
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidOperationException
                                           or Microsoft.Data.Sqlite.SqliteException)
            {
                LogCycleFailed(_logger, ex.GetType().Name);
            }
        }
        while (await timer.WaitForNextTickAsync(stoppingToken).ConfigureAwait(false));
    }

    [LoggerMessage(EventId = EventIds.CachePruned, Level = LogLevel.Information,
        Message = "label cache pruned: {Removed} entries not seen for {Days} days")]
    private static partial void LogPruned(ILogger logger, int removed, int days);

    [LoggerMessage(EventId = EventIds.MaintenanceFailed, Level = LogLevel.Warning,
        Message = "maintenance cycle failed ({ErrorType}); retrying at the next interval")]
    private static partial void LogCycleFailed(ILogger logger, string errorType);
}
