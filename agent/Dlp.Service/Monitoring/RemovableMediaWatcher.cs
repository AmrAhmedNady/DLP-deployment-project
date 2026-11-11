// Dlp.Service / Monitoring/RemovableMediaWatcher.cs
// Purpose: removable media (IMPL A5): FAT/exFAT USB drives have no change journal, so every ready
// removable volume gets a FileSystemWatcher plus an inventory walk when it arrives. Drives are
// polled every 5 s; changes are debounced (2 s) by path and queued at Change priority.
// Security: a watcher buffer overflow (thousands of files copied at once) loses events, so it
// triggers a rescan of the drive instead of being ignored; watcher callbacks only record paths
// under a lock, and all queuing happens on the service loop.

using Dlp.Service.Hosting;
using Dlp.Service.Infrastructure;
using Dlp.Service.Scanning;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace Dlp.Service.Monitoring;

/// <summary>Watches removable volumes.</summary>
public sealed partial class RemovableMediaWatcher : BackgroundService
{
    private const int DebounceCapacity = 50_000;
    private const int WatcherBufferBytes = 64 * 1024;
    private static readonly TimeSpan FlushInterval = TimeSpan.FromSeconds(1);
    private static readonly TimeSpan DrivePollInterval = TimeSpan.FromSeconds(5);

    private readonly ScanQueue _queue;
    private readonly ScanExclusions _exclusions;
    private readonly IVolumeCatalog _volumes;
    private readonly InitialScanner _initial;
    private readonly AgentState _state;
    private readonly TimeProvider _time;
    private readonly ILogger<RemovableMediaWatcher> _logger;
    private readonly Dictionary<string, FileSystemWatcher> _watchers = new(StringComparer.OrdinalIgnoreCase);
    private readonly ChangeDebouncer<string> _debouncer;
    private readonly HashSet<string> _overflowed = new(StringComparer.OrdinalIgnoreCase);
    private readonly Lock _gate = new();

    /// <summary>Creates the watcher.</summary>
    /// <param name="queue">Scan queue.</param>
    /// <param name="exclusions">Exclusions.</param>
    /// <param name="volumes">Volume catalogue.</param>
    /// <param name="initial">Initial scanner (inventory on arrival, rescan on overflow).</param>
    /// <param name="state">Readiness state.</param>
    /// <param name="time">Clock.</param>
    /// <param name="logger">Logger.</param>
    public RemovableMediaWatcher(ScanQueue queue, ScanExclusions exclusions, IVolumeCatalog volumes, InitialScanner initial,
        AgentState state, TimeProvider time, ILogger<RemovableMediaWatcher> logger)
    {
        _queue = queue;
        _exclusions = exclusions;
        _volumes = volumes;
        _initial = initial;
        _state = state;
        _time = time;
        _logger = logger;
        _debouncer = new ChangeDebouncer<string>(time, FileMonitor.DebounceWindow, DebounceCapacity);
    }

    /// <summary>Removable roots currently watched.</summary>
    public IReadOnlyList<string> WatchedRoots
    {
        get
        {
            lock (_gate)
            {
                return [.. _watchers.Keys];
            }
        }
    }

    /// <summary>Starts or stops watchers to match the given removable roots (called every 5 s).</summary>
    /// <param name="roots">Ready removable roots.</param>
    public void Reconcile(IReadOnlyCollection<string> roots)
    {
        ArgumentNullException.ThrowIfNull(roots);
        lock (_gate)
        {
            foreach (string gone in _watchers.Keys.Where(k => !roots.Contains(k, StringComparer.OrdinalIgnoreCase)).ToList())
            {
                _watchers[gone].Dispose();
                _watchers.Remove(gone);
                LogVolume(_logger, "detached");
            }
        }

        foreach (string root in roots)
        {
            bool added;
            lock (_gate)
            {
                added = !_watchers.ContainsKey(root);
                if (added)
                {
                    _watchers[root] = CreateWatcher(root);
                }
            }

            if (added)
            {
                LogVolume(_logger, "attached");
                _initial.RequestScan(root);
            }
        }
    }

    /// <summary>Queues every debounced path whose quiet period elapsed; requests rescans after overflows.</summary>
    public void Flush()
    {
        List<string> due;
        List<string> overflowed;
        lock (_gate)
        {
            due = _debouncer.TakeDue();
            overflowed = [.. _overflowed];
            _overflowed.Clear();
        }

        foreach (string root in overflowed)
        {
            LogOverflow(_logger);
            _initial.RequestScan(root);
        }

        foreach (string path in due)
        {
            if (!_exclusions.IsExcluded(path) && File.Exists(path) && !_queue.TryEnqueue(path, ScanPriority.Change))
            {
                _initial.RequestScan(Path.GetPathRoot(path)!);
            }
        }
    }

    /// <inheritdoc />
    public override void Dispose()
    {
        lock (_gate)
        {
            foreach (FileSystemWatcher watcher in _watchers.Values)
            {
                watcher.Dispose();
            }

            _watchers.Clear();
        }

        base.Dispose();
    }

    /// <inheritdoc />
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        await _state.Ready.WaitAsync(stoppingToken).ConfigureAwait(false);
        using var timer = new PeriodicTimer(FlushInterval, _time);
        DateTimeOffset nextPoll = _time.GetUtcNow();
        try
        {
            do
            {
                if (_time.GetUtcNow() >= nextPoll)
                {
                    Reconcile([.. _volumes.GetVolumes().Where(v => v.Removable).Select(v => v.Root)]);
                    nextPoll = _time.GetUtcNow() + DrivePollInterval;
                }

                Flush();
            }
            while (await timer.WaitForNextTickAsync(stoppingToken).ConfigureAwait(false));
        }
        catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
        {
        }
    }

    private FileSystemWatcher CreateWatcher(string root)
    {
        var watcher = new FileSystemWatcher(root)
        {
            IncludeSubdirectories = true,
            NotifyFilter = NotifyFilters.FileName | NotifyFilters.LastWrite | NotifyFilters.Size,
            InternalBufferSize = WatcherBufferBytes,
        };
        watcher.Created += (_, e) => Touch(root, e.FullPath);
        watcher.Changed += (_, e) => Touch(root, e.FullPath);
        watcher.Renamed += (_, e) => Touch(root, e.FullPath);
        watcher.Deleted += (_, e) =>
        {
            lock (_gate)
            {
                _debouncer.Remove(e.FullPath);
            }
        };
        watcher.Error += (_, _) =>
        {
            lock (_gate)
            {
                _overflowed.Add(root);
            }
        };
        watcher.EnableRaisingEvents = true;
        return watcher;
    }

    private void Touch(string root, string path)
    {
        if (Path.GetFileName(path.AsSpan()).StartsWith("~$", StringComparison.Ordinal))
        {
            return;
        }

        lock (_gate)
        {
            if (!_debouncer.Touch(path, path))
            {
                _overflowed.Add(root);
            }
        }
    }

    [LoggerMessage(EventId = EventIds.RemovableVolumeChanged, Level = LogLevel.Information, Message = "removable volume {Change}")]
    private static partial void LogVolume(ILogger logger, string change);

    [LoggerMessage(EventId = EventIds.RemovableWatcherOverflow, Level = LogLevel.Warning,
        Message = "removable volume watcher lost events; a rescan of the volume was requested")]
    private static partial void LogOverflow(ILogger logger);
}
