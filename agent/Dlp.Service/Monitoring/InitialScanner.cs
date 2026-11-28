// Dlp.Service / Monitoring/InitialScanner.cs
// Purpose: background inventory of existing files (IMPL A5 "initial scan"): walks the scan scope
// of each fixed volume once after installation (REV7.2 4.3: user profiles and configured shared
// folders; Windows, Program Files and the agent's directories are excluded), every removable
// volume whole when it arrives, and again on "dlpctl rescan" or after a change-journal reset.
// Paths go to the ScanQueue at Initial priority; the queue's bound gives back-pressure, and the
// scheduler reads and parses Initial-priority files in background mode.
// Resumption: a fixed volume is marked done in the cache state table only when its walk
// completes and the queue holds no Initial-priority path any more (the queue is in memory). An
// interrupted walk or scan restarts after a service restart, and files already scanned are
// answered from the label cache (no re-hash, no worker), so restarting costs only enumeration.
// Security and impact: the walk runs on its own thread in THREAD_MODE_BACKGROUND_BEGIN (low CPU
// and I/O priority), does not traverse reparse points (no junction loops, no redirection) and
// skips offline/cloud-only files and the exclusions.
// Debug builds can replace the scope with configured directories (Dlp:VerificationScanRoots,
// event 1603) for VM verification; Release builds always use the scope.

using Dlp.Service.Cache;
using Dlp.Service.Hosting;
using Dlp.Service.Infrastructure;
using Dlp.Service.Monitoring.Native;
using Dlp.Service.Scanning;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace Dlp.Service.Monitoring;

/// <summary>Walks volumes and queues every file at Initial priority.</summary>
public sealed partial class InitialScanner : BackgroundService
{
    private const string StatePrefix = "initial:";
    private const string DoneValue = "done";
    private static readonly TimeSpan QueueFullDelay = TimeSpan.FromSeconds(1);
    private static readonly TimeSpan DrainPollInterval = TimeSpan.FromSeconds(5);

    private static readonly FileAttributes SkippedAttributes = FileAttributes.ReparsePoint | FileAttributes.Offline
        | (FileAttributes)0x0004_0000   // RECALL_ON_OPEN
        | (FileAttributes)0x0040_0000;  // RECALL_ON_DATA_ACCESS

    private readonly ScanQueue _queue;
    private readonly ScanExclusions _exclusions;
    private readonly IVolumeCatalog _volumes;
    private readonly LabelCache _cache;
    private readonly AgentState _state;
    private readonly ILogger<InitialScanner> _logger;
    private readonly Lock _gate = new();
    private readonly Queue<string> _requests = new();
    private readonly HashSet<string> _requested = new(StringComparer.OrdinalIgnoreCase);
    private readonly HashSet<string> _awaitingDrain = new(StringComparer.OrdinalIgnoreCase);
    private readonly SemaphoreSlim _signal = new(0);
    private readonly string[] _walkLimits;
    private readonly IScanScope? _scope;
    private long _enumerated;
    private volatile string? _active;

    /// <summary>Creates the scanner.</summary>
    /// <param name="queue">Scan queue.</param>
    /// <param name="exclusions">Exclusions.</param>
    /// <param name="volumes">Volume catalogue.</param>
    /// <param name="cache">Cache (state table records completed volumes).</param>
    /// <param name="state">Readiness state.</param>
    /// <param name="logger">Logger.</param>
    /// <param name="walkLimits">
    /// Debug verification builds only: directories walked instead of the fixed volume they are on.
    /// Null or empty in production.
    /// </param>
    /// <param name="scope">Initial-scan scope for fixed volumes; null walks whole volumes (tests).</param>
    public InitialScanner(ScanQueue queue, ScanExclusions exclusions, IVolumeCatalog volumes, LabelCache cache,
        AgentState state, ILogger<InitialScanner> logger, IEnumerable<string>? walkLimits = null, IScanScope? scope = null)
    {
        _queue = queue;
        _exclusions = exclusions;
        _volumes = volumes;
        _cache = cache;
        _state = state;
        _logger = logger;
        _scope = scope;
        _walkLimits = [.. (walkLimits ?? [])
            .Where(p => !string.IsNullOrWhiteSpace(p))
            .Select(p => Path.TrimEndingDirectorySeparator(Path.GetFullPath(p)))
            .Distinct(StringComparer.OrdinalIgnoreCase)];
    }

    /// <summary>Files queued since start.</summary>
    public long Enumerated => Interlocked.Read(ref _enumerated);

    /// <summary>Root being walked, or null when idle.</summary>
    public string? ActiveRoot => _active;

    /// <summary>Number of roots waiting to be walked.</summary>
    public int PendingRoots
    {
        get
        {
            lock (_gate)
            {
                return _requests.Count;
            }
        }
    }

    /// <summary>
    /// Requests a walk of <paramref name="root"/> (ignored if already requested). A pending "done"
    /// mark from an earlier walk is cancelled, so the volume is marked done only after the new walk.
    /// </summary>
    /// <param name="root">Volume root or directory.</param>
    public void RequestScan(string root)
    {
        ArgumentException.ThrowIfNullOrEmpty(root);
        lock (_gate)
        {
            _awaitingDrain.Remove(root);
            if (!_requested.Add(root))
            {
                return;
            }

            _requests.Enqueue(root);
        }

        _signal.Release();
    }

    /// <summary>
    /// Requests the initial walk of a fixed volume unless it is done, queued, being walked or
    /// waiting for its queued files to drain (volumes mounted after the service started).
    /// </summary>
    /// <param name="root">Volume root.</param>
    public void EnsureInitialScan(string root)
    {
        ArgumentException.ThrowIfNullOrEmpty(root);
        if (_cache.GetState(StateKey(root)) == DoneValue)
        {
            return;
        }

        lock (_gate)
        {
            if (_requested.Contains(root) || _awaitingDrain.Contains(root)
                || string.Equals(_active, root, StringComparison.OrdinalIgnoreCase))
            {
                return;
            }
        }

        RequestScan(root);
    }

    /// <summary>Forgets completed walks and requests every fixed volume again (dlpctl rescan).</summary>
    /// <returns>Roots requested.</returns>
    public IReadOnlyList<string> RequestFullRescan()
    {
        List<string> roots = [.. _volumes.GetVolumes().Where(v => !v.Removable).Select(v => v.Root)];
        foreach (string root in roots)
        {
            _cache.SetState(StateKey(root), "pending");
            RequestScan(root);
        }

        return roots;
    }

    /// <summary>
    /// Directories walked for a requested root. Removable volumes and explicit directories are
    /// walked whole. For a fixed volume the walk covers the scan scope on it (REV7.2 4.3: user
    /// profiles and configured shared folders); Debug verification limits replace the scope.
    /// Without a scope (tests) the whole fixed volume is walked.
    /// </summary>
    /// <param name="root">Requested root.</param>
    /// <returns>Directories to walk.</returns>
    public IReadOnlyList<string> RootsToWalk(string root)
    {
        ArgumentException.ThrowIfNullOrEmpty(root);
        if (!_volumes.GetVolumes().Any(v => !v.Removable && string.Equals(v.Root, root, StringComparison.OrdinalIgnoreCase)))
        {
            return [root];
        }

        IEnumerable<string>? candidates = _walkLimits.Length > 0 ? _walkLimits : _scope?.Roots();
        if (candidates is null)
        {
            return [root];
        }

        List<string> onVolume = [.. candidates
            .Where(dir => string.Equals(Path.GetPathRoot(dir), root, StringComparison.OrdinalIgnoreCase) && Directory.Exists(dir))
            .Distinct(StringComparer.OrdinalIgnoreCase)];

        // Drop directories nested in another one so no file is queued twice.
        return [.. onVolume.Where(dir => !onVolume.Any(other => !string.Equals(other, dir, StringComparison.OrdinalIgnoreCase)
            && dir.StartsWith(Path.TrimEndingDirectorySeparator(other) + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase)))];
    }

    /// <summary>Walks one root synchronously on the calling thread (the service uses a dedicated thread).</summary>
    /// <param name="root">Root.</param>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <returns>True when the walk completed.</returns>
    public bool Walk(string root, CancellationToken cancellationToken)
    {
        var options = new EnumerationOptions
        {
            RecurseSubdirectories = false,
            IgnoreInaccessible = true,
            AttributesToSkip = SkippedAttributes,
            ReturnSpecialDirectories = false,
        };

        var directories = new Stack<string>();
        directories.Push(root);
        while (directories.Count > 0)
        {
            if (cancellationToken.IsCancellationRequested)
            {
                return false;
            }

            string directory = directories.Pop();
            if (_exclusions.IsExcludedDirectory(directory))
            {
                continue;
            }

            IEnumerable<FileSystemInfo> entries;
            try
            {
                entries = new DirectoryInfo(directory).EnumerateFileSystemInfos("*", options);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Security.SecurityException)
            {
                continue;
            }

            foreach (FileSystemInfo entry in Safe(entries))
            {
                if (entry is DirectoryInfo)
                {
                    directories.Push(entry.FullName);
                }
                else if (!_exclusions.IsExcluded(entry.FullName) && !EnqueueWithBackPressure(entry.FullName, cancellationToken))
                {
                    return false;
                }
            }
        }

        return true;
    }

    /// <inheritdoc />
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        await _state.Ready.WaitAsync(stoppingToken).ConfigureAwait(false);
        if (_walkLimits.Length > 0)
        {
            LogWalkLimited(_logger, _walkLimits.Length);
        }

        foreach (VolumeInfo volume in _volumes.GetVolumes().Where(v => !v.Removable))
        {
            if (_cache.GetState(StateKey(volume.Root)) != DoneValue)
            {
                RequestScan(volume.Root);
            }
        }

        while (!stoppingToken.IsCancellationRequested)
        {
            bool signalled = await _signal.WaitAsync(DrainPollInterval, stoppingToken).ConfigureAwait(false);
            try
            {
                MarkDrainedVolumesDone();
            }
            catch (Microsoft.Data.Sqlite.SqliteException ex)
            {
                LogWalkFailed(_logger, ex.GetType().Name);
            }

            if (!signalled)
            {
                continue;
            }

            string? root;
            lock (_gate)
            {
                if (!_requests.TryDequeue(out root))
                {
                    continue;
                }

                _requested.Remove(root);
            }

            _active = root;
            try
            {
                LogWalkStarted(_logger, char.ToUpperInvariant(root[0]));
                bool completed = await Task.Factory.StartNew(
                    () => WalkInBackgroundMode(root, stoppingToken), stoppingToken, TaskCreationOptions.LongRunning, TaskScheduler.Default)
                    .ConfigureAwait(false);
                if (completed)
                {
                    WalkCompleted(root);
                    LogWalkCompleted(_logger, char.ToUpperInvariant(root[0]), Enumerated);
                }
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or Microsoft.Data.Sqlite.SqliteException)
            {
                LogWalkFailed(_logger, ex.GetType().Name);
            }
            finally
            {
                _active = null;
            }
        }
    }

    /// <summary>
    /// Records that the walk of <paramref name="root"/> finished enumerating. A fixed volume is
    /// marked done only later, by <see cref="MarkDrainedVolumesDone"/>, once its files have left the queue.
    /// </summary>
    /// <param name="root">Walked root.</param>
    internal void WalkCompleted(string root)
    {
        if (_volumes.GetVolumes().Any(v => !v.Removable && string.Equals(v.Root, root, StringComparison.OrdinalIgnoreCase)))
        {
            lock (_gate)
            {
                _awaitingDrain.Add(root);
            }
        }
    }

    /// <summary>
    /// Marks walked fixed volumes done once no Initial-priority path is queued and no new walk of
    /// them is requested. The queue lives in memory, so marking a volume done at the end of
    /// enumeration would lose every still-queued file on a service restart.
    /// </summary>
    /// <returns>Number of volumes marked done.</returns>
    internal int MarkDrainedVolumesDone()
    {
        string[] drained;
        lock (_gate)
        {
            if (_awaitingDrain.Count == 0 || _queue.CountAt(ScanPriority.Initial) > 0)
            {
                return 0;
            }

            drained = [.. _awaitingDrain.Where(r => !_requested.Contains(r)
                && !string.Equals(_active, r, StringComparison.OrdinalIgnoreCase))];
            _awaitingDrain.ExceptWith(drained);
        }

        foreach (string root in drained)
        {
            _cache.SetState(StateKey(root), DoneValue);
        }

        return drained.Length;
    }

    /// <summary>State-table key of a volume ("initial:C").</summary>
    /// <param name="root">Root.</param>
    /// <returns>Key.</returns>
    private static string StateKey(string root) => StatePrefix + char.ToUpperInvariant(root[0]);

    /// <summary>Yields entries, ending quietly if the directory disappears mid-enumeration.</summary>
    private static IEnumerable<FileSystemInfo> Safe(IEnumerable<FileSystemInfo> entries)
    {
        using IEnumerator<FileSystemInfo> enumerator = entries.GetEnumerator();
        while (true)
        {
            try
            {
                if (!enumerator.MoveNext())
                {
                    yield break;
                }
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                yield break;
            }

            yield return enumerator.Current;
        }
    }

    private bool WalkInBackgroundMode(string root, CancellationToken cancellationToken)
    {
        bool background = UsnNative.SetThreadPriority(UsnNative.GetCurrentThread(), UsnNative.ThreadModeBackgroundBegin);
        try
        {
            foreach (string directory in RootsToWalk(root))
            {
                if (!Walk(directory, cancellationToken))
                {
                    return false;
                }
            }

            return true;
        }
        finally
        {
            if (background)
            {
                UsnNative.SetThreadPriority(UsnNative.GetCurrentThread(), UsnNative.ThreadModeBackgroundEnd);
            }
        }
    }

    /// <summary>Queues a path, waiting while the queue is full.</summary>
    /// <returns>False when cancelled.</returns>
    private bool EnqueueWithBackPressure(string path, CancellationToken cancellationToken)
    {
        while (!_queue.TryEnqueue(path, ScanPriority.Initial))
        {
            if (cancellationToken.WaitHandle.WaitOne(QueueFullDelay))
            {
                return false;
            }
        }

        Interlocked.Increment(ref _enumerated);
        return true;
    }

    [LoggerMessage(EventId = EventIds.InitialScanStarted, Level = LogLevel.Information, Message = "initial scan of volume {Letter}: started")]
    private static partial void LogWalkStarted(ILogger logger, char letter);

    [LoggerMessage(EventId = EventIds.InitialScanCompleted, Level = LogLevel.Information,
        Message = "initial scan of volume {Letter}: completed ({Enumerated} files queued since start)")]
    private static partial void LogWalkCompleted(ILogger logger, char letter, long enumerated);

    [LoggerMessage(EventId = EventIds.InitialScanFailed, Level = LogLevel.Warning, Message = "initial scan failed ({ErrorType})")]
    private static partial void LogWalkFailed(ILogger logger, string errorType);

    [LoggerMessage(EventId = EventIds.InitialScanLimited, Level = LogLevel.Warning,
        Message = "verification build: initial scans of fixed volumes are limited to {Count} configured directories")]
    private static partial void LogWalkLimited(ILogger logger, int count);
}
