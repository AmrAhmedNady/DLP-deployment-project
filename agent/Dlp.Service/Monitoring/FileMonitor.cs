// Dlp.Service / Monitoring/FileMonitor.cs
// Purpose: IMPL 2.1.2 "FileMonitor" (build step A5): follows the change journal of every fixed
// NTFS/ReFS volume, debounces changes per file ID (2 s), resolves the current path with
// OpenFileById and queues it at Change priority.
// Journal position: per volume, "usn:X" = "<journal id hex>:<usn>" in the cache state table.
// The checkpoint advances only while nothing is waiting (debouncer and scan queue empty), so a
// restart replays from the last idle point instead of losing queued changes; replayed files are
// answered from the label cache. A new journal ID or a saved USN older than the journal's first
// record means changes were lost: the monitor restarts at the current end and requests a rescan
// of the volume from the InitialScanner. The same fallback applies when the debouncer or the
// queue is full.
// Security: journal records are parsed by the bounds-checked UsnRecordParser; paths are never
// logged; the volume handles need administrator rights and are opened only by the service.

using System.Globalization;
using Dlp.Service.Cache;
using Dlp.Service.Hosting;
using Dlp.Service.Infrastructure;
using Dlp.Service.Scanning;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace Dlp.Service.Monitoring;

/// <summary>Change-journal monitor for fixed volumes.</summary>
public sealed partial class FileMonitor : BackgroundService
{
    /// <summary>Quiet period before a changed file is queued.</summary>
    public static readonly TimeSpan DebounceWindow = TimeSpan.FromSeconds(2);

    private const int DebounceCapacity = 100_000;
    private const int MaxReadsPerCycle = 64;
    private const uint DirectoryAttribute = 0x10;
    private static readonly TimeSpan PollInterval = TimeSpan.FromSeconds(1);
    private static readonly TimeSpan VolumeDiscoveryInterval = TimeSpan.FromMinutes(1);
    private static readonly TimeSpan JournalCreateRetry = TimeSpan.FromMinutes(5);

    private readonly ScanQueue _queue;
    private readonly ScanExclusions _exclusions;
    private readonly IVolumeCatalog _volumes;
    private readonly InitialScanner _initial;
    private readonly LabelCache _cache;
    private readonly AgentState _state;
    private readonly TimeProvider _time;
    private readonly ILogger<FileMonitor> _logger;
    private readonly List<string> _monitored = [];

    /// <summary>Creates the monitor.</summary>
    /// <param name="queue">Scan queue.</param>
    /// <param name="exclusions">Exclusions.</param>
    /// <param name="volumes">Volume catalogue.</param>
    /// <param name="initial">Initial scanner (rescan fallback).</param>
    /// <param name="cache">Cache (journal positions).</param>
    /// <param name="state">Readiness state.</param>
    /// <param name="time">Clock.</param>
    /// <param name="logger">Logger.</param>
    public FileMonitor(ScanQueue queue, ScanExclusions exclusions, IVolumeCatalog volumes, InitialScanner initial,
        LabelCache cache, AgentState state, TimeProvider time, ILogger<FileMonitor> logger)
    {
        _queue = queue;
        _exclusions = exclusions;
        _volumes = volumes;
        _initial = initial;
        _cache = cache;
        _state = state;
        _time = time;
        _logger = logger;
    }

    /// <summary>Roots whose journal is being followed.</summary>
    public IReadOnlyList<string> MonitoredRoots
    {
        get
        {
            lock (_monitored)
            {
                return [.. _monitored];
            }
        }
    }

    /// <inheritdoc />
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        await _state.Ready.WaitAsync(stoppingToken).ConfigureAwait(false);
        var followers = new List<JournalFollower>();
        var reported = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        try
        {
            using var timer = new PeriodicTimer(PollInterval, _time);
            DateTimeOffset nextDiscovery = DateTimeOffset.MinValue;
            do
            {
                if (_time.GetUtcNow() >= nextDiscovery)
                {
                    nextDiscovery = _time.GetUtcNow() + VolumeDiscoveryInterval;
                    try
                    {
                        Reconcile(followers, reported);
                    }
                    catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or Microsoft.Data.Sqlite.SqliteException)
                    {
                        LogCycleFailed(_logger, ex.GetType().Name);
                    }
                }

                foreach (JournalFollower follower in followers)
                {
                    try
                    {
                        follower.Cycle();
                    }
                    catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or Microsoft.Data.Sqlite.SqliteException)
                    {
                        LogCycleFailed(_logger, ex.GetType().Name);
                    }
                }
            }
            while (await timer.WaitForNextTickAsync(stoppingToken).ConfigureAwait(false));
        }
        catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
        {
        }
        finally
        {
            foreach (JournalFollower follower in followers)
            {
                follower.Dispose();
            }
        }
    }

    /// <summary>
    /// Matches the followers to the current fixed volumes: volumes mounted after start (VHDs,
    /// late BitLocker unlock) are followed and get their initial scan, vanished ones are dropped.
    /// </summary>
    /// <param name="followers">Current followers (updated).</param>
    /// <param name="reported">Roots already reported as unmonitorable (logged once).</param>
    private void Reconcile(List<JournalFollower> followers, HashSet<string> reported)
    {
        List<VolumeInfo> fixedVolumes = [.. _volumes.GetVolumes().Where(v => !v.Removable)];
        foreach (JournalFollower gone in followers.Where(f => !fixedVolumes.Any(v => SameRoot(v.Root, f.Root))).ToList())
        {
            followers.Remove(gone);
            gone.Dispose();
            lock (_monitored)
            {
                _monitored.RemoveAll(r => SameRoot(r, gone.Root));
            }
        }

        reported.RemoveWhere(r => !fixedVolumes.Any(v => SameRoot(v.Root, r)));
        foreach (VolumeInfo volume in fixedVolumes.Where(v => !followers.Any(f => SameRoot(f.Root, v.Root))))
        {
            _initial.EnsureInitialScan(volume.Root);
            if (!volume.HasJournal)
            {
                if (reported.Add(volume.Root))
                {
                    LogNoJournal(_logger, volume.Root[0]);
                }

                continue;
            }

            UsnVolume? usn = UsnVolume.TryOpen(volume.Root[0]);
            if (usn is null)
            {
                if (reported.Add(volume.Root))
                {
                    LogVolumeUnavailable(_logger, volume.Root[0]);
                }

                continue;
            }

            reported.Remove(volume.Root);
            followers.Add(new JournalFollower(this, usn, volume.Root));
            lock (_monitored)
            {
                _monitored.Add(volume.Root);
            }
        }
    }

    private static bool SameRoot(string a, string b) => string.Equals(a, b, StringComparison.OrdinalIgnoreCase);

    [LoggerMessage(EventId = EventIds.MonitorVolumeUnavailable, Level = LogLevel.Warning,
        Message = "change journal of volume {Letter}: cannot be opened (requires LocalSystem); changes on it are not monitored")]
    private static partial void LogVolumeUnavailable(ILogger logger, char letter);

    [LoggerMessage(EventId = EventIds.MonitorNoJournal, Level = LogLevel.Information,
        Message = "volume {Letter} has no change journal (not NTFS/ReFS); covered by the initial scan only")]
    private static partial void LogNoJournal(ILogger logger, char letter);

    [LoggerMessage(EventId = EventIds.MonitorJournalReset, Level = LogLevel.Warning,
        Message = "change journal of volume {Letter} {Cause}; a rescan of the volume was requested")]
    private static partial void LogRescan(ILogger logger, char letter, string cause);

    [LoggerMessage(EventId = EventIds.MonitorCycleFailed, Level = LogLevel.Warning, Message = "file monitor cycle failed ({ErrorType})")]
    private static partial void LogCycleFailed(ILogger logger, string errorType);

    [LoggerMessage(EventId = EventIds.MonitorJournalCreated, Level = LogLevel.Warning,
        Message = "change journal of volume {Letter} was deleted and has been re-created; monitoring resumes")]
    private static partial void LogJournalCreated(ILogger logger, char letter);

    /// <summary>Position, debounce and resolution for one volume.</summary>
    private sealed class JournalFollower : IDisposable
    {
        private readonly FileMonitor _owner;
        private readonly UsnVolume _volume;
        private readonly string _root;
        private readonly string _stateKey;
        private readonly ChangeDebouncer<byte[]> _debouncer;
        private ulong _journalId;
        private long _position;
        private long _checkpoint = -1;
        private bool _started;
        private DateTimeOffset _nextCreateAttempt = DateTimeOffset.MinValue;

        public JournalFollower(FileMonitor owner, UsnVolume volume, string root)
        {
            _owner = owner;
            _volume = volume;
            _root = root;
            _stateKey = "usn:" + volume.Letter;
            _debouncer = new ChangeDebouncer<byte[]>(owner._time, DebounceWindow, DebounceCapacity);
        }

        public void Cycle()
        {
            if (!_started && !Start())
            {
                return;
            }

            for (int read = 0; read < MaxReadsPerCycle; read++)
            {
                if (!_volume.TryRead(_journalId, _position, out List<UsnRecord> records, out long next))
                {
                    Restart("was reset or wrapped");
                    return;
                }

                foreach (UsnRecord record in records)
                {
                    Observe(record);
                }

                if (next == _position)
                {
                    break;
                }

                _position = next;
            }

            foreach (byte[] fileId in _debouncer.TakeDue())
            {
                string? path = _volume.ResolvePath(fileId);
                if (path is null || _owner._exclusions.IsExcluded(path))
                {
                    continue;
                }

                if (!_owner._queue.TryEnqueue(path, ScanPriority.Change))
                {
                    Rescan("overflowed the scan queue");
                    break;
                }
            }

            if (_debouncer.Count == 0 && _owner._queue.Count == 0 && _position != _checkpoint)
            {
                _owner._cache.SetState(_stateKey, string.Create(CultureInfo.InvariantCulture, $"{_journalId:x}:{_position}"));
                _checkpoint = _position;
            }
        }

        public string Root => _root;

        public void Dispose() => _volume.Dispose();

        private void Observe(UsnRecord record)
        {
            if ((record.Attributes & DirectoryAttribute) != 0 || record.FileName.StartsWith("~$", StringComparison.Ordinal))
            {
                return;
            }

            string key = Convert.ToHexString(record.FileId);
            if ((record.Reason & UsnReasons.FileDelete) != 0)
            {
                _debouncer.Remove(key);
            }
            else if ((record.Reason & UsnReasons.ContentOrName) != 0 && !_debouncer.Touch(key, record.FileId))
            {
                Rescan("overflowed the debounce buffer");
            }
        }

        /// <summary>Loads the saved position; false when the journal is not available.</summary>
        private bool Start()
        {
            UsnJournalState? journal = _volume.Query(out bool notActive);
            if (journal is null)
            {
                if (notActive && _owner._time.GetUtcNow() >= _nextCreateAttempt)
                {
                    _nextCreateAttempt = _owner._time.GetUtcNow() + JournalCreateRetry;
                    if (_volume.TryCreateJournal())
                    {
                        // A saved position means changes since the deletion are unknown (a deletion
                        // seen while running has already requested the rescan through Restart).
                        bool hadPosition = !string.IsNullOrEmpty(_owner._cache.GetState(_stateKey));
                        _owner._cache.SetState(_stateKey, string.Empty);
                        LogJournalCreated(_owner._logger, _volume.Letter);
                        if (hadPosition)
                        {
                            Rescan("was deleted while the service was not reading it");
                        }
                    }
                }

                return false;
            }

            _journalId = journal.Value.JournalId;
            _started = true;
            if (TryParseState(_owner._cache.GetState(_stateKey), out ulong savedId, out long savedUsn))
            {
                if (savedId == journal.Value.JournalId && savedUsn >= journal.Value.FirstUsn && savedUsn <= journal.Value.NextUsn)
                {
                    _position = savedUsn;
                    _checkpoint = savedUsn;
                    return true;
                }

                // Changes between the saved position and now are gone.
                Rescan("changed while the service was not reading it");
            }

            // First run: existing files are the InitialScanner's job.
            _position = journal.Value.NextUsn;
            return true;
        }

        private void Restart(string cause)
        {
            _started = false;
            _owner._cache.SetState(_stateKey, string.Empty);
            Rescan(cause);
        }

        private void Rescan(string cause)
        {
            LogRescan(_owner._logger, _volume.Letter, cause);
            _owner._initial.RequestScan(_root);
        }

        private static bool TryParseState(string? value, out ulong journalId, out long usn)
        {
            journalId = 0;
            usn = 0;
            int colon = value?.IndexOf(':', StringComparison.Ordinal) ?? -1;
            return colon > 0
                && ulong.TryParse(value.AsSpan(0, colon), NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture, out journalId)
                && long.TryParse(value.AsSpan(colon + 1), NumberStyles.None, CultureInfo.InvariantCulture, out usn);
        }
    }
}
