// Dlp.Service / Scanning/ScanQueue.cs
// Purpose: the ScanScheduler's input (IMPL 2.1.2 "ScanScheduler"): a bounded priority queue with
// connector requests ahead of change-journal events ahead of the initial scan, deduplicated by
// path so a file written many times is scanned once.
// Security: the queue is bounded (a burst of file-system events cannot exhaust service memory);
// when it is full the request is refused and the producer decides (the USN monitor schedules a
// rescan), so nothing is silently dropped.

namespace Dlp.Service.Scanning;

/// <summary>Scan priority, highest first.</summary>
public enum ScanPriority
{
    /// <summary>A copy, upload or print waits on this label (connector, A8).</summary>
    Connector = 0,

    /// <summary>The file changed (USN journal or removable-media watcher, A5).</summary>
    Change = 1,

    /// <summary>Background inventory of existing files (A5).</summary>
    Initial = 2,
}

/// <summary>Bounded, deduplicating priority queue of paths.</summary>
public sealed class ScanQueue
{
    /// <summary>Default capacity (paths queued at once).</summary>
    public const int DefaultCapacity = 50_000;

    private const int Levels = 3;

    private readonly Queue<string>[] _levels = [new(), new(), new()];
    private readonly Dictionary<string, ScanPriority> _queued = new(StringComparer.OrdinalIgnoreCase);
    private readonly SemaphoreSlim _signal = new(0);
    private readonly int _capacity;
    private readonly Lock _gate = new();

    /// <summary>Creates a queue.</summary>
    /// <param name="capacity">Maximum number of distinct queued paths.</param>
    public ScanQueue(int capacity = DefaultCapacity)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(capacity, 1);
        _capacity = capacity;
    }

    /// <summary>Number of distinct queued paths.</summary>
    public int Count
    {
        get
        {
            lock (_gate)
            {
                return _queued.Count;
            }
        }
    }

    /// <summary>Number of distinct queued paths at <paramref name="priority"/>.</summary>
    /// <param name="priority">Priority.</param>
    /// <returns>Count.</returns>
    public int CountAt(ScanPriority priority)
    {
        lock (_gate)
        {
            int count = 0;
            foreach (ScanPriority queuedAt in _queued.Values)
            {
                if (queuedAt == priority)
                {
                    count++;
                }
            }

            return count;
        }
    }

    /// <summary>
    /// Queues <paramref name="path"/>. A path already queued is not added twice; if the new
    /// priority is higher it moves up.
    /// </summary>
    /// <param name="path">Absolute path.</param>
    /// <param name="priority">Priority.</param>
    /// <returns>False when the queue is full and the path was not already queued.</returns>
    public bool TryEnqueue(string path, ScanPriority priority)
    {
        ArgumentException.ThrowIfNullOrEmpty(path);
        if ((uint)priority >= Levels)
        {
            throw new ArgumentOutOfRangeException(nameof(priority));
        }

        lock (_gate)
        {
            if (_queued.TryGetValue(path, out ScanPriority current))
            {
                if (priority >= current)
                {
                    return true;
                }

                // The old entry stays in its level and is skipped when dequeued (lazy removal).
                _queued[path] = priority;
            }
            else
            {
                if (_queued.Count >= _capacity)
                {
                    return false;
                }

                _queued.Add(path, priority);
            }

            _levels[(int)priority].Enqueue(path);
            if (_levels[0].Count + _levels[1].Count + _levels[2].Count > 2 * _capacity)
            {
                Compact();
            }
        }

        _signal.Release();
        return true;
    }

    /// <summary>Waits for and removes the highest-priority path.</summary>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <returns>Path and the priority it was dequeued at.</returns>
    public async Task<(string Path, ScanPriority Priority)> DequeueAsync(CancellationToken cancellationToken)
    {
        while (true)
        {
            if (TryDequeue(out string? path, out ScanPriority priority))
            {
                return (path, priority);
            }

            await _signal.WaitAsync(cancellationToken).ConfigureAwait(false);
        }
    }

    /// <summary>Removes the highest-priority path without waiting.</summary>
    /// <param name="path">Path.</param>
    /// <param name="priority">Priority it was queued at.</param>
    /// <returns>False when empty.</returns>
    public bool TryDequeue([System.Diagnostics.CodeAnalysis.NotNullWhen(true)] out string? path, out ScanPriority priority)
    {
        lock (_gate)
        {
            for (int level = 0; level < Levels; level++)
            {
                Queue<string> queue = _levels[level];
                while (queue.TryDequeue(out string? candidate))
                {
                    // Skip stale entries left behind by a priority upgrade.
                    if (_queued.TryGetValue(candidate, out ScanPriority queuedAt) && (int)queuedAt == level)
                    {
                        _queued.Remove(candidate);
                        path = candidate;
                        priority = queuedAt;
                        return true;
                    }
                }
            }
        }

        path = null;
        priority = default;
        return false;
    }

    /// <summary>Drops stale entries so the level queues stay bounded by the capacity.</summary>
    private void Compact()
    {
        for (int level = 0; level < Levels; level++)
        {
            var kept = new Queue<string>();
            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (string candidate in _levels[level])
            {
                if (_queued.TryGetValue(candidate, out ScanPriority queuedAt) && (int)queuedAt == level && seen.Add(candidate))
                {
                    kept.Enqueue(candidate);
                }
            }

            _levels[level] = kept;
        }
    }
}
