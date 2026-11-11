// Dlp.Service / Monitoring/ChangeDebouncer.cs
// Purpose: coalesces bursts of change events per file (IMPL A5: 2 s debounce). An editor saving
// a document produces many journal records (create temp, write, rename, close); the file is
// queued once, after it has been quiet for the window.
// Security: bounded; when full, Touch reports overflow and the caller falls back to a rescan
// rather than growing without limit during a mass change (for example ransomware or an unzip).

namespace Dlp.Service.Monitoring;

/// <summary>Per-key quiet-period debouncer.</summary>
/// <typeparam name="T">Payload kept for each key.</typeparam>
public sealed class ChangeDebouncer<T>
{
    private readonly Dictionary<string, (T Payload, DateTimeOffset Due)> _pending = new(StringComparer.Ordinal);
    private readonly TimeProvider _time;
    private readonly TimeSpan _window;
    private readonly int _capacity;

    /// <summary>Creates a debouncer.</summary>
    /// <param name="time">Clock.</param>
    /// <param name="window">Quiet period.</param>
    /// <param name="capacity">Maximum pending keys.</param>
    public ChangeDebouncer(TimeProvider time, TimeSpan window, int capacity)
    {
        ArgumentNullException.ThrowIfNull(time);
        ArgumentOutOfRangeException.ThrowIfLessThan(capacity, 1);
        _time = time;
        _window = window;
        _capacity = capacity;
    }

    /// <summary>Number of pending keys.</summary>
    public int Count => _pending.Count;

    /// <summary>Records a change; the key becomes due one window after its last change.</summary>
    /// <param name="key">Key (volume and file ID).</param>
    /// <param name="payload">Payload.</param>
    /// <returns>False when the debouncer is full and the key was not already pending.</returns>
    public bool Touch(string key, T payload)
    {
        if (!_pending.ContainsKey(key) && _pending.Count >= _capacity)
        {
            return false;
        }

        _pending[key] = (payload, _time.GetUtcNow() + _window);
        return true;
    }

    /// <summary>Forgets a key (the file was deleted).</summary>
    /// <param name="key">Key.</param>
    public void Remove(string key) => _pending.Remove(key);

    /// <summary>Removes and returns every payload whose quiet period has elapsed.</summary>
    /// <returns>Due payloads.</returns>
    public List<T> TakeDue()
    {
        DateTimeOffset now = _time.GetUtcNow();
        var due = new List<T>();
        foreach ((string key, (T payload, DateTimeOffset at)) in _pending)
        {
            if (at <= now)
            {
                due.Add(payload);
                _pending.Remove(key);
            }
        }

        return due;
    }

    /// <summary>Removes and returns everything (service stopping).</summary>
    /// <returns>All payloads.</returns>
    public List<T> TakeAll()
    {
        List<T> all = [.. _pending.Values.Select(v => v.Payload)];
        _pending.Clear();
        return all;
    }
}
