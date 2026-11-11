// Dlp.Service / Hosting/AgentState.cs
// Purpose: process-wide readiness flag and start time. Background services wait for Ready so that
// nothing runs before trust, cache and policy have been loaded and verified.

namespace Dlp.Service.Hosting;

/// <summary>Shared runtime state of the service.</summary>
public sealed class AgentState
{
    private readonly TaskCompletionSource _ready = new(TaskCreationOptions.RunContinuationsAsynchronously);

    /// <summary>Creates the state.</summary>
    /// <param name="time">Clock used for the start time.</param>
    public AgentState(TimeProvider time)
    {
        ArgumentNullException.ThrowIfNull(time);
        StartedAt = time.GetUtcNow();
    }

    /// <summary>Time the service process started.</summary>
    public DateTimeOffset StartedAt { get; }

    /// <summary>Completes when startup finished successfully.</summary>
    public Task Ready => _ready.Task;

    /// <summary>Marks startup as complete.</summary>
    public void MarkReady() => _ready.TrySetResult();
}
