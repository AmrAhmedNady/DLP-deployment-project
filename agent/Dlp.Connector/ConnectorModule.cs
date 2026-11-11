// Dlp.Connector / ConnectorModule.cs
// Purpose: Chrome Content Analysis connector module (IMPL-DLP-01 2.1.1/2.1.2; owner member C; build
// step A8). PLACEHOLDER: the C# port of the Chromium Content Analysis SDK agent is written only
// after Spike 1 records the pipe name, message framing, connection model and print-handle semantics.
// Expected from the Chromium source (to be confirmed by Spike 1): local_system_agent listens on
// \\.\pipe\ProtectedPrefix\Administrators\path_system, one protobuf message per pipe message.
// Security requirements already fixed by the architecture: accept only clients whose executable is
// Authenticode-signed by Google; answer Monitor-mode requests immediately; Pending files get a
// synchronous scan capped at 30 seconds in Warn/Enforce; sanctioned destinations are evaluated by
// the agent (allow and audit), never excluded in Chrome policy.

namespace Dlp.Connector;

/// <summary>Marker for the connector module; implementation arrives in build step A8.</summary>
public static class ConnectorModule
{
    /// <summary>True once the connector is implemented. The service does not start it while false.</summary>
    public const bool IsImplemented = false;
}
