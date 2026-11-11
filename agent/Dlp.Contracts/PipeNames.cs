// Dlp.Contracts / PipeNames.cs
// Purpose: single definition of the agent's local named-pipe names so the service, helper and
// dlpctl cannot drift apart. The Chrome connector pipe name is deliberately absent: it is fixed
// by Chrome (expected \\.\pipe\ProtectedPrefix\Administrators\path_system for
// local_system_agent) and will be recorded by Spike 1 before Dlp.Connector (A8) is written.

namespace Dlp.Contracts;

/// <summary>Named-pipe names used by the agent.</summary>
public static class PipeNames
{
    /// <summary>
    /// Administrator diagnostics pipe used by dlpctl. Created under ProtectedPrefix\Administrators
    /// so that only an elevated administrator or SYSTEM process can create a server with this
    /// name, which prevents a standard user from squatting the name and impersonating the service.
    /// </summary>
    public const string Admin = @"ProtectedPrefix\Administrators\Dlp.Admin";

    /// <summary>Service-to-helper pipe (IMPL A.2), also protected against name squatting.</summary>
    public const string Helper = @"ProtectedPrefix\Administrators\Dlp.Helper";
}
