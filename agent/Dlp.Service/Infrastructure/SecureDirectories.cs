// Dlp.Service / Infrastructure/SecureDirectories.cs
// Purpose: creates the data directories and applies their ACLs (REV7.2 4.3, 4.6; IMPL 2.1.4):
// data under %ProgramData%\Dlp is SYSTEM-only with inheritance from the parent removed. The
// policy inbox additionally grants Administrators modify rights so a signed bundle can be dropped
// in during development; its content is always signature-verified.
// Security: ACLs are applied only when the process runs as LocalSystem. A developer running the
// service in a console would otherwise lock themselves out; this case is logged as a warning.

using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;
using Microsoft.Extensions.Logging;

namespace Dlp.Service.Infrastructure;

/// <summary>Creates and secures the agent's data directories.</summary>
[SupportedOSPlatform("windows")]
public static partial class SecureDirectories
{
    /// <summary>True when the current process runs as LocalSystem.</summary>
    public static bool IsLocalSystem
    {
        get
        {
            using WindowsIdentity identity = WindowsIdentity.GetCurrent();
            return identity.IsSystem;
        }
    }

    /// <summary>
    /// Creates every data directory and, when running as SYSTEM, applies the protected ACLs.
    /// </summary>
    /// <param name="paths">Agent paths.</param>
    /// <param name="logger">Logger for the development-mode warning.</param>
    public static void Prepare(AgentPaths paths, ILogger logger)
    {
        ArgumentNullException.ThrowIfNull(paths);
        ArgumentNullException.ThrowIfNull(logger);

        string[] systemOnly =
        [
            paths.DataRoot, paths.PersistedTrustDirectory, paths.PolicyDirectory,
            paths.KeysDirectory, paths.LogsDirectory,
        ];
        foreach (string directory in systemOnly)
        {
            Directory.CreateDirectory(directory);
        }

        Directory.CreateDirectory(paths.PolicyInboxDirectory);

        if (!IsLocalSystem)
        {
            LogNotSystem(logger, paths.DataRoot);
            return;
        }

        foreach (string directory in systemOnly)
        {
            ApplyAcl(directory, adminsCanModify: false);
        }

        ApplyAcl(paths.PolicyInboxDirectory, adminsCanModify: true);
    }

    /// <summary>
    /// Replaces the directory ACL with a protected one: SYSTEM full control, optionally
    /// Administrators modify; nothing inherited from %ProgramData%.
    /// </summary>
    /// <param name="directory">Directory to secure.</param>
    /// <param name="adminsCanModify">Grant BUILTIN\Administrators modify rights.</param>
    private static void ApplyAcl(string directory, bool adminsCanModify)
    {
        var security = new DirectorySecurity();
        security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        security.SetOwner(new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null));
        const InheritanceFlags Inherit = InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit;

        security.AddAccessRule(new FileSystemAccessRule(
            new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null),
            FileSystemRights.FullControl, Inherit, PropagationFlags.None, AccessControlType.Allow));

        if (adminsCanModify)
        {
            security.AddAccessRule(new FileSystemAccessRule(
                new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null),
                FileSystemRights.Modify, Inherit, PropagationFlags.None, AccessControlType.Allow));
        }

        new DirectoryInfo(directory).SetAccessControl(security);
    }

    [LoggerMessage(EventId = EventIds.NotRunningAsSystem, Level = LogLevel.Warning,
        Message = "Not running as LocalSystem: data directory ACLs were not applied to {DataRoot} (development mode only).")]
    private static partial void LogNotSystem(ILogger logger, string dataRoot);
}
