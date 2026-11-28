// Dlp.Service / Infrastructure/SecureDirectories.cs
// Purpose: creates the data directories and applies their ACLs (REV7.2 4.3, 4.6; IMPL 2.1.4):
// data under %ProgramData%\Dlp is SYSTEM-only with inheritance from the parent removed. The
// policy inbox additionally grants Administrators modify rights so a signed bundle can be dropped
// in during development; its content is always signature-verified.
// Called from Program.cs before the host is built, because constructing the hosted services
// resolves LabelCache and ColumnProtector, which create files under these directories. Creating
// key material before the ACL exists would expose it through the inherited %ProgramData% ACL.
// Security: ACLs are applied only when the process runs as LocalSystem. A developer running the
// service in a console would otherwise lock themselves out; AgentStartup logs that case.

using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;

namespace Dlp.Service.Infrastructure;

/// <summary>Outcome of <see cref="SecureDirectories.Prepare"/>, reported by AgentStartup.</summary>
/// <param name="AclsApplied">False when not running as LocalSystem (development console runs).</param>
public sealed record DataDirectoryStatus(bool AclsApplied);

/// <summary>Creates and secures the agent's data directories.</summary>
[SupportedOSPlatform("windows")]
public static class SecureDirectories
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
    /// Creates every data directory and, when running as SYSTEM, applies the protected ACLs
    /// before any file is written into them.
    /// </summary>
    /// <param name="paths">Agent paths.</param>
    /// <returns>Whether ACLs were applied.</returns>
    public static DataDirectoryStatus Prepare(AgentPaths paths)
    {
        ArgumentNullException.ThrowIfNull(paths);

        string[] systemOnly =
        [
            paths.DataRoot, paths.PersistedTrustDirectory, paths.PolicyDirectory,
            paths.KeysDirectory, paths.LogsDirectory,
        ];
        bool system = IsLocalSystem;

        // The root is secured first so that subdirectories are created under a protected ACL.
        foreach (string directory in systemOnly)
        {
            CreateRealDirectory(directory);
            if (system)
            {
                ApplyAcl(directory, adminsCanModify: false);
            }
        }

        CreateRealDirectory(paths.PolicyInboxDirectory);
        if (system)
        {
            ApplyAcl(paths.PolicyInboxDirectory, adminsCanModify: true);
        }

        return new DataDirectoryStatus(system);
    }

    /// <summary>
    /// Creates <paramref name="directory"/> and refuses it if it is a junction or symbolic link.
    /// Standard users can create folders under %ProgramData%; a planted link would otherwise make
    /// SYSTEM re-ACL, and later write key material into, a directory of the attacker's choosing.
    /// </summary>
    /// <param name="directory">Directory path.</param>
    /// <exception cref="IOException">If the directory is a reparse point.</exception>
    internal static void CreateRealDirectory(string directory)
    {
        DirectoryInfo info = Directory.CreateDirectory(directory);
        info.Refresh();
        if (info.Attributes.HasFlag(FileAttributes.ReparsePoint))
        {
            throw new IOException("A data directory is a junction or symbolic link; refusing to use it.");
        }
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
}
