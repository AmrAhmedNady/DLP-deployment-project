// Dlp.Service / Monitoring/ScanScope.cs
// Purpose: the directories the initial scan walks on fixed volumes (REV7.2 4.3: "user profiles and
// configured shared folders"): the profiles directory (C:\Users), any domain or Entra ID profile
// stored elsewhere, and the local folders listed in Dlp:SharedFolders. Windows, Program Files and
// the agent's own directories stay excluded by ScanExclusions during the walk. Change-journal
// monitoring is not limited by this scope.
// Security: read from HKLM (admin-writable only) and the service configuration; UNC and relative
// entries are ignored, so the scope cannot be pointed at a network share. Nothing here is logged
// with its path.

using Dlp.Service.Infrastructure;
using Microsoft.Extensions.Logging;
using Microsoft.Win32;

namespace Dlp.Service.Monitoring;

/// <summary>Directories covered by the initial scan of fixed volumes.</summary>
public interface IScanScope
{
    /// <summary>Current scope directories (absolute, local; may not exist).</summary>
    /// <returns>Directories.</returns>
    IReadOnlyList<string> Roots();
}

/// <summary>User profiles from the registry plus configured shared folders.</summary>
public sealed partial class SystemScanScope : IScanScope
{
    private const string ProfileListKey = @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList";

    /// <summary>Local accounts and AD domain users (S-1-5-21-), Entra ID users (S-1-12-1-).</summary>
    private static readonly string[] UserSidPrefixes = ["S-1-5-21-", "S-1-12-1-"];

    private readonly string[] _sharedFolders;

    /// <summary>Creates the scope.</summary>
    /// <param name="sharedFolders">Configured shared folders (Dlp:SharedFolders).</param>
    /// <param name="logger">Logger.</param>
    public SystemScanScope(IEnumerable<string> sharedFolders, ILogger<SystemScanScope> logger)
    {
        ArgumentNullException.ThrowIfNull(sharedFolders);
        ArgumentNullException.ThrowIfNull(logger);
        List<string> accepted = [];
        int ignored = 0;
        foreach (string folder in sharedFolders.Where(f => !string.IsNullOrWhiteSpace(f)))
        {
            if (TryNormalizeLocal(folder, out string? normalized))
            {
                accepted.Add(normalized);
            }
            else
            {
                ignored++;
            }
        }

        if (ignored > 0)
        {
            LogFoldersIgnored(logger, ignored);
        }

        _sharedFolders = [.. accepted];
    }

    /// <inheritdoc />
    /// <remarks>Read on every walk, so profiles created later are covered by the next rescan.</remarks>
    public IReadOnlyList<string> Roots()
    {
        List<string> roots = [.. Profiles(), .. _sharedFolders];
        return [.. roots.Distinct(StringComparer.OrdinalIgnoreCase)];
    }

    /// <summary>Accepts only fully qualified local paths (no UNC, no device paths).</summary>
    /// <param name="path">Configured path.</param>
    /// <param name="normalized">Full path without a trailing separator.</param>
    /// <returns>True when accepted.</returns>
    internal static bool TryNormalizeLocal(string path, [System.Diagnostics.CodeAnalysis.NotNullWhen(true)] out string? normalized)
    {
        normalized = null;
        string trimmed = path.Trim();
        if (trimmed.Length < 3 || !char.IsAsciiLetter(trimmed[0]) || trimmed[1] != ':' || !Path.IsPathFullyQualified(trimmed))
        {
            return false;
        }

        try
        {
            string full = Path.GetFullPath(trimmed);
            normalized = full.Length > 3 ? Path.TrimEndingDirectorySeparator(full) : full;
            return true;
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
        {
            return false;
        }
    }

    private static List<string> Profiles()
    {
        List<string> profiles = [];
        using RegistryKey? list = Registry.LocalMachine.OpenSubKey(ProfileListKey);
        if (list is null)
        {
            return profiles;
        }

        if (list.GetValue("ProfilesDirectory") is string directory
            && TryNormalizeLocal(Environment.ExpandEnvironmentVariables(directory), out string? profilesDirectory))
        {
            profiles.Add(profilesDirectory);
        }

        foreach (string sid in list.GetSubKeyNames()
            .Where(name => UserSidPrefixes.Any(prefix => name.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))))
        {
            using RegistryKey? profile = list.OpenSubKey(sid);
            if (profile?.GetValue("ProfileImagePath") is string image
                && TryNormalizeLocal(Environment.ExpandEnvironmentVariables(image), out string? path))
            {
                profiles.Add(path);
            }
        }

        return profiles;
    }

    [LoggerMessage(EventId = EventIds.InitialScanFolderIgnored, Level = LogLevel.Warning,
        Message = "{Count} configured shared folder(s) ignored: only absolute local drive paths are scanned")]
    private static partial void LogFoldersIgnored(ILogger logger, int count);
}
