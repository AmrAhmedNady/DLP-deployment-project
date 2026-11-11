// Dlp.Service / Monitoring/ScanExclusions.cs
// Purpose: paths the file monitor and the initial scan never queue (IMPL A5): the operating system
// and installed programs, the agent's own binaries and data (scanning cache.db or the logs would
// feed the agent's own writes back into the queue), recycle bins, volume metadata, and Office
// owner/lock files ("~$name.docx"), which are rewritten constantly and hold no document content.

using Dlp.Service.Infrastructure;

namespace Dlp.Service.Monitoring;

/// <summary>Exclusion rules for queued paths.</summary>
public sealed class ScanExclusions
{
    private static readonly string[] ExcludedSegments = [@"\$Recycle.Bin\", @"\System Volume Information\", @"\$Extend\"];

    private readonly string[] _prefixes;

    /// <summary>Creates the default exclusions for this machine and installation.</summary>
    /// <param name="paths">Agent paths.</param>
    public ScanExclusions(AgentPaths paths)
        : this(DefaultPrefixes(paths))
    {
    }

    /// <summary>Creates exclusions from explicit directory prefixes (tests).</summary>
    /// <param name="prefixes">Excluded directories.</param>
    public ScanExclusions(IEnumerable<string> prefixes)
    {
        ArgumentNullException.ThrowIfNull(prefixes);
        _prefixes = [.. prefixes
            .Where(p => !string.IsNullOrWhiteSpace(p))
            .Select(p => Path.TrimEndingDirectorySeparator(Path.GetFullPath(p)) + Path.DirectorySeparatorChar)
            .Distinct(StringComparer.OrdinalIgnoreCase)];
    }

    /// <summary>True when <paramref name="path"/> must not be scanned.</summary>
    /// <param name="path">Absolute path.</param>
    /// <returns>True when excluded.</returns>
    public bool IsExcluded(string path)
    {
        ArgumentException.ThrowIfNullOrEmpty(path);
        if (Path.GetFileName(path.AsSpan()).StartsWith("~$", StringComparison.Ordinal))
        {
            return true;
        }

        foreach (string segment in ExcludedSegments)
        {
            if (path.Contains(segment, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        foreach (string prefix in _prefixes)
        {
            if (path.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    /// <summary>True when a whole directory can be skipped by the initial scan.</summary>
    /// <param name="directory">Absolute directory path.</param>
    /// <returns>True when excluded.</returns>
    public bool IsExcludedDirectory(string directory) =>
        IsExcluded(Path.TrimEndingDirectorySeparator(directory) + Path.DirectorySeparatorChar + "_");

    private static IEnumerable<string> DefaultPrefixes(AgentPaths paths)
    {
        yield return Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        yield return Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
        yield return Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86);
        yield return paths.DataRoot;
        yield return paths.BinaryRoot;
    }
}
