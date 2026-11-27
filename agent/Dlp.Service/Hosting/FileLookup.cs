// Dlp.Service / Hosting/FileLookup.cs
// Purpose: answers "dlpctl file <path>": opens the file with the scanner's safe-open rules, reads
// its cache key and reports whether the label cache holds an entry for that version of the file.
// Used for support and by tools/verify to observe one file instead of global counters.
// Security: read-only; the file content is never read and nothing is queued or changed. The path
// comes from an elevated administrator on the admin pipe and is never logged.

using System.Text.RegularExpressions;
using Dlp.Contracts.Admin;
using Dlp.Service.Cache;
using Dlp.Service.Scanning;

namespace Dlp.Service.Hosting;

/// <summary>Builds <see cref="FileResponse"/> messages.</summary>
public static partial class FileLookup
{
    /// <summary>Describes what the cache holds for <paramref name="path"/>.</summary>
    /// <param name="cache">Label cache.</param>
    /// <param name="path">Absolute local path.</param>
    /// <returns>Response.</returns>
    public static FileResponse Describe(LabelCache cache, string path)
    {
        ArgumentNullException.ThrowIfNull(cache);
        OpenStatus status = ScanFile.TryOpen(path ?? string.Empty, out ScanFile? file);
        var response = new FileResponse { OpenStatus = SnakeCase(status.ToString()), Entry = "none" };
        if (file is null)
        {
            return response;
        }

        using (file)
        {
            FileIdentity identity = file.Identity;
            CachedFile? cached = cache.TryGetByFileId(identity.VolumeSerial, identity.FileId);
            if (cached is null)
            {
                return response;
            }

            bool current = cached.Size == identity.Size && cached.LastWriteUtcTicks == identity.LastWriteUtcTicks
                && cached.Usn == identity.Usn;
            response.Entry = current ? "current" : "stale";
            response.Label = cached.Label.ToString();
            response.State = cached.State.ToString();
            response.FileType = cached.FileType.ToString();
            return response;
        }
    }

    private static string SnakeCase(string name) => UpperCaseBoundary().Replace(name, "_$1").ToLowerInvariant();

    [GeneratedRegex("(?<=[a-z])([A-Z])", RegexOptions.CultureInvariant)]
    private static partial Regex UpperCaseBoundary();
}
