// Dlp.Detection / Extraction/ZipGuard.cs
// Purpose: pre-flight checks on ZIP containers (plain archives and OOXML documents) before any
// entry is decompressed: entry count, declared total size and per-entry compression ratio. This
// rejects obvious zip bombs cheaply; BoundedReadStream catches archives whose headers lie, and the
// worker's JobObject memory cap is the last line of defence.

using System.IO.Compression;

namespace Dlp.Detection.Extraction;

/// <summary>Validates ZIP central-directory metadata against the configured limits.</summary>
internal static class ZipGuard
{
    /// <summary>Maximum number of entries accepted in one container.</summary>
    public const int MaxEntries = 10_000;

    /// <summary>
    /// Returns true if the archive is within limits. The stream position is restored to 0.
    /// </summary>
    /// <param name="content">Seekable ZIP stream.</param>
    /// <param name="options">Limits.</param>
    /// <returns>True when entry count, declared size and ratios are acceptable.</returns>
    public static bool IsWithinLimits(Stream content, DetectionOptions options)
    {
        content.Position = 0;
        try
        {
            using var zip = new ZipArchive(content, ZipArchiveMode.Read, leaveOpen: true);
            if (zip.Entries.Count > MaxEntries)
            {
                return false;
            }

            long total = 0;
            foreach (ZipArchiveEntry entry in zip.Entries)
            {
                total += entry.Length;
                if (total > options.MaxDecompressedBytes)
                {
                    return false;
                }

                if (entry.CompressedLength > 0 && entry.Length / entry.CompressedLength > options.MaxCompressionRatio)
                {
                    return false;
                }
            }

            return true;
        }
        finally
        {
            content.Position = 0;
        }
    }
}
