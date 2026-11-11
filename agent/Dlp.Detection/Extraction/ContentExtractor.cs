// Dlp.Detection / Extraction/ContentExtractor.cs
// Purpose: dispatches a stream to the right extractor by detected type, and extracts ZIP archives
// with nesting depth 1 (REV7.2 4.1): documents inside a ZIP are scanned, archives inside a ZIP are
// not. Encrypted entries and password-protected Office documents (CFB-wrapped) mark the file
// Encrypted-archive.
// Security: ZipGuard pre-checks every container; each entry is copied through BoundedReadStream so
// the real decompressed size is enforced even when headers lie.

using System.IO.Compression;

namespace Dlp.Detection.Extraction;

/// <summary>Routes content to type-specific extractors.</summary>
internal static class ContentExtractor
{
    /// <summary>
    /// Extracts text from <paramref name="content"/> according to <paramref name="kind"/>.
    /// </summary>
    /// <param name="content">Seekable stream positioned at 0.</param>
    /// <param name="kind">Detected kind.</param>
    /// <param name="context">Extraction context.</param>
    /// <param name="depth">Archive nesting depth (0 for the top-level file).</param>
    public static void Extract(Stream content, FileKind kind, ExtractionContext context, int depth)
    {
        switch (kind)
        {
            case FileKind.PlainText:
                PlainTextExtractor.Extract(content, context);
                break;
            case FileKind.Pdf:
                PdfExtractor.Extract(content, context);
                break;
            case FileKind.Docx or FileKind.Xlsx or FileKind.Pptx:
                if (!ZipGuard.IsWithinLimits(content, context.Options, context.RemainingDecompressedBytes, out long declared))
                {
                    context.AddReason(ReasonCodes.ArchiveLimit);
                    context.MarkState(ScanState.Pending);
                    return;
                }

                // The SDK decompresses the parts itself, so the declared size is charged up front.
                context.RemainingDecompressedBytes -= declared;

                if (kind == FileKind.Docx)
                {
                    OpenXmlExtractor.ExtractWord(content, context);
                }
                else if (kind == FileKind.Xlsx)
                {
                    OpenXmlExtractor.ExtractExcel(content, context);
                }
                else
                {
                    OpenXmlExtractor.ExtractPowerPoint(content, context);
                }

                break;
            case FileKind.Zip:
                if (depth >= 1)
                {
                    context.AddReason(ReasonCodes.NestedArchiveSkipped);
                    return;
                }

                ExtractZip(content, context, depth);
                break;
            case FileKind.Image:
                context.MarkState(ScanState.UnscannedImage);
                context.AddReason(ReasonCodes.ImageOnly);
                break;
            case FileKind.LegacyOle when CfbInspector.IsEncryptedOfficeDocument(content):
                context.MarkState(ScanState.EncryptedArchive);
                context.AddReason(ReasonCodes.Encrypted);
                break;
            case FileKind.LegacyOle or FileKind.Binary:
                context.AddReason(ReasonCodes.Unsupported);
                break;
            default:
                break;
        }
    }

    /// <summary>
    /// Scans every entry of a ZIP archive within the decompression budget.
    /// </summary>
    /// <param name="content">Seekable ZIP stream.</param>
    /// <param name="context">Extraction context.</param>
    /// <param name="depth">Current depth (0).</param>
    private static void ExtractZip(Stream content, ExtractionContext context, int depth)
    {
        // Entries are charged by their real size in CopyBounded, so the declared total is not deducted here.
        if (!ZipGuard.IsWithinLimits(content, context.Options, context.RemainingDecompressedBytes, out _))
        {
            context.AddReason(ReasonCodes.ArchiveLimit);
            context.MarkState(ScanState.Pending);
            return;
        }

        using var zip = new ZipArchive(content, ZipArchiveMode.Read, leaveOpen: true);
        foreach (ZipArchiveEntry entry in zip.Entries)
        {
            if (entry.FullName.EndsWith('/') || context.Analyzer.BudgetExceeded)
            {
                continue;
            }

            if (entry.IsEncrypted)
            {
                context.MarkState(ScanState.EncryptedArchive);
                context.AddReason(ReasonCodes.Encrypted);
                continue;
            }

            using MemoryStream? buffered = CopyBounded(entry, context);
            if (buffered is null)
            {
                return;
            }

            FileKind kind = TypeDetector.Detect(buffered);
            Extract(buffered, kind, context, depth + 1);
        }
    }

    /// <summary>
    /// Decompresses one entry into memory, charging the bytes to the per-file budget.
    /// Returns null (and records a reason) when the budget is exhausted.
    /// </summary>
    /// <param name="entry">Archive entry.</param>
    /// <param name="context">Extraction context.</param>
    /// <returns>Seekable buffer, or null when the limit was hit.</returns>
    private static MemoryStream? CopyBounded(ZipArchiveEntry entry, ExtractionContext context)
    {
        var buffer = new MemoryStream();
        try
        {
            using Stream raw = entry.Open();
            using var bounded = new BoundedReadStream(raw, context.RemainingDecompressedBytes);
            bounded.CopyTo(buffer);
            context.RemainingDecompressedBytes -= bounded.BytesRead;
            buffer.Position = 0;
            return buffer;
        }
        catch (ExtractionLimitException)
        {
            buffer.Dispose();
            context.AddReason(ReasonCodes.ArchiveLimit);
            context.MarkState(ScanState.Pending);
            return null;
        }
    }
}
