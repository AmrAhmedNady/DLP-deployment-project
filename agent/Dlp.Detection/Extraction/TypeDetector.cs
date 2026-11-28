// Dlp.Detection / Extraction/TypeDetector.cs
// Purpose: file type detection from magic bytes (REV7.2 4.1 step 1). The extension is never trusted:
// a spreadsheet renamed to .jpg is scanned as a spreadsheet and the mismatch is reported.

using System.Buffers.Binary;
using System.IO.Compression;

namespace Dlp.Detection.Extraction;

/// <summary>Detects file types from content.</summary>
public static class TypeDetector
{
    private const int SniffLength = 8192;

    /// <summary>
    /// Detects the type of a seekable stream. The stream position is restored to 0.
    /// </summary>
    /// <param name="content">Seekable stream positioned anywhere.</param>
    /// <returns>The detected kind.</returns>
    public static FileKind Detect(Stream content)
    {
        ArgumentNullException.ThrowIfNull(content);
        if (!content.CanSeek)
        {
            throw new ArgumentException("Stream must be seekable.", nameof(content));
        }

        content.Position = 0;
        byte[] head = new byte[SniffLength];
        int read = content.ReadAtLeast(head, head.Length, throwOnEndOfStream: false);
        content.Position = 0;
        ReadOnlySpan<byte> h = head.AsSpan(0, read);

        if (read == 0)
        {
            return FileKind.Unknown;
        }

        if (h.StartsWith("%PDF-"u8))
        {
            return FileKind.Pdf;
        }

        if (h.StartsWith("PK\x03\x04"u8))
        {
            FileKind kind = ClassifyZip(content);
            content.Position = 0;
            return kind;
        }

        if (h.StartsWith((ReadOnlySpan<byte>)[0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1]))
        {
            return FileKind.LegacyOle;
        }

        if (IsImage(h))
        {
            return FileKind.Image;
        }

        return LooksLikeText(h) ? FileKind.PlainText : FileKind.Binary;
    }

    /// <summary>
    /// Returns true when the extension contradicts the detected type (for example an XLSX
    /// named .jpg). Text-like and unknown types never produce a mismatch.
    /// </summary>
    /// <param name="kind">Detected kind.</param>
    /// <param name="fileName">Original file name, if known.</param>
    /// <returns>True on a contradiction.</returns>
    public static bool IsExtensionMismatch(FileKind kind, string? fileName)
    {
        if (string.IsNullOrEmpty(fileName))
        {
            return false;
        }

        string ext = Path.GetExtension(fileName).ToUpperInvariant();
        return kind switch
        {
            FileKind.Pdf => ext != ".PDF",
            FileKind.Docx => ext is not (".DOCX" or ".DOCM" or ".DOTX"),
            FileKind.Xlsx => ext is not (".XLSX" or ".XLSM" or ".XLTX"),
            FileKind.Pptx => ext is not (".PPTX" or ".PPTM" or ".POTX"),
            FileKind.Image => ext is not (".PNG" or ".JPG" or ".JPEG" or ".GIF" or ".BMP" or ".TIF" or ".TIFF"),
            FileKind.Zip => ext is not ".ZIP",
            _ => false,
        };
    }

    /// <summary>
    /// Distinguishes OOXML documents from plain ZIP archives by their well-known part names.
    /// Only the central directory is read; no entry is decompressed.
    /// </summary>
    /// <param name="content">Seekable ZIP stream.</param>
    /// <returns>Docx, Xlsx, Pptx or Zip.</returns>
    private static FileKind ClassifyZip(Stream content)
    {
        try
        {
            using var zip = new ZipArchive(content, ZipArchiveMode.Read, leaveOpen: true);
            foreach (ZipArchiveEntry entry in zip.Entries)
            {
                switch (entry.FullName)
                {
                    case "word/document.xml":
                        return FileKind.Docx;
                    case "xl/workbook.xml":
                        return FileKind.Xlsx;
                    case "ppt/presentation.xml":
                        return FileKind.Pptx;
                }
            }

            return FileKind.Zip;
        }
        catch (InvalidDataException)
        {
            return FileKind.Binary;
        }
    }

    /// <summary>Matches common raster image signatures.</summary>
    /// <param name="h">Leading bytes.</param>
    /// <returns>True for PNG, JPEG, GIF, BMP or TIFF.</returns>
    private static bool IsImage(ReadOnlySpan<byte> h) =>
        h.StartsWith((ReadOnlySpan<byte>)[0x89, 0x50, 0x4E, 0x47])
        || h.StartsWith((ReadOnlySpan<byte>)[0xFF, 0xD8, 0xFF])
        || h.StartsWith("GIF8"u8)
        || IsBitmap(h)
        || h.StartsWith((ReadOnlySpan<byte>)[0x49, 0x49, 0x2A, 0x00])
        || h.StartsWith((ReadOnlySpan<byte>)[0x4D, 0x4D, 0x00, 0x2A]);

    /// <summary>
    /// BMP needs more than its two-letter "BM" signature, otherwise any text starting with "BM"
    /// would skip text scanning as an image: reserved bytes 6-9 are zero, the pixel offset lies
    /// after the headers and the DIB header has one of the defined sizes.
    /// </summary>
    /// <param name="h">Leading bytes.</param>
    /// <returns>True for a plausible BMP header.</returns>
    private static bool IsBitmap(ReadOnlySpan<byte> h)
    {
        if (h.Length < 18 || !h.StartsWith("BM"u8) || BinaryPrimitives.ReadUInt32LittleEndian(h[6..]) != 0)
        {
            return false;
        }

        uint dibSize = BinaryPrimitives.ReadUInt32LittleEndian(h[14..]);
        uint pixelOffset = BinaryPrimitives.ReadUInt32LittleEndian(h[10..]);
        return dibSize is 12 or 40 or 52 or 56 or 64 or 108 or 124 && pixelOffset >= 14 + dibSize;
    }

    /// <summary>
    /// Heuristic text test: UTF-16 BOM, or no NUL bytes and few control characters.
    /// </summary>
    /// <param name="h">Leading bytes.</param>
    /// <returns>True if the content is probably text.</returns>
    private static bool LooksLikeText(ReadOnlySpan<byte> h)
    {
        if (h.StartsWith((ReadOnlySpan<byte>)[0xFF, 0xFE]) || h.StartsWith((ReadOnlySpan<byte>)[0xFE, 0xFF]))
        {
            return true;
        }

        int control = 0;
        foreach (byte b in h)
        {
            if (b == 0)
            {
                return false;
            }

            if (b < 0x09 || (b > 0x0D && b < 0x20))
            {
                control++;
            }
        }

        return control * 100 / h.Length < 5;
    }
}
