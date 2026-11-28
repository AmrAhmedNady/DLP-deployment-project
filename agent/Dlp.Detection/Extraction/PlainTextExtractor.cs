// Dlp.Detection / Extraction/PlainTextExtractor.cs
// Purpose: streams text files (TXT, CSV, source code, configuration) to the analyser in bounded
// chunks. Encoding: BOM if present, otherwise strict UTF-8, falling back to Windows-1256 (the
// common legacy Arabic code page in Egypt) when the content is not valid UTF-8.
// Security: memory use is bounded by the chunk size, independent of line length.

using System.Text;

namespace Dlp.Detection.Extraction;

/// <summary>Extracts text from plain-text files.</summary>
internal static class PlainTextExtractor
{
    private const int ChunkChars = 32 * 1024;
    private const int ProbeBytes = 64 * 1024;

    /// <summary>Registers legacy code pages once per process (needed for Windows-1256).</summary>
    static PlainTextExtractor() => Encoding.RegisterProvider(CodePagesEncodingProvider.Instance);

    /// <summary>
    /// Reads <paramref name="content"/> and emits chunks cut at line boundaries where possible.
    /// </summary>
    /// <param name="content">Seekable stream positioned at 0.</param>
    /// <param name="context">Extraction context.</param>
    public static void Extract(Stream content, ExtractionContext context)
    {
        Encoding encoding = DetectEncoding(content);
        content.Position = 0;
        using var reader = new StreamReader(content, encoding, detectEncodingFromByteOrderMarks: true,
            bufferSize: 16 * 1024, leaveOpen: true);

        char[] buffer = new char[ChunkChars];
        var carry = new StringBuilder();
        int read;
        while ((read = reader.ReadBlock(buffer, 0, buffer.Length)) > 0 && !context.Analyzer.BudgetExceeded)
        {
            carry.Append(buffer, 0, read);
            string block = carry.ToString();
            int cut = block.LastIndexOf('\n');
            if (cut < 0 || read < buffer.Length)
            {
                context.Emit(block);
                carry.Clear();
                continue;
            }

            context.Emit(block[..(cut + 1)]);
            carry.Clear().Append(block, cut + 1, block.Length - cut - 1);
        }

        if (carry.Length > 0)
        {
            context.Emit(carry.ToString());
        }

        if (context.Analyzer.BudgetExceeded)
        {
            context.AddReason(ReasonCodes.CharacterBudgetExceeded);
        }
    }

    /// <summary>
    /// Chooses the decoding: UTF-16/UTF-8 BOM, else strict UTF-8 validation of the first
    /// 64 KB, else Windows-1256.
    /// </summary>
    /// <param name="content">Seekable stream.</param>
    /// <returns>The encoding to use.</returns>
    internal static Encoding DetectEncoding(Stream content)
    {
        content.Position = 0;
        byte[] probe = new byte[ProbeBytes];
        int n = content.ReadAtLeast(probe, probe.Length, throwOnEndOfStream: false);
        ReadOnlySpan<byte> p = probe.AsSpan(0, n);

        if (p.StartsWith((ReadOnlySpan<byte>)[0xFF, 0xFE]))
        {
            return Encoding.Unicode;
        }

        if (p.StartsWith((ReadOnlySpan<byte>)[0xFE, 0xFF]))
        {
            return Encoding.BigEndianUnicode;
        }

        // Trim a multi-byte sequence the probe may have cut off. When the whole file fit in the
        // probe nothing was cut, and a trailing lead byte means the file is not UTF-8.
        int end = n;
        if (n == ProbeBytes)
        {
            while (end > 0 && end > n - 3 && (p[end - 1] & 0xC0) == 0x80)
            {
                end--;
            }

            if (end > 0 && p[end - 1] >= 0xC0)
            {
                end--;
            }
        }

        return System.Text.Unicode.Utf8.IsValid(p[..end])
            ? new UTF8Encoding(encoderShouldEmitUTF8Identifier: false)
            : Encoding.GetEncoding(1256);
    }
}
