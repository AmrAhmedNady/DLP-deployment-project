// Dlp.Detection.Tests / RemediationTests.cs
// Purpose: regression tests for defects found in the A1 review: canary hits must be Secret whatever
// the bundle thresholds say, password-protected Office documents (CFB "EncryptedPackage") must be
// Encrypted-archive, hostile compound files must not hang or crash, and an OOXML document nested in
// a ZIP must be checked against the budget left for the whole file.

using System.Buffers.Binary;
using System.IO.Compression;
using System.Text;
using Dlp.Detection.Extraction;
using DocumentFormat.OpenXml.Packaging;
using W = DocumentFormat.OpenXml.Wordprocessing;

namespace Dlp.Detection.Tests;

public class RemediationTests
{
    private const uint EndOfChain = 0xFFFFFFFE;
    private const uint FreeSector = 0xFFFFFFFF;
    private const uint FatSector = 0xFFFFFFFD;

    private static readonly DetectionOptions Options = new() { Today = new DateOnly(2026, 11, 11) };

    /// <summary>A canary forces Secret even when the bundle has no canary threshold at all.</summary>
    [Fact]
    public void Canary_IsSecret_WithoutCanaryThreshold()
    {
        var noThresholds = new LabelThresholds(new Dictionary<Label, IReadOnlyDictionary<string, int>>());
        var counts = new Dictionary<string, int> { [DetectorNames.Canary] = 1 };
        Assert.Equal(Label.Secret, LabelResolver.Resolve(counts, noThresholds));
    }

    /// <summary>A canary threshold of zero (disabled) cannot downgrade a canary hit.</summary>
    [Fact]
    public void Canary_IsSecret_WhenThresholdDisabled()
    {
        var disabled = new LabelThresholds(new Dictionary<Label, IReadOnlyDictionary<string, int>>
        {
            [Label.Secret] = new Dictionary<string, int> { [DetectorNames.Canary] = 0 },
        });
        var counts = new Dictionary<string, int> { [DetectorNames.Canary] = 3 };
        Assert.Equal(Label.Secret, LabelResolver.Resolve(counts, disabled));
    }

    /// <summary>An encrypted Office document is reported as Encrypted-archive, not Internal.</summary>
    [Fact]
    public void EncryptedOfficeDocument_IsEncryptedArchive()
    {
        using var cfb = new MemoryStream(BuildCompoundFile("EncryptedPackage", directoryNext: EndOfChain));
        FindingRecord record = DetectionPipeline.Analyze(cfb, "salaries.xlsx", Options, LabelThresholds.Default);
        Assert.Equal(FileKind.LegacyOle, record.FileType);
        Assert.Equal(ScanState.EncryptedArchive, record.State);
        Assert.Contains(ReasonCodes.Encrypted, record.Reasons);
    }

    /// <summary>A legacy compound file without an encrypted package stays an unsupported format.</summary>
    [Fact]
    public void LegacyCompoundFile_IsUnsupported()
    {
        using var cfb = new MemoryStream(BuildCompoundFile("WordDocument", directoryNext: EndOfChain));
        FindingRecord record = DetectionPipeline.Analyze(cfb, "old.doc", Options, LabelThresholds.Default);
        Assert.Equal(ScanState.Scanned, record.State);
        Assert.Contains(ReasonCodes.Unsupported, record.Reasons);
    }

    /// <summary>A directory chain that loops onto itself terminates.</summary>
    [Fact]
    public void CompoundFile_WithFatCycle_Terminates()
    {
        using var cfb = new MemoryStream(BuildCompoundFile("WordDocument", directoryNext: 1));
        Assert.False(CfbInspector.IsEncryptedOfficeDocument(cfb));
        Assert.Equal(0, cfb.Position);
    }

    /// <summary>Truncated or out-of-range sector numbers are rejected without exceptions.</summary>
    [Fact]
    public void CompoundFile_WithOutOfRangeSectors_IsRejected()
    {
        byte[] bytes = BuildCompoundFile("EncryptedPackage", directoryNext: EndOfChain);
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(0x30), 0x00FF_FFFF);
        Assert.False(CfbInspector.IsEncryptedOfficeDocument(new MemoryStream(bytes)));

        byte[] truncated = BuildCompoundFile("EncryptedPackage", directoryNext: EndOfChain).AsSpan(0, 700).ToArray();
        Assert.False(CfbInspector.IsEncryptedOfficeDocument(new MemoryStream(truncated)));
    }

    /// <summary>
    /// A DOCX inside a ZIP is checked against the remaining per-file budget. The budget is chosen
    /// so the DOCX's declared size fits the full limit but not what is left after copying it out.
    /// </summary>
    [Fact]
    public void NestedDocx_UsesRemainingBudget()
    {
        byte[] docx = BuildIncompressibleDocx(60_000);
        long declared = DeclaredSize(docx);
        long limit = docx.Length + (declared / 2);
        Assert.True(declared <= limit, "test precondition: the nested document alone fits the full limit");

        using var zip = new MemoryStream();
        using (var archive = new ZipArchive(zip, ZipArchiveMode.Create, leaveOpen: true))
        {
            using Stream entry = archive.CreateEntry("inner.docx", CompressionLevel.NoCompression).Open();
            entry.Write(docx);
        }

        var options = new DetectionOptions { Today = Options.Today, MaxDecompressedBytes = limit };
        FindingRecord record = DetectionPipeline.Analyze(zip, "bundle.zip", options, LabelThresholds.Default);
        Assert.Contains(ReasonCodes.ArchiveLimit, record.Reasons);
        Assert.Equal(ScanState.Pending, record.State);
    }

    /// <summary>
    /// Builds a version 3 compound file: header, one FAT sector (0) and one directory sector (1)
    /// containing the root entry and a single stream entry. Stream data is not needed.
    /// </summary>
    /// <param name="streamName">Name of the stream entry.</param>
    /// <param name="directoryNext">FAT value for the directory sector (end of chain, or a cycle).</param>
    /// <returns>File bytes.</returns>
    private static byte[] BuildCompoundFile(string streamName, uint directoryNext)
    {
        const int sector = 512;
        byte[] file = new byte[sector * 3];
        Span<byte> header = file.AsSpan(0, sector);
        ((ReadOnlySpan<byte>)[0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1]).CopyTo(header);
        BinaryPrimitives.WriteUInt16LittleEndian(header[0x18..], 0x003E);
        BinaryPrimitives.WriteUInt16LittleEndian(header[0x1A..], 3);
        BinaryPrimitives.WriteUInt16LittleEndian(header[0x1C..], 0xFFFE);
        BinaryPrimitives.WriteUInt16LittleEndian(header[0x1E..], 9);
        BinaryPrimitives.WriteUInt16LittleEndian(header[0x20..], 6);
        BinaryPrimitives.WriteUInt32LittleEndian(header[0x2C..], 1);
        BinaryPrimitives.WriteUInt32LittleEndian(header[0x30..], 1);
        BinaryPrimitives.WriteUInt32LittleEndian(header[0x38..], 4096);
        BinaryPrimitives.WriteUInt32LittleEndian(header[0x3C..], EndOfChain);
        BinaryPrimitives.WriteUInt32LittleEndian(header[0x44..], EndOfChain);
        for (int i = 0; i < 109; i++)
        {
            BinaryPrimitives.WriteUInt32LittleEndian(header[(0x4C + (i * 4))..], i == 0 ? 0 : FreeSector);
        }

        Span<byte> fat = file.AsSpan(sector, sector);
        for (int i = 0; i < sector / 4; i++)
        {
            BinaryPrimitives.WriteUInt32LittleEndian(fat[(i * 4)..], FreeSector);
        }

        BinaryPrimitives.WriteUInt32LittleEndian(fat, FatSector);
        BinaryPrimitives.WriteUInt32LittleEndian(fat[4..], directoryNext);

        Span<byte> directory = file.AsSpan(sector * 2, sector);
        WriteDirectoryEntry(directory[..128], "Root Entry", objectType: 5);
        WriteDirectoryEntry(directory.Slice(128, 128), streamName, objectType: 2);
        return file;
    }

    /// <summary>Writes one directory entry name and type.</summary>
    /// <param name="entry">128-byte entry.</param>
    /// <param name="name">Entry name.</param>
    /// <param name="objectType">1 storage, 2 stream, 5 root.</param>
    private static void WriteDirectoryEntry(Span<byte> entry, string name, byte objectType)
    {
        byte[] encoded = Encoding.Unicode.GetBytes(name + "\0");
        encoded.CopyTo(entry);
        BinaryPrimitives.WriteUInt16LittleEndian(entry[0x40..], (ushort)encoded.Length);
        entry[0x42] = objectType;
    }

    /// <summary>Builds a DOCX whose body is pseudo-random letters, so it compresses poorly.</summary>
    /// <param name="characters">Body length.</param>
    /// <returns>DOCX bytes.</returns>
    private static byte[] BuildIncompressibleDocx(int characters)
    {
        var random = new Random(42);
        var text = new StringBuilder(characters);
        for (int i = 0; i < characters; i++)
        {
            text.Append((char)('a' + random.Next(26)));
        }

        using var stream = new MemoryStream();
        using (var doc = WordprocessingDocument.Create(stream, DocumentFormat.OpenXml.WordprocessingDocumentType.Document, true))
        {
            MainDocumentPart main = doc.AddMainDocumentPart();
            main.Document = new W.Document(new W.Body(new W.Paragraph(new W.Run(new W.Text(text.ToString())))));
        }

        return stream.ToArray();
    }

    /// <summary>Sums the declared uncompressed sizes of a ZIP's entries.</summary>
    /// <param name="zipBytes">ZIP bytes.</param>
    /// <returns>Total declared size.</returns>
    private static long DeclaredSize(byte[] zipBytes)
    {
        using var archive = new ZipArchive(new MemoryStream(zipBytes), ZipArchiveMode.Read);
        return archive.Entries.Sum(e => e.Length);
    }
}
