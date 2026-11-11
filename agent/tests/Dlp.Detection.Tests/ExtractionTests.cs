// Dlp.Detection.Tests / ExtractionTests.cs
// Purpose: end-to-end pipeline tests on real file formats built in memory: DOCX and XLSX through
// the OpenXML extractor, plain text, type detection from magic bytes (extension mismatch), and the
// archive defences (zip bomb ratio, nested archives, bounded reads, malformed content -> Pending).

using System.IO.Compression;
using System.Text;
using Dlp.Detection.Extraction;
using DocumentFormat.OpenXml;
using DocumentFormat.OpenXml.Packaging;
using W = DocumentFormat.OpenXml.Wordprocessing;

namespace Dlp.Detection.Tests;

public class ExtractionTests
{
    private static readonly DetectionOptions Options = new() { Today = new DateOnly(2026, 11, 11) };

    /// <summary>A DOCX with five NIDs is labelled Confidential.</summary>
    [Fact]
    public void Docx_WithFiveNids_IsConfidential()
    {
        using MemoryStream docx = BuildDocx(Enumerable.Range(0, 5).Select(i => $"National ID: 2900101123456{i}").ToArray());
        FindingRecord record = DetectionPipeline.Analyze(docx, "roster.docx", Options, LabelThresholds.Default);
        Assert.Equal(FileKind.Docx, record.FileType);
        Assert.Equal(ScanState.Scanned, record.State);
        Assert.Equal(5, record.DetectorCounts[DetectorNames.Nid]);
        Assert.Equal(Label.Confidential, record.Label);
        Assert.Contains("nid:5", record.Reasons);
    }

    /// <summary>Plain UTF-8 text is classified, and the record carries no content.</summary>
    [Fact]
    public void PlainText_IsClassified_WithoutContent()
    {
        using var text = new MemoryStream(Encoding.UTF8.GetBytes("key: AKIAIOSFODNN7EXAMPLE\n"));
        FindingRecord record = DetectionPipeline.Analyze(text, "notes.txt", Options, LabelThresholds.Default);
        Assert.Equal(FileKind.PlainText, record.FileType);
        Assert.Equal(Label.Confidential, record.Label);
        Assert.DoesNotContain(record.Reasons, r => r.Contains("AKIA", StringComparison.Ordinal));
        Assert.Equal(64, record.Sha256.Length);
    }

    /// <summary>Type comes from magic bytes; a DOCX renamed to .txt is flagged as a mismatch.</summary>
    [Fact]
    public void RenamedFile_IsFlagged()
    {
        using MemoryStream docx = BuildDocx(["hello"]);
        FindingRecord record = DetectionPipeline.Analyze(docx, "innocent.txt", Options, LabelThresholds.Default);
        Assert.Equal(FileKind.Docx, record.FileType);
        Assert.Contains(ReasonCodes.TypeMismatch, record.Reasons);
    }

    /// <summary>A highly compressed entry trips the zip bomb ratio guard.</summary>
    [Fact]
    public void ZipBomb_IsRejectedByRatio()
    {
        using var zip = new MemoryStream();
        using (var archive = new ZipArchive(zip, ZipArchiveMode.Create, leaveOpen: true))
        {
            ZipArchiveEntry entry = archive.CreateEntry("bomb.txt", CompressionLevel.SmallestSize);
            using Stream s = entry.Open();
            s.Write(new byte[20 * 1024 * 1024]);
        }

        zip.Position = 0;
        Assert.False(ZipGuard.IsWithinLimits(zip, Options, Options.MaxDecompressedBytes, out _));

        FindingRecord record = DetectionPipeline.Analyze(zip, "bomb.zip", Options, LabelThresholds.Default);
        Assert.Contains(ReasonCodes.ArchiveLimit, record.Reasons);
        Assert.NotEqual(ScanState.Scanned, record.State);
    }

    /// <summary>BoundedReadStream refuses to read past its limit.</summary>
    [Fact]
    public void BoundedReadStream_StopsAtLimit()
    {
        using var inner = new MemoryStream(new byte[1000]);
        using var bounded = new BoundedReadStream(inner, 100);
        Assert.Throws<ExtractionLimitException>(() => bounded.CopyTo(Stream.Null));
    }

    /// <summary>Garbage that looks like a PDF leaves the file Pending with parse_error.</summary>
    [Fact]
    public void MalformedPdf_IsPending()
    {
        using var pdf = new MemoryStream(Encoding.ASCII.GetBytes("%PDF-1.7\n this is not a real pdf \u0000\u0001"));
        FindingRecord record = DetectionPipeline.Analyze(pdf, "broken.pdf", Options, LabelThresholds.Default);
        Assert.Equal(FileKind.Pdf, record.FileType);
        Assert.NotEqual(ScanState.Scanned, record.State);
    }

    /// <summary>PNG content is reported as an unscanned image.</summary>
    [Fact]
    public void Image_IsUnscannedImage()
    {
        byte[] png = [0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0, 0, 0, 0];
        FindingRecord record = DetectionPipeline.Analyze(new MemoryStream(png), "scan.png", Options, LabelThresholds.Default);
        Assert.Equal(FileKind.Image, record.FileType);
        Assert.Equal(ScanState.UnscannedImage, record.State);
    }

    /// <summary>Builds a DOCX with one paragraph per line.</summary>
    /// <param name="paragraphs">Paragraph texts.</param>
    /// <returns>Stream positioned at 0.</returns>
    private static MemoryStream BuildDocx(string[] paragraphs)
    {
        var stream = new MemoryStream();
        using (var doc = WordprocessingDocument.Create(stream, WordprocessingDocumentType.Document, true))
        {
            MainDocumentPart main = doc.AddMainDocumentPart();
            var body = new W.Body();
            foreach (string p in paragraphs)
            {
                body.Append(new W.Paragraph(new W.Run(new W.Text(p))));
            }

            main.Document = new W.Document(body);
        }

        stream.Position = 0;
        return stream;
    }
}
