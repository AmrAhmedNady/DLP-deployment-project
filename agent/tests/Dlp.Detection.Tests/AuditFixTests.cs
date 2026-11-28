// Dlp.Detection.Tests / AuditFixTests.cs
// Purpose: regression tests for the detection defects found in the A1-A5 code audit: complete
// identifiers next to short numbers, IBAN group separators, "BM" text taken for a bitmap, tabs and
// line breaks inside DOCX paragraphs, reversed canaries and NIDs, short Windows-1256 files, the
// minimum-confidence contract and a disguised ZIP.

using System.IO.Compression;
using System.Text;
using Dlp.Detection.Detectors;
using Dlp.Detection.Extraction;
using Dlp.Detection.Normalization;
using DocumentFormat.OpenXml;
using DocumentFormat.OpenXml.Packaging;
using W = DocumentFormat.OpenXml.Wordprocessing;

namespace Dlp.Detection.Tests;

public class AuditFixTests
{
    private const string Nid = "29001011234567";

    private static readonly DetectionOptions Options = new() { Today = new DateOnly(2026, 11, 11) };

    /// <summary>A separator next to a complete card or NID is kept; grouped numbers still join.</summary>
    [Theory]
    [InlineData("1 29001011234567", "1 29001011234567")]
    [InlineData("29001011234567 2026", "29001011234567 2026")]
    [InlineData("4111111111111111 123", "4111111111111111 123")]
    [InlineData("4111 1111 1111 1111 123", "4111111111111111 123")]
    [InlineData("2900 1011 234567 2026", "29001011234567 2026")]
    [InlineData("29001011234567 2900 1011 234567", "29001011234567 29001011234567")]
    [InlineData("010 1234 5678", "01012345678")]
    public void Separators_NextToCompleteIdentifiers_AreKept(string input, string expected) =>
        Assert.Equal(expected, ArabicNormalizer.Normalize(input));

    /// <summary>Row numbers, years and CVVs no longer hide NIDs and cards.</summary>
    [Theory]
    [InlineData("1 29001011234567", DetectorNames.Nid)]
    [InlineData("National ID 29001011234567 2026", DetectorNames.Nid)]
    [InlineData("Visa 4111 1111 1111 1111 123", DetectorNames.Card)]
    public void Identifiers_NextToShortNumbers_AreDetected(string text, string detector) =>
        Assert.Equal(1, Count(text, detector));

    /// <summary>IBANs are found with a space after "EG", hyphen groups or no separators.</summary>
    [Theory]
    [InlineData("IBAN: EG38 0019 0005 0000 0000 2631 8000 2")]
    [InlineData("IBAN: EG 38 0019 0005 0000 0000 2631 8000 2")]
    [InlineData("IBAN: EG38-0019-0005-0000-0000-2631-8000-2")]
    [InlineData("IBAN: EG380019000500000000263180002")]
    public void Iban_WithGroupSeparators_IsDetected(string text) =>
        Assert.Equal(1, Count(text, DetectorNames.Iban));

    /// <summary>A grouped IBAN followed by more digits is not reported as a shorter IBAN.</summary>
    [Fact]
    public void Iban_FollowedByDigits_IsRejected() =>
        Assert.Equal(0, Count("EG38 0019 0005 0000 0000 2631 8000 23", DetectorNames.Iban));

    /// <summary>Text that starts with "BM" is scanned as text, while a real BMP header is an image.</summary>
    [Fact]
    public void BmPrefix_IsText_RealBitmapIsImage()
    {
        using var text = new MemoryStream(Encoding.UTF8.GetBytes("BMI report\nNational ID: " + Nid + "\n"));
        FindingRecord record = DetectionPipeline.Analyze(text, "report.csv", Options, LabelThresholds.Default);
        Assert.Equal(FileKind.PlainText, record.FileType);
        Assert.Equal(1, record.DetectorCounts[DetectorNames.Nid]);

        byte[] bmp = new byte[64];
        "BM"u8.CopyTo(bmp);
        BitConverter.GetBytes(64u).CopyTo(bmp, 2);
        BitConverter.GetBytes(54u).CopyTo(bmp, 10);
        BitConverter.GetBytes(40u).CopyTo(bmp, 14);
        Assert.Equal(FileKind.Image, TypeDetector.Detect(new MemoryStream(bmp)));
    }

    /// <summary>Two NIDs separated by a tab or a line break inside one DOCX paragraph stay two NIDs.</summary>
    [Fact]
    public void Docx_TabAndBreak_KeepNumbersApart()
    {
        var paragraph = new W.Paragraph(new W.Run(
            new W.Text(Nid), new W.TabChar(), new W.Text("30502021234561"), new W.Break(), new W.Text("28512121512345")));
        using MemoryStream docx = BuildDocx(paragraph);
        FindingRecord record = DetectionPipeline.Analyze(docx, "list.docx", Options, LabelThresholds.Default);
        Assert.Equal(3, record.DetectorCounts[DetectorNames.Nid]);
    }

    /// <summary>A canary written in reversed (visual) order is still a canary.</summary>
    [Fact]
    public void Canary_Reversed_IsDetected()
    {
        var options = new DetectionOptions
        {
            Today = Options.Today,
            CanarySha256 = new HashSet<string>([CanaryMatcher.HashCandidate(Nid)], StringComparer.Ordinal),
        };
        Assert.Single(new CanaryMatcher().Detect(Reversed(Nid), options));
    }

    /// <summary>A reversed NID reports the logical last two digits, never the birth-year digits.</summary>
    [Fact]
    public void Nid_Reversed_ReportsLogicalLastTwo()
    {
        DetectorMatch match = Assert.Single(new EgyptianNidDetector().Detect(Reversed(Nid), Options));
        Assert.Equal("67", match.LastTwo);
    }

    /// <summary>A short Windows-1256 file ending in a lead-like byte is not taken for UTF-8.</summary>
    [Fact]
    public void ShortWindows1256_IsNotUtf8()
    {
        byte[] bytes = [0x61, 0x62, 0x63, 0x20, 0xC7];
        Assert.Equal(1256, PlainTextExtractor.DetectEncoding(new MemoryStream(bytes)).CodePage);
    }

    /// <summary>Detectors with a fixed confidence respect the minimum confidence.</summary>
    [Fact]
    public void FixedConfidenceDetectors_RespectMinimum()
    {
        var strict = new DetectionOptions { Today = Options.Today, MinConfidence = 0.95 };
        Assert.Empty(new TaxIdDetector().Detect("tax id 123456789", strict));
        Assert.Empty(new PassportDetector().Detect("passport A12345678", strict));
        Assert.Empty(new EgyptianIbanDetector().Detect("EG380019000500000000263180002", strict));
        Assert.Empty(new SecretsDetector().Detect("DB_PASSWORD=Xk9mQ2vLp8zR4tWb7Yc", strict));
        Assert.Single(new SecretsDetector().Detect("-----BEGIN RSA PRIVATE KEY-----", strict));
    }

    /// <summary>A ZIP renamed to .jpg is flagged as a type mismatch.</summary>
    [Fact]
    public void Zip_Disguised_IsFlagged()
    {
        using var zip = new MemoryStream();
        using (var archive = new ZipArchive(zip, ZipArchiveMode.Create, leaveOpen: true))
        {
            using Stream s = archive.CreateEntry("a.txt").Open();
            s.Write("hello"u8);
        }

        zip.Position = 0;
        FindingRecord record = DetectionPipeline.Analyze(zip, "holiday.jpg", Options, LabelThresholds.Default);
        Assert.Equal(FileKind.Zip, record.FileType);
        Assert.Contains(ReasonCodes.TypeMismatch, record.Reasons);
    }

    /// <summary>Runs the full normalise-and-detect path and returns one detector's count.</summary>
    /// <param name="text">Raw text.</param>
    /// <param name="detector">Detector name.</param>
    /// <returns>Count (0 when absent).</returns>
    private static int Count(string text, string detector)
    {
        var analyzer = new TextAnalyzer(Options);
        analyzer.AddSegment(text);
        return analyzer.Counts.GetValueOrDefault(detector);
    }

    /// <summary>Reverses a string (visual-order PDF text).</summary>
    /// <param name="value">Text.</param>
    /// <returns>Reversed text.</returns>
    private static string Reversed(string value)
    {
        char[] chars = value.ToCharArray();
        Array.Reverse(chars);
        return new string(chars);
    }

    /// <summary>Builds a DOCX with one paragraph.</summary>
    /// <param name="paragraph">Paragraph.</param>
    /// <returns>Stream positioned at 0.</returns>
    private static MemoryStream BuildDocx(W.Paragraph paragraph)
    {
        var stream = new MemoryStream();
        using (var doc = WordprocessingDocument.Create(stream, WordprocessingDocumentType.Document, true))
        {
            MainDocumentPart main = doc.AddMainDocumentPart();
            main.Document = new W.Document(new W.Body(paragraph));
        }

        stream.Position = 0;
        return stream;
    }
}
