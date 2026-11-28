// Dlp.Detection / Extraction/OpenXmlExtractor.cs
// Purpose: streaming text extraction from DOCX, XLSX and PPTX with DocumentFormat.OpenXml (REV7.2
// 4.1 step 2). Parts are read with OpenXmlReader and only one paragraph, row or text run is loaded
// at a time.
// Security: documents are opened read-only, MaxCharactersInPart caps every XML part, DTDs are
// prohibited by the SDK, and ZipGuard has validated the container before this class runs.

using DocumentFormat.OpenXml;
using DocumentFormat.OpenXml.Packaging;
using DocumentFormat.OpenXml.Spreadsheet;
using A = DocumentFormat.OpenXml.Drawing;
using W = DocumentFormat.OpenXml.Wordprocessing;

namespace Dlp.Detection.Extraction;

/// <summary>Extracts text from Office Open XML documents.</summary>
internal static class OpenXmlExtractor
{
    /// <summary>Maximum shared strings loaded from one workbook.</summary>
    private const int MaxSharedStrings = 2_000_000;

    /// <summary>Builds read-only open settings with a per-part character cap.</summary>
    /// <param name="options">Scan options.</param>
    /// <returns>Settings for the SDK.</returns>
    private static OpenSettings Settings(DetectionOptions options) => new()
    {
        AutoSave = false,
        MaxCharactersInPart = Math.Min(options.MaxCharactersPerFile, options.MaxDecompressedBytes),
    };

    /// <summary>Extracts a DOCX: body, headers, footers, footnotes and endnotes, one paragraph per segment.</summary>
    /// <param name="content">Seekable stream.</param>
    /// <param name="context">Extraction context.</param>
    public static void ExtractWord(Stream content, ExtractionContext context)
    {
        using WordprocessingDocument doc = WordprocessingDocument.Open(content, false, Settings(context.Options));
        MainDocumentPart? main = doc.MainDocumentPart;
        if (main is null)
        {
            return;
        }

        var parts = new List<OpenXmlPart> { main };
        parts.AddRange(main.HeaderParts);
        parts.AddRange(main.FooterParts);
        if (main.FootnotesPart is { } footnotes)
        {
            parts.Add(footnotes);
        }

        if (main.EndnotesPart is { } endnotes)
        {
            parts.Add(endnotes);
        }

        foreach (OpenXmlPart part in parts)
        {
            EmitElements<W.Paragraph>(part, context);
        }
    }

    /// <summary>Extracts an XLSX: one tab-separated segment per row, shared strings resolved.</summary>
    /// <param name="content">Seekable stream.</param>
    /// <param name="context">Extraction context.</param>
    public static void ExtractExcel(Stream content, ExtractionContext context)
    {
        using SpreadsheetDocument doc = SpreadsheetDocument.Open(content, false, Settings(context.Options));
        WorkbookPart? workbook = doc.WorkbookPart;
        if (workbook is null)
        {
            return;
        }

        List<string> shared = LoadSharedStrings(workbook.SharedStringTablePart);
        foreach (WorksheetPart sheet in workbook.WorksheetParts)
        {
            using OpenXmlReader reader = OpenXmlReader.Create(sheet);
            while (reader.Read() && !context.Analyzer.BudgetExceeded)
            {
                if (reader.ElementType != typeof(Row) || !reader.IsStartElement)
                {
                    continue;
                }

                var row = (Row)reader.LoadCurrentElement()!;
                var cells = new List<string>();
                foreach (Cell cell in row.Elements<Cell>())
                {
                    cells.Add(CellText(cell, shared));
                }

                context.Emit(string.Join('\t', cells));
            }
        }
    }

    /// <summary>Extracts a PPTX: slide and notes paragraphs.</summary>
    /// <param name="content">Seekable stream.</param>
    /// <param name="context">Extraction context.</param>
    public static void ExtractPowerPoint(Stream content, ExtractionContext context)
    {
        using PresentationDocument doc = PresentationDocument.Open(content, false, Settings(context.Options));
        PresentationPart? presentation = doc.PresentationPart;
        if (presentation is null)
        {
            return;
        }

        foreach (SlidePart slide in presentation.SlideParts)
        {
            EmitElements<A.Paragraph>(slide, context);
            if (slide.NotesSlidePart is { } notes)
            {
                EmitElements<A.Paragraph>(notes, context);
            }
        }
    }

    /// <summary>
    /// Streams <paramref name="part"/> and emits the inner text of every element of type
    /// <typeparamref name="T"/>, loading one element at a time.
    /// </summary>
    /// <typeparam name="T">Element type (paragraph).</typeparam>
    /// <param name="part">Part to read.</param>
    /// <param name="context">Extraction context.</param>
    private static void EmitElements<T>(OpenXmlPart part, ExtractionContext context)
        where T : OpenXmlElement
    {
        using OpenXmlReader reader = OpenXmlReader.Create(part);
        while (reader.Read() && !context.Analyzer.BudgetExceeded)
        {
            if (reader.ElementType == typeof(T) && reader.IsStartElement)
            {
                OpenXmlElement? element = reader.LoadCurrentElement();
                if (element is not null)
                {
                    context.Emit(ParagraphText(element));
                }
            }
        }
    }

    /// <summary>
    /// Text of a paragraph with tabs and line breaks kept. InnerText would join the runs on
    /// either side of a tab or Shift+Enter break, merging two numbers into one longer run.
    /// </summary>
    /// <param name="paragraph">Word or DrawingML paragraph.</param>
    /// <returns>Paragraph text.</returns>
    private static string ParagraphText(OpenXmlElement paragraph)
    {
        var text = new System.Text.StringBuilder();
        foreach (OpenXmlElement node in paragraph.Descendants())
        {
            switch (node)
            {
                case OpenXmlLeafTextElement leaf:
                    text.Append(leaf.Text);
                    break;
                case W.TabChar or W.PositionalTab:
                    text.Append('\t');
                    break;
                case W.Break or W.CarriageReturn or A.Break:
                    text.Append('\n');
                    break;
            }
        }

        return text.ToString();
    }

    /// <summary>Loads the workbook shared string table (bounded).</summary>
    /// <param name="part">Shared string part, if present.</param>
    /// <returns>Strings by index.</returns>
    private static List<string> LoadSharedStrings(SharedStringTablePart? part)
    {
        var strings = new List<string>();
        if (part is null)
        {
            return strings;
        }

        using OpenXmlReader reader = OpenXmlReader.Create(part);
        while (reader.Read() && strings.Count < MaxSharedStrings)
        {
            if (reader.ElementType == typeof(SharedStringItem) && reader.IsStartElement)
            {
                strings.Add(reader.LoadCurrentElement()?.InnerText ?? string.Empty);
            }
        }

        return strings;
    }

    /// <summary>Returns the display text of a cell.</summary>
    /// <param name="cell">Cell element.</param>
    /// <param name="shared">Shared string table.</param>
    /// <returns>Cell text or empty.</returns>
    private static string CellText(Cell cell, List<string> shared)
    {
        if (cell.DataType is not null && cell.DataType.Value == CellValues.SharedString)
        {
            return int.TryParse(cell.CellValue?.Text, out int index) && index >= 0 && index < shared.Count
                ? shared[index]
                : string.Empty;
        }

        if (cell.DataType is not null && cell.DataType.Value == CellValues.InlineString)
        {
            return cell.InlineString?.InnerText ?? string.Empty;
        }

        return cell.CellValue?.Text ?? string.Empty;
    }
}
