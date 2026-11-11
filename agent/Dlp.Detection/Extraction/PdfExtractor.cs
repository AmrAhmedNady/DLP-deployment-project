// Dlp.Detection / Extraction/PdfExtractor.cs
// Purpose: PDF text-layer extraction with PdfPig (REV7.2 4.1 step 2). One segment per page.
// Pages without a text layer mark the file Unscanned-image (OCR is a Should-have). Password-
// protected PDFs mark the file as encrypted content.

using UglyToad.PdfPig;
using UglyToad.PdfPig.Content;
using UglyToad.PdfPig.DocumentLayoutAnalysis.TextExtractor;
using UglyToad.PdfPig.Exceptions;

namespace Dlp.Detection.Extraction;

/// <summary>Extracts text from PDF documents.</summary>
internal static class PdfExtractor
{
    /// <summary>Upper bound on pages processed per document (bounds CPU per job).</summary>
    private const int MaxPages = 5_000;

    /// <summary>
    /// Emits the text of each page. If no page yields text but at least one page contains an
    /// image, the file is marked Unscanned-image.
    /// </summary>
    /// <param name="content">Seekable stream.</param>
    /// <param name="context">Extraction context.</param>
    public static void Extract(Stream content, ExtractionContext context)
    {
        PdfDocument document;
        try
        {
            document = PdfDocument.Open(content);
        }
        catch (PdfDocumentEncryptedException)
        {
            context.MarkState(ScanState.EncryptedArchive);
            context.AddReason(ReasonCodes.Encrypted);
            return;
        }

        using (document)
        {
            bool anyText = false;
            bool anyImage = false;
            int processed = 0;
            foreach (Page page in document.GetPages())
            {
                if (++processed > MaxPages || context.Analyzer.BudgetExceeded)
                {
                    context.AddReason(ReasonCodes.CharacterBudgetExceeded);
                    break;
                }

                string text = ContentOrderTextExtractor.GetText(page);
                if (!string.IsNullOrWhiteSpace(text))
                {
                    anyText = true;
                    context.Emit(text);
                }
                else if (page.GetImages().Any())
                {
                    anyImage = true;
                }
            }

            if (!anyText && anyImage)
            {
                context.MarkState(ScanState.UnscannedImage);
                context.AddReason(ReasonCodes.ImageOnly);
            }
        }
    }
}
