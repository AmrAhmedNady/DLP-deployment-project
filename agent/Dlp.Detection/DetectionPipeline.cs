// Dlp.Detection / DetectionPipeline.cs
// Purpose: entry point of the classification pipeline (REV7.2 4.1): hash, type check, extraction,
// normalisation, detectors, label resolution, finding record. Called by Dlp.Worker inside the
// sandbox, and by tests.
// Security: any parser failure leaves the file Pending with a reason code instead of crashing the
// worker or producing a misleading "Internal" label; the record never contains content.

using System.Globalization;
using System.Security.Cryptography;
using Dlp.Detection.Extraction;

namespace Dlp.Detection;

/// <summary>Classifies one file.</summary>
public static class DetectionPipeline
{
    /// <summary>
    /// Classifies the content of <paramref name="content"/>.
    /// </summary>
    /// <param name="content">Seekable stream with the exact file bytes.</param>
    /// <param name="fileName">Original file name (used only for the extension check), or null.</param>
    /// <param name="options">Scan options from the signed bundle.</param>
    /// <param name="thresholds">Label thresholds from the signed bundle.</param>
    /// <param name="flaggedLabel">Label from an administrator flag on this hash, if known in advance.</param>
    /// <returns>The finding record.</returns>
    public static FindingRecord Analyze(
        Stream content,
        string? fileName,
        DetectionOptions options,
        LabelThresholds thresholds,
        Label? flaggedLabel = null)
    {
        ArgumentNullException.ThrowIfNull(content);
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(thresholds);
        if (!content.CanSeek)
        {
            throw new ArgumentException("Stream must be seekable.", nameof(content));
        }

        content.Position = 0;
        string sha256 = Convert.ToHexStringLower(SHA256.HashData(content));
        long size = content.Length;
        content.Position = 0;

        FileKind kind = TypeDetector.Detect(content);
        var analyzer = new TextAnalyzer(options);
        var context = new ExtractionContext(analyzer, options);
        if (TypeDetector.IsExtensionMismatch(kind, fileName))
        {
            context.AddReason(ReasonCodes.TypeMismatch);
        }

        try
        {
            ContentExtractor.Extract(content, kind, context, depth: 0);
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            // Malformed or hostile documents end here. The label stays Pending so the policy's
            // pending action applies; the exception text is not reported because it may quote content.
            context.MarkState(ScanState.Pending);
            context.AddReason(ReasonCodes.ParseError);
        }

        if (analyzer.BudgetExceeded)
        {
            context.AddReason(ReasonCodes.CharacterBudgetExceeded);
        }

        Label label = LabelResolver.Resolve(analyzer.Counts, thresholds, flaggedLabel);
        var reasons = new List<string>(context.Reasons);
        foreach ((string detector, int count) in analyzer.Counts.OrderBy(kv => kv.Key, StringComparer.Ordinal))
        {
            reasons.Add(string.Create(CultureInfo.InvariantCulture, $"{detector}:{count}"));
        }

        return new FindingRecord(
            sha256,
            label,
            context.State,
            new Dictionary<string, int>(analyzer.Counts, StringComparer.Ordinal),
            reasons,
            size,
            kind);
    }
}
