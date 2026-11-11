// Dlp.Detection / Extraction/ExtractionContext.cs
// Purpose: mutable state shared by the extractors while one file is processed: the text analyser
// that receives segments, the remaining decompression budget, reason codes and the scan state.

namespace Dlp.Detection.Extraction;

/// <summary>Per-file extraction state.</summary>
internal sealed class ExtractionContext
{
    private readonly HashSet<string> _reasons = new(StringComparer.Ordinal);

    /// <summary>Creates a context for one file.</summary>
    /// <param name="analyzer">Receives extracted text segments.</param>
    /// <param name="options">Scan options and limits.</param>
    public ExtractionContext(TextAnalyzer analyzer, DetectionOptions options)
    {
        Analyzer = analyzer;
        Options = options;
        RemainingDecompressedBytes = options.MaxDecompressedBytes;
    }

    /// <summary>Text analyser receiving segments.</summary>
    public TextAnalyzer Analyzer { get; }

    /// <summary>Scan options.</summary>
    public DetectionOptions Options { get; }

    /// <summary>Bytes that may still be decompressed from archives for this file.</summary>
    public long RemainingDecompressedBytes { get; set; }

    /// <summary>Current scan state; only ever moves away from Scanned.</summary>
    public ScanState State { get; private set; } = ScanState.Scanned;

    /// <summary>Reason codes collected so far.</summary>
    public IReadOnlyCollection<string> Reasons => _reasons;

    /// <summary>Records a reason code (duplicates are ignored).</summary>
    /// <param name="reason">Reason code from <see cref="ReasonCodes"/>.</param>
    public void AddReason(string reason) => _reasons.Add(reason);

    /// <summary>
    /// Raises the scan state. Encrypted and image states win over Scanned but never replace an
    /// earlier non-Scanned state, so the first problem found is reported.
    /// </summary>
    /// <param name="state">State to apply.</param>
    public void MarkState(ScanState state)
    {
        if (State == ScanState.Scanned)
        {
            State = state;
        }
    }

    /// <summary>Forwards a raw text segment to the analyser.</summary>
    /// <param name="segment">Raw text.</param>
    public void Emit(string segment) => Analyzer.AddSegment(segment);
}
