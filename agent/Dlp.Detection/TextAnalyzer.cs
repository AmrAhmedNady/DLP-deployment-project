// Dlp.Detection / TextAnalyzer.cs
// Purpose: runs the full detector set over successive text segments of one file and accumulates
// per-detector counts. Segments are normalised here, so callers pass raw extracted text.
// Security: enforces the per-file character budget so a huge document cannot keep a worker busy.

using Dlp.Detection.Detectors;
using Dlp.Detection.Normalization;

namespace Dlp.Detection;

/// <summary>Accumulates detector results for one file.</summary>
public sealed class TextAnalyzer
{
    private readonly DetectionOptions _options;
    private readonly IReadOnlyList<IDetector> _detectors;
    private readonly Dictionary<string, int> _counts = new(StringComparer.Ordinal);
    private long _charactersSeen;

    /// <summary>Creates an analyser using the standard detector set.</summary>
    /// <param name="options">Scan options.</param>
    public TextAnalyzer(DetectionOptions options)
        : this(options, CreateDefaultDetectors())
    {
    }

    /// <summary>Creates an analyser with an explicit detector set (used by tests).</summary>
    /// <param name="options">Scan options.</param>
    /// <param name="detectors">Detectors to run on each segment.</param>
    public TextAnalyzer(DetectionOptions options, IReadOnlyList<IDetector> detectors)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(detectors);
        _options = options;
        _detectors = detectors;
    }

    /// <summary>True once the per-file character budget has been exhausted.</summary>
    public bool BudgetExceeded { get; private set; }

    /// <summary>Accepted match counts per detector so far.</summary>
    public IReadOnlyDictionary<string, int> Counts => _counts;

    /// <summary>Returns the standard REV7.2 Core detector set.</summary>
    /// <returns>New detector instances.</returns>
    public static IReadOnlyList<IDetector> CreateDefaultDetectors() =>
    [
        new EgyptianNidDetector(),
        new MeezaDetector(),
        new PaymentCardDetector(),
        new EgyptianIbanDetector(),
        new EgyptianMobileDetector(),
        new TaxIdDetector(),
        new PassportDetector(),
        new SecretsDetector(),
        new CanaryMatcher(),
    ];

    /// <summary>
    /// Normalises one raw text segment and runs every detector on it. Segments beyond the
    /// character budget are ignored and <see cref="BudgetExceeded"/> is set.
    /// </summary>
    /// <param name="rawSegment">Raw extracted text (a paragraph, cell, page or text chunk).</param>
    public void AddSegment(string rawSegment)
    {
        ArgumentNullException.ThrowIfNull(rawSegment);
        if (rawSegment.Length == 0 || BudgetExceeded)
        {
            return;
        }

        _charactersSeen += rawSegment.Length;
        if (_charactersSeen > _options.MaxCharactersPerFile)
        {
            BudgetExceeded = true;
            return;
        }

        string normalized = ArabicNormalizer.Normalize(rawSegment);
        foreach (IDetector detector in _detectors)
        {
            int hits = detector.Detect(normalized, _options).Count();
            if (hits > 0)
            {
                _counts[detector.Name] = _counts.GetValueOrDefault(detector.Name) + hits;
            }
        }
    }
}
