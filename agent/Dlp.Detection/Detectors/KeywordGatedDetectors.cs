// Dlp.Detection / Detectors/KeywordGatedDetectors.cs
// Purpose: tax registration number and passport detectors (REV7.2 4.2 "Tax ID, passport: matched
// only with keywords; low confidence alone"). Both formats are too generic to report without a
// keyword in the context window, so the keyword is a hard gate rather than a boost.

namespace Dlp.Detection.Detectors;

/// <summary>Egyptian tax registration number: nine digits, reported only near a tax keyword.</summary>
public sealed class TaxIdDetector : IDetector
{
    private const double Confidence = 0.5;

    /// <inheritdoc />
    public string Name => DetectorNames.TaxId;

    /// <inheritdoc />
    public IEnumerable<DetectorMatch> Detect(string text, DetectionOptions options)
    {
        ArgumentNullException.ThrowIfNull(text);
        ArgumentNullException.ThrowIfNull(options);
        if (Confidence < options.MinConfidence)
        {
            return [];
        }

        var results = new List<DetectorMatch>();
        foreach (DigitRun run in DigitRuns.Find(text))
        {
            if (run.Length == 9
                && KeywordContext.HasKeywordNear(text, run.Start, run.Length, options.ContextWindow,
                    KeywordContext.TaxKeywords, options.RepairReversedRuns))
            {
                results.Add(new DetectorMatch(Name, run.Start, run.Length,
                    DigitRuns.LastTwo(text.AsSpan(run.Start, run.Length)), Confidence));
            }
        }

        return results;
    }
}

/// <summary>Passport number: one Latin letter followed by eight digits, reported only near a passport keyword.</summary>
public sealed class PassportDetector : IDetector
{
    private const double Confidence = 0.5;

    /// <inheritdoc />
    public string Name => DetectorNames.Passport;

    /// <inheritdoc />
    public IEnumerable<DetectorMatch> Detect(string text, DetectionOptions options)
    {
        ArgumentNullException.ThrowIfNull(text);
        ArgumentNullException.ThrowIfNull(options);
        if (Confidence < options.MinConfidence)
        {
            return [];
        }

        var results = new List<DetectorMatch>();
        foreach (DigitRun run in DigitRuns.Find(text))
        {
            int start = run.Start - 1;
            bool shape = run.Length == 8
                && start >= 0 && char.IsAsciiLetter(text[start])
                && (start == 0 || !char.IsLetterOrDigit(text[start - 1]));
            if (shape
                && KeywordContext.HasKeywordNear(text, start, run.Length + 1, options.ContextWindow,
                    KeywordContext.PassportKeywords, options.RepairReversedRuns))
            {
                results.Add(new DetectorMatch(Name, start, run.Length + 1,
                    DigitRuns.LastTwo(text.AsSpan(run.Start, run.Length)), Confidence));
            }
        }

        return results;
    }
}
