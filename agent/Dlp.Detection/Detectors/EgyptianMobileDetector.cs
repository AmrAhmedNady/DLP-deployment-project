// Dlp.Detection / Detectors/EgyptianMobileDetector.cs
// Purpose: Egyptian mobile number detector (REV7.2 4.2): +20, 0020 or 0, then 1, then 0, 1, 2 or 5,
// then eight digits. Runs are found by the linear digit scanner; "+" is checked on the character
// immediately before the run.

namespace Dlp.Detection.Detectors;

/// <summary>Detects Egyptian mobile numbers.</summary>
public sealed class EgyptianMobileDetector : IDetector
{
    /// <inheritdoc />
    public string Name => DetectorNames.Mobile;

    /// <inheritdoc />
    public IEnumerable<DetectorMatch> Detect(string text, DetectionOptions options)
    {
        ArgumentNullException.ThrowIfNull(text);
        ArgumentNullException.ThrowIfNull(options);

        foreach (DigitRun run in DigitRuns.Find(text))
        {
            ReadOnlySpan<char> d = text.AsSpan(run.Start, run.Length);
            bool plus = run.Start > 0 && text[run.Start - 1] == '+';
            int nationalStart = run.Length switch
            {
                11 when d.StartsWith("01") => 1,
                12 when plus && d.StartsWith("201") => 2,
                14 when d.StartsWith("00201") => 4,
                _ => -1,
            };
            if (nationalStart < 0 || d[nationalStart] != '1' || d[nationalStart + 1] is not ('0' or '1' or '2' or '5'))
            {
                continue;
            }

            double confidence = 0.6;
            if (KeywordContext.HasKeywordNear(text, run.Start, run.Length, options.ContextWindow,
                    KeywordContext.CommercialKeywords, options.RepairReversedRuns))
            {
                confidence -= 0.3;
            }

            if (confidence >= options.MinConfidence)
            {
                yield return new DetectorMatch(Name, run.Start, run.Length, DigitRuns.LastTwo(d), confidence);
            }
        }
    }
}
