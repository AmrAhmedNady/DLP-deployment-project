// Dlp.Detection / Detectors/EgyptianNidDetector.cs
// Purpose: Egyptian National ID detector (REV7.2 4.2). A candidate is a run of exactly 14 digits:
// digit 1 = century (2 -> 1900s, 3 -> 2000s), digits 2-7 = YYMMDD forming a real past date,
// digits 8-9 = governorate code, digits 10-13 = sequence (13 odd for male), digit 14 = check digit
// (not validated: no official algorithm is published). Confidence rises near identity keywords and
// falls near invoice or barcode keywords.

namespace Dlp.Detection.Detectors;

/// <summary>Detects structurally valid Egyptian national identity numbers.</summary>
public sealed class EgyptianNidDetector : IDetector
{
    private const double BaseConfidence = 0.6;
    private const double KeywordBoost = 0.35;
    private const double CommercialPenalty = 0.45;

    /// <summary>Governorate codes accepted in digits 8-9 (88 = born abroad).</summary>
    private static readonly HashSet<int> Governorates =
    [
        1, 2, 3, 4,
        11, 12, 13, 14, 15, 16, 17, 18, 19,
        21, 22, 23, 24, 25, 26, 27, 28, 29,
        31, 32, 33, 34, 35,
        88,
    ];

    /// <inheritdoc />
    public string Name => DetectorNames.Nid;

    /// <inheritdoc />
    public IEnumerable<DetectorMatch> Detect(string text, DetectionOptions options)
    {
        ArgumentNullException.ThrowIfNull(text);
        ArgumentNullException.ThrowIfNull(options);

        var results = new List<DetectorMatch>();
        foreach (DigitRun run in DigitRuns.Find(text))
        {
            if (run.Length != 14 || !IsCandidateValid(text.AsSpan(run.Start, run.Length), options))
            {
                continue;
            }

            double confidence = BaseConfidence;
            if (KeywordContext.HasKeywordNear(text, run.Start, run.Length, options.ContextWindow,
                    KeywordContext.IdentityKeywords, options.RepairReversedRuns))
            {
                confidence += KeywordBoost;
            }

            if (KeywordContext.HasKeywordNear(text, run.Start, run.Length, options.ContextWindow,
                    KeywordContext.CommercialKeywords, options.RepairReversedRuns))
            {
                confidence -= CommercialPenalty;
            }

            confidence = Math.Clamp(confidence, 0, 1);
            if (confidence >= options.MinConfidence)
            {
                results.Add(new DetectorMatch(Name, run.Start, run.Length,
                    DigitRuns.LastTwo(text.AsSpan(run.Start, run.Length)), confidence));
            }
        }

        return results;
    }

    /// <summary>
    /// Validates a 14-digit candidate as written and, when reversed-run repair is enabled, also
    /// in reverse order (visual-order PDF output).
    /// </summary>
    /// <param name="digits">Fourteen ASCII digits.</param>
    /// <param name="options">Scan options.</param>
    /// <returns>True if either orientation is structurally valid.</returns>
    private static bool IsCandidateValid(ReadOnlySpan<char> digits, DetectionOptions options)
    {
        if (IsStructurallyValid(digits, options.Today))
        {
            return true;
        }

        if (!options.RepairReversedRuns)
        {
            return false;
        }

        Span<char> reversed = stackalloc char[14];
        digits.CopyTo(reversed);
        reversed.Reverse();
        return IsStructurallyValid(reversed, options.Today);
    }

    /// <summary>
    /// Checks century digit, birth date (must exist and not be in the future) and governorate.
    /// </summary>
    /// <param name="d">Exactly 14 ASCII digits.</param>
    /// <param name="today">Reference date for the "past date" rule.</param>
    /// <returns>True if the number has a valid structure.</returns>
    public static bool IsStructurallyValid(ReadOnlySpan<char> d, DateOnly today)
    {
        if (d.Length != 14)
        {
            return false;
        }

        foreach (char c in d)
        {
            if (!char.IsAsciiDigit(c))
            {
                return false;
            }
        }

        int century = d[0] switch
        {
            '2' => 1900,
            '3' => 2000,
            _ => -1,
        };
        if (century < 0)
        {
            return false;
        }

        int year = century + Two(d, 1);
        int month = Two(d, 3);
        int day = Two(d, 5);
        if (month is < 1 or > 12 || day < 1 || day > DateTime.DaysInMonth(year, month))
        {
            return false;
        }

        if (new DateOnly(year, month, day) > today)
        {
            return false;
        }

        return Governorates.Contains(Two(d, 7));
    }

    /// <summary>Parses two ASCII digits at <paramref name="index"/>.</summary>
    /// <param name="d">Digit span.</param>
    /// <param name="index">Offset of the first digit.</param>
    /// <returns>Integer value 0-99.</returns>
    private static int Two(ReadOnlySpan<char> d, int index) => ((d[index] - '0') * 10) + (d[index + 1] - '0');
}
