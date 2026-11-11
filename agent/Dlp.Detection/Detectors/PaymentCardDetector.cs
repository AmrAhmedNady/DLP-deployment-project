// Dlp.Detection / Detectors/PaymentCardDetector.cs
// Purpose: payment card detectors (REV7.2 4.2). Visa and Mastercard use prefix, length and Luhn;
// Meeza uses BIN prefixes from verified issuer configuration plus Luhn. A number that matches a
// Meeza BIN is counted as Meeza only, never twice.

namespace Dlp.Detection.Detectors;

/// <summary>Detects Visa and Mastercard numbers.</summary>
public sealed class PaymentCardDetector : IDetector
{
    /// <inheritdoc />
    public string Name => DetectorNames.Card;

    /// <inheritdoc />
    public IEnumerable<DetectorMatch> Detect(string text, DetectionOptions options)
    {
        ArgumentNullException.ThrowIfNull(text);
        ArgumentNullException.ThrowIfNull(options);

        foreach (DigitRun run in DigitRuns.Find(text))
        {
            ReadOnlySpan<char> digits = text.AsSpan(run.Start, run.Length);
            if (!IsVisaOrMastercard(digits) || !DigitRuns.LuhnValid(digits)
                || MeezaDetector.MatchesBin(digits, options.MeezaBinPrefixes))
            {
                continue;
            }

            double confidence = CardConfidence.Score(text, run, options);
            if (confidence >= options.MinConfidence)
            {
                yield return new DetectorMatch(Name, run.Start, run.Length, DigitRuns.LastTwo(digits), confidence);
            }
        }
    }

    /// <summary>Checks issuer prefix and length for Visa (13/16/19) and Mastercard (16).</summary>
    /// <param name="d">ASCII digits.</param>
    /// <returns>True when prefix and length match a supported scheme.</returns>
    public static bool IsVisaOrMastercard(ReadOnlySpan<char> d)
    {
        if (d.Length is 13 or 16 or 19 && d[0] == '4')
        {
            return true;
        }

        if (d.Length != 16)
        {
            return false;
        }

        int two = ((d[0] - '0') * 10) + (d[1] - '0');
        if (two is >= 51 and <= 55)
        {
            return true;
        }

        int four = (two * 100) + ((d[2] - '0') * 10) + (d[3] - '0');
        return four is >= 2221 and <= 2720;
    }
}

/// <summary>Detects Meeza cards using configured BIN prefixes.</summary>
public sealed class MeezaDetector : IDetector
{
    /// <inheritdoc />
    public string Name => DetectorNames.Meeza;

    /// <inheritdoc />
    public IEnumerable<DetectorMatch> Detect(string text, DetectionOptions options)
    {
        ArgumentNullException.ThrowIfNull(text);
        ArgumentNullException.ThrowIfNull(options);
        if (options.MeezaBinPrefixes.Count == 0)
        {
            yield break;
        }

        foreach (DigitRun run in DigitRuns.Find(text))
        {
            ReadOnlySpan<char> digits = text.AsSpan(run.Start, run.Length);
            if (run.Length != 16 || !MatchesBin(digits, options.MeezaBinPrefixes) || !DigitRuns.LuhnValid(digits))
            {
                continue;
            }

            double confidence = CardConfidence.Score(text, run, options);
            if (confidence >= options.MinConfidence)
            {
                yield return new DetectorMatch(Name, run.Start, run.Length, DigitRuns.LastTwo(digits), confidence);
            }
        }
    }

    /// <summary>Returns true if <paramref name="digits"/> starts with any configured BIN.</summary>
    /// <param name="digits">Card digits.</param>
    /// <param name="bins">Configured BIN prefixes (digits only).</param>
    /// <returns>True on a prefix match.</returns>
    public static bool MatchesBin(ReadOnlySpan<char> digits, IReadOnlyList<string> bins)
    {
        foreach (string bin in bins)
        {
            if (bin.Length > 0 && digits.StartsWith(bin, StringComparison.Ordinal))
            {
                return true;
            }
        }

        return false;
    }
}

/// <summary>Shared confidence scoring for card detectors.</summary>
internal static class CardConfidence
{
    /// <summary>
    /// Base 0.7, plus 0.25 near card keywords, minus 0.5 near invoice or barcode keywords.
    /// </summary>
    /// <param name="text">Normalised text.</param>
    /// <param name="run">Digit run being scored.</param>
    /// <param name="options">Scan options.</param>
    /// <returns>Clamped confidence.</returns>
    internal static double Score(string text, DigitRun run, DetectionOptions options)
    {
        double confidence = 0.7;
        if (KeywordContext.HasKeywordNear(text, run.Start, run.Length, options.ContextWindow,
                KeywordContext.CardKeywords, options.RepairReversedRuns))
        {
            confidence += 0.25;
        }

        if (KeywordContext.HasKeywordNear(text, run.Start, run.Length, options.ContextWindow,
                KeywordContext.CommercialKeywords, options.RepairReversedRuns))
        {
            confidence -= 0.5;
        }

        return Math.Clamp(confidence, 0, 1);
    }
}
