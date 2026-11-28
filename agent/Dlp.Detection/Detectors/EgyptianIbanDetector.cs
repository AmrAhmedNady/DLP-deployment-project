// Dlp.Detection / Detectors/EgyptianIbanDetector.cs
// Purpose: Egyptian IBAN detector (REV7.2 4.2): "EG", two check digits and 25 digits (29
// characters), validated with ISO 13616 mod-97 == 1. The printed form groups the IBAN in blocks
// of four ("EG38 0019 0005 ..."); the normaliser stops joining groups once a number reaches card
// length, so this detector joins single separators itself, including one after "EG".

namespace Dlp.Detection.Detectors;

/// <summary>Detects Egyptian IBANs.</summary>
public sealed class EgyptianIbanDetector : IDetector
{
    private const int DigitCount = 27;
    private const double Confidence = 0.9;

    /// <inheritdoc />
    public string Name => DetectorNames.Iban;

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
        Span<char> iban = stackalloc char[2 + DigitCount];
        for (int i = 0; i + 2 + DigitCount <= text.Length; i++)
        {
            if ((text[i] | 0x20) != 'e' || (text[i + 1] | 0x20) != 'g')
            {
                continue;
            }

            if (i > 0 && char.IsAsciiLetter(text[i - 1]))
            {
                continue;
            }

            iban[0] = text[i];
            iban[1] = text[i + 1];
            int end = ReadDigits(text, i + 2, iban[2..]);
            if (end < 0 || Mod97(iban) != 1)
            {
                continue;
            }

            results.Add(new DetectorMatch(Name, i, end - i, DigitRuns.LastTwo(iban), Confidence));
            i = end - 1;
        }

        return results;
    }

    /// <summary>
    /// Reads exactly <paramref name="digits"/>.Length digits starting at <paramref name="start"/>,
    /// skipping single separators between them (and one directly after "EG").
    /// </summary>
    /// <param name="text">Normalised text.</param>
    /// <param name="start">Index just after "EG".</param>
    /// <param name="digits">Receives the digits.</param>
    /// <returns>Index after the last digit, or -1 when the text is not a complete IBAN.</returns>
    private static int ReadDigits(string text, int start, Span<char> digits)
    {
        int i = start;
        if (i + 1 < text.Length && IsGroupSeparator(text[i]) && char.IsAsciiDigit(text[i + 1]))
        {
            i++;
        }

        int count = 0;
        while (count < digits.Length && i < text.Length)
        {
            char c = text[i];
            if (char.IsAsciiDigit(c))
            {
                digits[count++] = c;
                i++;
            }
            else if (count > 0 && IsGroupSeparator(c) && i + 1 < text.Length && char.IsAsciiDigit(text[i + 1]))
            {
                i++;
            }
            else
            {
                break;
            }
        }

        bool longer = i < text.Length && char.IsAsciiDigit(text[i]);
        return count == digits.Length && !longer ? i : -1;
    }

    /// <summary>Separators used between IBAN groups.</summary>
    /// <param name="c">Character.</param>
    /// <returns>True for space or hyphen.</returns>
    private static bool IsGroupSeparator(char c) => c is ' ' or '-';

    /// <summary>
    /// Computes the ISO 13616 remainder: the first four characters are moved to the end, letters
    /// are replaced by two-digit numbers (A=10 ... Z=35) and the result is reduced modulo 97.
    /// </summary>
    /// <param name="iban">IBAN without spaces.</param>
    /// <returns>Remainder modulo 97 (valid IBANs give 1).</returns>
    public static int Mod97(ReadOnlySpan<char> iban)
    {
        int remainder = 0;
        for (int k = 0; k < iban.Length; k++)
        {
            char c = iban[(k + 4) % iban.Length];
            if (char.IsAsciiDigit(c))
            {
                remainder = ((remainder * 10) + (c - '0')) % 97;
            }
            else if (char.IsAsciiLetter(c))
            {
                int value = char.ToUpperInvariant(c) - 'A' + 10;
                remainder = ((remainder * 100) + value) % 97;
            }
            else
            {
                return -1;
            }
        }

        return remainder;
    }
}
