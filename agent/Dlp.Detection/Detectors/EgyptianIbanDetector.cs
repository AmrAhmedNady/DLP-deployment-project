// Dlp.Detection / Detectors/EgyptianIbanDetector.cs
// Purpose: Egyptian IBAN detector (REV7.2 4.2): "EG", two check digits and 25 digits (29
// characters), validated with ISO 13616 mod-97 == 1. Spaces between digit groups are already
// removed by the normaliser.

namespace Dlp.Detection.Detectors;

/// <summary>Detects Egyptian IBANs.</summary>
public sealed class EgyptianIbanDetector : IDetector
{
    private const int DigitCount = 27;

    /// <inheritdoc />
    public string Name => DetectorNames.Iban;

    /// <inheritdoc />
    public IEnumerable<DetectorMatch> Detect(string text, DetectionOptions options)
    {
        ArgumentNullException.ThrowIfNull(text);
        ArgumentNullException.ThrowIfNull(options);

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

            int end = i + 2 + DigitCount;
            if (!AllDigits(text.AsSpan(i + 2, DigitCount)) || (end < text.Length && char.IsAsciiDigit(text[end])))
            {
                continue;
            }

            ReadOnlySpan<char> iban = text.AsSpan(i, 2 + DigitCount);
            if (Mod97(iban) == 1)
            {
                yield return new DetectorMatch(Name, i, iban.Length, DigitRuns.LastTwo(iban), 0.9);
                i = end - 1;
            }
        }
    }

    /// <summary>Returns true if every character is an ASCII digit.</summary>
    /// <param name="s">Characters to test.</param>
    /// <returns>True when all are digits.</returns>
    private static bool AllDigits(ReadOnlySpan<char> s)
    {
        foreach (char c in s)
        {
            if (!char.IsAsciiDigit(c))
            {
                return false;
            }
        }

        return true;
    }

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
