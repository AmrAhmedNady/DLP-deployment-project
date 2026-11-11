// Dlp.Detection / Detectors/DigitRuns.cs
// Purpose: linear scanner that finds maximal runs of ASCII digits in normalised text. Numeric
// detectors (NID, cards, mobile) use it instead of regular expressions, which keeps detection
// time strictly linear and immune to regular-expression denial of service.

namespace Dlp.Detection.Detectors;

/// <summary>A maximal run of ASCII digits.</summary>
/// <param name="Start">Offset of the first digit.</param>
/// <param name="Length">Number of digits.</param>
public readonly record struct DigitRun(int Start, int Length);

/// <summary>Finds digit runs in text.</summary>
public static class DigitRuns
{
    /// <summary>
    /// Enumerates every maximal run of ASCII digits in <paramref name="text"/>.
    /// </summary>
    /// <param name="text">Normalised text.</param>
    /// <returns>Runs in order of appearance.</returns>
    public static IEnumerable<DigitRun> Find(string text)
    {
        ArgumentNullException.ThrowIfNull(text);
        int i = 0;
        while (i < text.Length)
        {
            if (!char.IsAsciiDigit(text[i]))
            {
                i++;
                continue;
            }

            int start = i;
            while (i < text.Length && char.IsAsciiDigit(text[i]))
            {
                i++;
            }

            yield return new DigitRun(start, i - start);
        }
    }

    /// <summary>Validates a digit string with the Luhn (mod 10) algorithm.</summary>
    /// <param name="digits">ASCII digits only.</param>
    /// <returns>True if the checksum is valid.</returns>
    public static bool LuhnValid(ReadOnlySpan<char> digits)
    {
        int sum = 0;
        bool doubleIt = false;
        for (int i = digits.Length - 1; i >= 0; i--)
        {
            int d = digits[i] - '0';
            if (d is < 0 or > 9)
            {
                return false;
            }

            if (doubleIt)
            {
                d *= 2;
                if (d > 9)
                {
                    d -= 9;
                }
            }

            sum += d;
            doubleIt = !doubleIt;
        }

        return digits.Length > 0 && sum % 10 == 0;
    }

    /// <summary>Returns the last two characters of a value for masked reporting.</summary>
    /// <param name="value">Matched value.</param>
    /// <returns>Up to two trailing characters.</returns>
    public static string LastTwo(ReadOnlySpan<char> value) =>
        value.Length >= 2 ? new string(value[^2..]) : string.Empty;
}
