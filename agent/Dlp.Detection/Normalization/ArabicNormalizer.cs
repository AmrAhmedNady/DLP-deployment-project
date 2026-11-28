// Dlp.Detection / Normalization/ArabicNormalizer.cs
// Purpose: Arabic and Unicode normalisation (REV7.2 section 4.1 step 3). Every detector runs on the
// output of this class, so evasions such as presentation forms, tatweel, zero-width characters,
// Arabic-Indic digits or digits split by spaces and dashes are removed before matching.
// Security: pure function, linear time in the input length, no regular expressions (no ReDoS).

using System.Text;

namespace Dlp.Detection.Normalization;

/// <summary>
/// Normalises Arabic and English text for detection. The transformation is lossy by design: the
/// output is only ever used for matching and is never stored or transmitted.
/// </summary>
public static class ArabicNormalizer
{
    /// <summary>
    /// Normalises <paramref name="input"/> in the order defined by REV7.2: NFKC, removal of
    /// invisible and decorative characters, letter unification, digit conversion, collapsing of
    /// single separators between digits, and collapsing of repeated spaces.
    /// </summary>
    /// <param name="input">Raw extracted text. May be empty.</param>
    /// <returns>Normalised text suitable for detectors.</returns>
    public static string Normalize(string input)
    {
        ArgumentNullException.ThrowIfNull(input);
        if (input.Length == 0)
        {
            return string.Empty;
        }

        // NFKC maps Arabic presentation forms (U+FB50..U+FDFF, U+FE70..U+FEFF) back to base
        // letters and full-width digits to ASCII.
        string nfkc = input.IsNormalized(NormalizationForm.FormKC)
            ? input
            : input.Normalize(NormalizationForm.FormKC);

        var mapped = new StringBuilder(nfkc.Length);
        foreach (char c in nfkc)
        {
            if (IsRemovable(c))
            {
                continue;
            }

            mapped.Append(MapChar(c));
        }

        return CollapseSeparators(mapped);
    }

    /// <summary>
    /// Returns true for characters that carry no meaning for detection and are commonly used to
    /// split identifiers: tatweel, harakat, Quranic marks, zero-width and bidirectional controls.
    /// </summary>
    /// <param name="c">Character to test.</param>
    /// <returns>True if the character must be dropped.</returns>
    internal static bool IsRemovable(char c) => c switch
    {
        '\u0640' => true,                          // tatweel
        >= '\u064B' and <= '\u065F' => true,       // harakat and other combining marks
        '\u0670' => true,                          // superscript alef
        >= '\u06D6' and <= '\u06ED' => true,       // Quranic annotation marks
        >= '\u200B' and <= '\u200F' => true,       // zero-width space/joiners, LRM, RLM
        >= '\u202A' and <= '\u202E' => true,       // bidi embeddings and overrides
        >= '\u2066' and <= '\u2069' => true,       // bidi isolates
        '\u2060' => true,                          // word joiner
        '\u061C' => true,                          // Arabic letter mark
        '\uFEFF' => true,                          // byte order mark / zero-width no-break space
        '\u00AD' => true,                          // soft hyphen
        _ => false,
    };

    /// <summary>
    /// Maps letter variants to a single form and non-ASCII digits to ASCII digits.
    /// </summary>
    /// <param name="c">Character to map.</param>
    /// <returns>The unified character.</returns>
    internal static char MapChar(char c) => c switch
    {
        '\u0622' or '\u0623' or '\u0625' or '\u0671' => '\u0627', // alef variants -> alef
        '\u0629' => '\u0647',                                      // teh marbuta -> heh
        '\u0649' or '\u06CC' => '\u064A',                          // alef maqsura, Farsi yeh -> yeh
        '\u06A9' => '\u0643',                                      // Farsi keheh -> kaf
        >= '\u0660' and <= '\u0669' => (char)('0' + (c - '\u0660')), // Arabic-Indic digits
        >= '\u06F0' and <= '\u06F9' => (char)('0' + (c - '\u06F0')), // Persian digits
        '\u00A0' or '\u2007' or '\u202F' => ' ',                   // no-break spaces
        _ => c,
    };

    /// <summary>
    /// Returns true for characters that may be used as a single separator inside a number:
    /// space, hyphen variants, dot and the Arabic decimal and thousands separators.
    /// Tabs and line breaks are deliberately excluded so table cells are never merged.
    /// </summary>
    /// <param name="c">Character to test.</param>
    /// <returns>True if the character is a digit separator.</returns>
    internal static bool IsDigitSeparator(char c) =>
        c is ' ' or '-' or '.' or '\u2010' or '\u2011' or '\u2012' or '\u2013' or '\u2014'
            or '\u2015' or '\u2212' or '\u066B' or '\u066C';

    /// <summary>
    /// Digit-group length at which a group is treated as a complete number. A separator between
    /// two such groups (for example a space-separated list of 14-digit NIDs) is kept, otherwise the
    /// list would merge into one long run and no identifier in it would be detected.
    /// </summary>
    internal const int CompleteNumberLength = 10;

    /// <summary>
    /// Digit count at which a number is already a complete card or national ID (cards have at
    /// least 13 digits, NIDs 14). A separator next to such a number is never removed, so a row
    /// number, year or CVV written beside it cannot change its length.
    /// </summary>
    internal const int CompleteIdentifierLength = 13;

    /// <summary>
    /// Removes a single separator character found between two ASCII digits and collapses runs
    /// of spaces to one space. Only single separators are removed, which joins "2900 1011 234567"
    /// or "4111 1111 1111 1111" while keeping numbers separated by two or more characters apart.
    /// A separator is kept when it separates two complete numbers rather than splitting one:
    /// between two groups of at least <see cref="CompleteNumberLength"/> digits, after
    /// <see cref="CompleteIdentifierLength"/> joined digits, or before a group of that length.
    /// Grouped IBANs exceed that length, so the IBAN detector joins its own groups.
    /// </summary>
    /// <param name="text">Mapped text.</param>
    /// <returns>Final normalised string.</returns>
    private static string CollapseSeparators(StringBuilder text)
    {
        var output = new StringBuilder(text.Length);
        int length = text.Length;
        int leftRun = 0;
        for (int i = 0; i < length; i++)
        {
            char c = text[i];
            if (IsDigitSeparator(c)
                && i > 0 && i + 1 < length
                && char.IsAsciiDigit(text[i - 1]) && char.IsAsciiDigit(text[i + 1])
                && !SeparatesCompleteNumbers(leftRun, DigitRunFrom(text, i + 1)))
            {
                // leftRun keeps counting: digits joined across a removed separator form one group.
                continue;
            }

            leftRun = char.IsAsciiDigit(c) ? leftRun + 1 : 0;

            if (c == ' ' && output.Length > 0 && output[^1] == ' ')
            {
                continue;
            }

            output.Append(c);
        }

        return output.ToString();
    }

    /// <summary>True when a separator between these digit groups must be kept.</summary>
    /// <param name="left">Digits joined so far on the left.</param>
    /// <param name="right">Digits on the right, capped at <see cref="CompleteIdentifierLength"/>.</param>
    /// <returns>True to keep the separator.</returns>
    private static bool SeparatesCompleteNumbers(int left, int right) =>
        left >= CompleteIdentifierLength
        || right >= CompleteIdentifierLength
        || (left >= CompleteNumberLength && right >= CompleteNumberLength);

    /// <summary>
    /// Counts consecutive ASCII digits starting at <paramref name="start"/>, stopping at
    /// <see cref="CompleteIdentifierLength"/> (only the thresholds matter, which keeps the overall
    /// normalisation linear).
    /// </summary>
    /// <param name="text">Mapped text.</param>
    /// <param name="start">First index to inspect.</param>
    /// <returns>Digit count, capped at <see cref="CompleteIdentifierLength"/>.</returns>
    private static int DigitRunFrom(StringBuilder text, int start)
    {
        int count = 0;
        while (start + count < text.Length && count < CompleteIdentifierLength && char.IsAsciiDigit(text[start + count]))
        {
            count++;
        }

        return count;
    }
}
