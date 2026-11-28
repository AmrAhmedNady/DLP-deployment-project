// Dlp.Detection / Detectors/KeywordContext.cs
// Purpose: Arabic and English keyword dictionaries and the context-window lookup used to raise or
// lower detector confidence (REV7.2 4.2 "Keyword dictionaries"). All Arabic keywords are stored in
// normalised form (teh marbuta -> heh, alef variants -> alef) because they are matched against
// normalised text.

using System.Collections.Concurrent;

namespace Dlp.Detection.Detectors;

/// <summary>Keyword lists and context-window search.</summary>
public static class KeywordContext
{
    /// <summary>Keywords that indicate an identity number is nearby.</summary>
    public static readonly string[] IdentityKeywords =
    [
        "الرقم القومي", "رقم قومي", "بطاقه الرقم القومي", "رقم البطاقه",
        "بطاقه شخصيه", "تحقيق شخصيه", "هويه", "الهويه",
        "national id", "national number", "nid", "id number", "id no", "identity",
    ];

    /// <summary>Keywords that indicate a number is commercial, not personal (reduces confidence).</summary>
    public static readonly string[] CommercialKeywords =
    [
        "فاتوره", "رقم الفاتوره", "باركود", "كود المنتج", "رقم الطلب", "مسلسل", "رقم الشحنه",
        "invoice", "barcode", "sku", "order no", "order number", "serial", "tracking", "ean", "gtin",
    ];

    /// <summary>Keywords that indicate a payment card number.</summary>
    public static readonly string[] CardKeywords =
    [
        "بطاقه ائتمان", "كارت", "فيزا", "ماستر كارد", "ميزه", "رقم الكارت",
        "card", "visa", "mastercard", "credit", "debit", "meeza", "cvv", "expiry",
    ];

    /// <summary>Keywords that gate the tax registration number detector.</summary>
    public static readonly string[] TaxKeywords =
    [
        "رقم التسجيل الضريبي", "البطاقه الضريبيه", "الرقم الضريبي", "ضريبي",
        "tax id", "tax registration", "tax number", "tin",
    ];

    /// <summary>Keywords that gate the passport detector.</summary>
    public static readonly string[] PassportKeywords =
    [
        "جواز سفر", "جواز السفر", "رقم الجواز", "passport",
    ];

    /// <summary>Reversed forms of the (fixed) Arabic keywords, computed once.</summary>
    private static readonly ConcurrentDictionary<string, string> ReversedKeywords = new(StringComparer.Ordinal);

    /// <summary>
    /// Returns true if any keyword appears within <paramref name="window"/> characters before or
    /// after the span [start, start+length). Comparison is ordinal and case-insensitive for
    /// ASCII; when <paramref name="includeReversed"/> is true, reversed Arabic keywords are also
    /// tried to cope with visual-order PDF text.
    /// </summary>
    /// <param name="text">Normalised text.</param>
    /// <param name="start">Start of the match.</param>
    /// <param name="length">Length of the match.</param>
    /// <param name="window">Characters inspected on each side.</param>
    /// <param name="keywords">Keyword list to search for.</param>
    /// <param name="includeReversed">Also search for reversed keywords.</param>
    /// <returns>True when at least one keyword is found in the window.</returns>
    public static bool HasKeywordNear(
        string text, int start, int length, int window, IReadOnlyList<string> keywords, bool includeReversed)
    {
        ArgumentNullException.ThrowIfNull(text);
        ArgumentNullException.ThrowIfNull(keywords);

        int from = Math.Max(0, start - window);
        int to = Math.Min(text.Length, start + length + window);
        ReadOnlySpan<char> context = text.AsSpan(from, to - from);

        foreach (string keyword in keywords)
        {
            if (ContainsWord(context, keyword))
            {
                return true;
            }

            if (includeReversed && ContainsArabic(keyword) && ContainsWord(context, ReversedKeywords.GetOrAdd(keyword, Reverse)))
            {
                return true;
            }
        }

        return false;
    }

    /// <summary>
    /// Case-insensitive search that only accepts occurrences delimited by non-letters on both
    /// sides, so "nid" does not match inside "unidentified" and "tin" not inside "testing".
    /// </summary>
    /// <param name="context">Text to search.</param>
    /// <param name="keyword">Keyword to find.</param>
    /// <returns>True when a whole-word occurrence exists.</returns>
    internal static bool ContainsWord(ReadOnlySpan<char> context, string keyword)
    {
        // Arabic attaches prefixes (و، ب، ال) and suffixes to words, so Arabic keywords are
        // matched as substrings; whole-word matching applies to Latin keywords only.
        if (ContainsArabic(keyword))
        {
            return context.Contains(keyword, StringComparison.Ordinal);
        }

        int offset = 0;
        while (offset < context.Length)
        {
            int index = context[offset..].IndexOf(keyword, StringComparison.OrdinalIgnoreCase);
            if (index < 0)
            {
                return false;
            }

            int absolute = offset + index;
            int end = absolute + keyword.Length;
            bool leftOk = absolute == 0 || !char.IsLetter(context[absolute - 1]);
            bool rightOk = end >= context.Length || !char.IsLetter(context[end]);
            if (leftOk && rightOk)
            {
                return true;
            }

            offset = absolute + 1;
        }

        return false;
    }

    /// <summary>Returns true if the string contains at least one Arabic letter.</summary>
    /// <param name="s">String to inspect.</param>
    /// <returns>True when an Arabic-block character is present.</returns>
    internal static bool ContainsArabic(string s)
    {
        foreach (char c in s)
        {
            if (c is >= '\u0600' and <= '\u06FF')
            {
                return true;
            }
        }

        return false;
    }

    /// <summary>Reverses a string by UTF-16 code unit (sufficient for BMP Arabic letters).</summary>
    /// <param name="s">String to reverse.</param>
    /// <returns>The reversed string.</returns>
    internal static string Reverse(string s)
    {
        char[] chars = s.ToCharArray();
        Array.Reverse(chars);
        return new string(chars);
    }
}
