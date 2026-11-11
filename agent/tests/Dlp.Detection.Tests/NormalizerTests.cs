// Dlp.Detection.Tests / NormalizerTests.cs
// Purpose: verifies every normalisation step of REV7.2 4.1 step 3 (NFKC, invisible characters,
// letter unification, digit mapping, separator collapsing) and the rule that keeps a
// space-separated list of complete numbers apart.

using Dlp.Detection.Normalization;

namespace Dlp.Detection.Tests;

public class NormalizerTests
{
    /// <summary>Arabic-Indic, Persian and full-width digits all become ASCII digits.</summary>
    [Theory]
    [InlineData("٠١٢٣٤٥٦٧٨٩", "0123456789")]
    [InlineData("۰۱۲۳۴۵۶۷۸۹", "0123456789")]
    [InlineData("０１２３４５６７８９", "0123456789")]
    public void Digits_AreMappedToAscii(string input, string expected) =>
        Assert.Equal(expected, ArabicNormalizer.Normalize(input));

    /// <summary>Tatweel, harakat and zero-width or bidi controls are removed.</summary>
    [Fact]
    public void Invisible_AndDecorative_AreRemoved()
    {
        Assert.Equal("الرقم القومي", ArabicNormalizer.Normalize("الرقـــم القَوْمِي"));
        Assert.Equal("12345", ArabicNormalizer.Normalize("1\u200B2\u200C3\u202E4\u20665"));
    }

    /// <summary>Alef variants, teh marbuta and alef maqsura are unified.</summary>
    [Fact]
    public void Letters_AreUnified()
    {
        Assert.Equal("احمد", ArabicNormalizer.Normalize("أحمد"));
        Assert.Equal("اسلام", ArabicNormalizer.Normalize("إسلام"));
        Assert.Equal("بطاقه", ArabicNormalizer.Normalize("بطاقة"));
        Assert.Equal("مصطفي", ArabicNormalizer.Normalize("مصطفى"));
    }

    /// <summary>Arabic presentation forms are folded back by NFKC.</summary>
    [Fact]
    public void PresentationForms_AreFolded() =>
        Assert.Equal("لا", ArabicNormalizer.Normalize("\uFEFB"));

    /// <summary>Single separators inside numbers are removed.</summary>
    [Theory]
    [InlineData("2900 1011 2345 67", "29001011234567")]
    [InlineData("4111-1111-1111-1111", "4111111111111111")]
    [InlineData("2 900101-12 34567", "29001011234567")]
    public void SingleSeparators_BetweenDigits_AreRemoved(string input, string expected) =>
        Assert.Equal(expected, ArabicNormalizer.Normalize(input));

    /// <summary>A space-separated list of complete 14-digit numbers is not merged.</summary>
    [Fact]
    public void CompleteNumbers_StaySeparated() =>
        Assert.Equal("29001011234567 30502021234561", ArabicNormalizer.Normalize("29001011234567 30502021234561"));

    /// <summary>Two or more separators keep numbers apart, and line breaks are never removed.</summary>
    [Fact]
    public void MultipleSeparators_AndLineBreaks_AreKept()
    {
        Assert.Equal("12 - 34", ArabicNormalizer.Normalize("12 - 34"));
        Assert.Equal("12\n34", ArabicNormalizer.Normalize("12\n34"));
        Assert.Equal("a b", ArabicNormalizer.Normalize("a    b"));
    }

    /// <summary>Normalisation of a large hostile input finishes quickly (linear time).</summary>
    [Fact]
    public void LargeInput_IsLinear()
    {
        string hostile = string.Concat(Enumerable.Repeat("1 ", 500_000));
        var watch = System.Diagnostics.Stopwatch.StartNew();
        _ = ArabicNormalizer.Normalize(hostile);
        Assert.True(watch.Elapsed < TimeSpan.FromSeconds(5));
    }
}
