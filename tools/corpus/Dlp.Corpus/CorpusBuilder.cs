// Dlp.Corpus / CorpusBuilder.cs
// Purpose: builds the synthetic positive corpus (Arabic and English records containing NIDs, IBANs,
// mobiles and cards, including the evasions the normaliser must undo: Arabic-Indic and Persian
// digits, full-width digits, split digits, tatweel and diacritics in keywords, zero-width
// characters, space-separated lists) and the false-positive corpus (invoices and barcodes, invalid
// look-alikes). Every sample carries the detector counts it must produce, which the precision and
// recall harness in Dlp.Detection.Tests compares against.

using System.Globalization;
using System.Text;

namespace Dlp.Corpus;

/// <summary>One corpus document and the detector counts it must produce.</summary>
/// <param name="Name">Stable sample name.</param>
/// <param name="Text">Raw text (before normalisation).</param>
/// <param name="Expected">Expected accepted matches per detector name.</param>
/// <param name="IsFalsePositiveCorpus">True for samples from the false-positive corpus.</param>
public sealed record CorpusSample(string Name, string Text, IReadOnlyDictionary<string, int> Expected, bool IsFalsePositiveCorpus);

/// <summary>Builds the synthetic corpora.</summary>
public static class CorpusBuilder
{
    private static readonly string[] ArabicNames =
    [
        "أحمد سمير عبد الفتاح", "منى خالد إبراهيم", "يوسف طارق النجار", "سلمى عادل فهمي",
        "كريم وليد الشاذلي", "نور هشام عبد الرحمن", "عمر ياسر الدسوقي", "هالة مجدي سليمان",
    ];

    private static readonly string[] EnglishNames =
    [
        "Test Person Alpha", "Sample Employee Beta", "Fictitious Customer Gamma", "Synthetic Client Delta",
    ];

    /// <summary>Builds the positive corpus.</summary>
    /// <param name="seed">Random seed.</param>
    /// <param name="documents">Number of documents per template family.</param>
    /// <returns>Samples with expected counts.</returns>
    public static IReadOnlyList<CorpusSample> BuildPositive(int seed = 2026, int documents = 40)
    {
        var gen = new SyntheticIdentifiers(seed);
        var samples = new List<CorpusSample>();
        for (int i = 0; i < documents; i++)
        {
            samples.Add(ArabicRoster(gen, i));
            samples.Add(EnglishRecord(gen, i));
            samples.Add(ObfuscatedNids(gen, i));
            samples.Add(SpaceSeparatedList(gen, i));
        }

        return samples;
    }

    /// <summary>Builds the false-positive corpus: every expected count is zero.</summary>
    /// <param name="seed">Random seed.</param>
    /// <param name="documents">Number of documents per template family.</param>
    /// <returns>Samples that must produce no matches.</returns>
    public static IReadOnlyList<CorpusSample> BuildFalsePositive(int seed = 7, int documents = 40)
    {
        var gen = new SyntheticIdentifiers(seed);
        var samples = new List<CorpusSample>();
        for (int i = 0; i < documents; i++)
        {
            samples.Add(new CorpusSample($"fp-invoice-ar-{i:D3}", string.Create(CultureInfo.InvariantCulture,
                $"فاتورة رقم {gen.Digits(6)}\nباركود المنتج: {gen.ValidNid()}\nالإجمالي: {gen.Next(100, 9999)} جنيه"),
                Zero(), true));
            samples.Add(new CorpusSample($"fp-invoice-en-{i:D3}", string.Create(CultureInfo.InvariantCulture,
                $"Invoice no. {gen.Digits(6)}\nItem barcode: {gen.ValidNid()}\nSKU: {gen.Digits(8)} Qty: {gen.Next(1, 50)}"),
                Zero(), true));
            samples.Add(new CorpusSample($"fp-invalid-{i:D3}", string.Create(CultureInfo.InvariantCulture,
                $"Reference: {gen.InvalidNid()}\nAccount: {gen.InvalidIban()}\nPhone: {gen.InvalidMobile()}\nCard ref: {gen.InvalidVisa()}"),
                Zero(), true));
            samples.Add(new CorpusSample($"fp-tracking-{i:D3}", string.Create(CultureInfo.InvariantCulture,
                $"Tracking number: {gen.ValidNid()}\nOrder number: {gen.Digits(10)}\nSerial: {gen.Digits(12)}"),
                Zero(), true));
        }

        return samples;
    }

    /// <summary>Arabic employee roster: three NIDs and three mobiles in identity context.</summary>
    /// <param name="gen">Generator.</param>
    /// <param name="index">Document index.</param>
    /// <returns>Sample.</returns>
    private static CorpusSample ArabicRoster(SyntheticIdentifiers gen, int index)
    {
        var text = new StringBuilder("كشف الموظفين\n");
        for (int row = 0; row < 3; row++)
        {
            text.Append(CultureInfo.InvariantCulture,
                $"الاسم: {gen.Pick(ArabicNames)}، الرقم القومي: {gen.ValidNid()}، رقم الموبايل: {gen.ValidMobile()}\n");
        }

        return new CorpusSample($"pos-roster-ar-{index:D3}", text.ToString(), Counts(nid: 3, mobile: 3), false);
    }

    /// <summary>English customer record: NID, IBAN, mobile and card.</summary>
    /// <param name="gen">Generator.</param>
    /// <param name="index">Document index.</param>
    /// <returns>Sample.</returns>
    private static CorpusSample EnglishRecord(SyntheticIdentifiers gen, int index)
    {
        string iban = gen.ValidIban();
        string grouped = string.Join(' ', Enumerable.Range(0, (iban.Length + 3) / 4)
            .Select(k => iban.Substring(k * 4, Math.Min(4, iban.Length - (k * 4)))));
        string text = string.Create(CultureInfo.InvariantCulture,
            $"Customer: {gen.Pick(EnglishNames)}\nNational ID: {gen.ValidNid()}\nIBAN: {grouped}\nMobile: +2{gen.ValidMobile()}\nVisa card: {gen.ValidVisa()}\n");
        return new CorpusSample($"pos-record-en-{index:D3}", text, Counts(nid: 1, iban: 1, mobile: 1, card: 1), false);
    }

    /// <summary>
    /// NIDs written with the evasions the normaliser must undo: Arabic-Indic, Persian and
    /// full-width digits, single-character splits, tatweel and diacritics in the keyword,
    /// zero-width characters inside the number.
    /// </summary>
    /// <param name="gen">Generator.</param>
    /// <param name="index">Document index.</param>
    /// <returns>Sample.</returns>
    private static CorpusSample ObfuscatedNids(SyntheticIdentifiers gen, int index)
    {
        string a = gen.ValidNid();
        string b = gen.ValidNid();
        string c = gen.ValidNid();
        string d = gen.ValidNid();
        string e = gen.ValidNid();
        string text =
            $"الرقـــم القَوْمِي: {MapDigits(a, '\u0660')}\n" +
            $"رقم قومي: {MapDigits(b, '\u06F0')}\n" +
            $"National ID: {MapDigits(c, '\uFF10')}\n" +
            $"ID number: {d[..1]} {d[1..7]}-{d[7..9]} {d[9..]}\n" +
            $"الرقم القومي: {e[..5]}\u200B{e[5..10]}\u200C{e[10..]}\n";
        return new CorpusSample($"pos-obfuscated-{index:D3}", text, Counts(nid: 5), false);
    }

    /// <summary>A space-separated list of NIDs (each must be detected separately).</summary>
    /// <param name="gen">Generator.</param>
    /// <param name="index">Document index.</param>
    /// <returns>Sample.</returns>
    private static CorpusSample SpaceSeparatedList(SyntheticIdentifiers gen, int index)
    {
        string text = $"National IDs: {gen.ValidNid()} {gen.ValidNid()} {gen.ValidNid()}\n";
        return new CorpusSample($"pos-list-{index:D3}", text, Counts(nid: 3), false);
    }

    /// <summary>Maps ASCII digits to the digit block starting at <paramref name="zero"/>.</summary>
    /// <param name="digits">ASCII digits.</param>
    /// <param name="zero">Code point of zero in the target block.</param>
    /// <returns>Mapped string.</returns>
    private static string MapDigits(string digits, char zero) =>
        new(digits.Select(ch => (char)(zero + (ch - '0'))).ToArray());

    /// <summary>Builds an expected-count dictionary, omitting zero entries.</summary>
    /// <param name="nid">NID count.</param>
    /// <param name="iban">IBAN count.</param>
    /// <param name="mobile">Mobile count.</param>
    /// <param name="card">Card count.</param>
    /// <returns>Counts by detector name.</returns>
    private static Dictionary<string, int> Counts(int nid = 0, int iban = 0, int mobile = 0, int card = 0)
    {
        var counts = new Dictionary<string, int>(StringComparer.Ordinal);
        void Add(string name, int value)
        {
            if (value > 0)
            {
                counts[name] = value;
            }
        }

        Add("nid", nid);
        Add("iban", iban);
        Add("mobile", mobile);
        Add("card", card);
        return counts;
    }

    /// <summary>Empty expectation for false-positive samples.</summary>
    /// <returns>An empty dictionary.</returns>
    private static Dictionary<string, int> Zero() => new(StringComparer.Ordinal);
}
