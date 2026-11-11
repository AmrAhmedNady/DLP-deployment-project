// Dlp.Detection.Tests / DetectorTests.cs
// Purpose: unit tests of individual detectors and label resolution that are not covered by the
// shared JSON vectors: masking (only the last two digits leave the detector), canaries, Meeza BIN
// precedence, the character budget, and flag/threshold rules of LabelResolver.

using Dlp.Detection.Detectors;
using Dlp.Detection.Normalization;

namespace Dlp.Detection.Tests;

public class DetectorTests
{
    private static readonly DetectionOptions Options = new() { Today = new DateOnly(2026, 11, 11) };

    /// <summary>Matches expose only the last two characters of the value (REV7.2 section 9).</summary>
    [Fact]
    public void Nid_Match_IsMasked()
    {
        DetectorMatch match = Assert.Single(new EgyptianNidDetector().Detect("National ID: 29001011234567", Options));
        Assert.Equal("67", match.LastTwo);
        Assert.True(match.Confidence > 0.9);
    }

    /// <summary>NID structure: century, real past date and governorate.</summary>
    [Theory]
    [InlineData("29001011234567", true)]
    [InlineData("29002301234567", false)]
    [InlineData("30002291234567", true)]
    [InlineData("29002291234567", false)]
    [InlineData("32611121234567", false)]
    [InlineData("29001019934567", false)]
    public void Nid_Structure(string digits, bool valid) =>
        Assert.Equal(valid, EgyptianNidDetector.IsStructurallyValid(digits, Options.Today));

    /// <summary>A canary hit requires the hash from the bundle; the value itself is never configured.</summary>
    [Fact]
    public void Canary_MatchesHashedValue()
    {
        var options = new DetectionOptions
        {
            Today = Options.Today,
            CanarySha256 = new HashSet<string>(StringComparer.Ordinal) { CanaryMatcher.HashCandidate("29001011234567") },
        };
        Assert.Single(new CanaryMatcher().Detect("ref 29001011234567", options));
        Assert.Empty(new CanaryMatcher().Detect("ref 29001011234568", options));
    }

    /// <summary>Canary hash format is the server contract: lower-case hex SHA-256 of the ASCII digits.</summary>
    [Fact]
    public void Canary_HashFormat_IsStable() =>
        Assert.Equal(
            Convert.ToHexStringLower(System.Security.Cryptography.SHA256.HashData("29001011234567"u8)),
            CanaryMatcher.HashCandidate("29001011234567"));

    /// <summary>A number matching a configured Meeza BIN is counted as Meeza only.</summary>
    [Fact]
    public void Meeza_TakesPrecedenceOverCard()
    {
        var options = new DetectionOptions { Today = Options.Today, MeezaBinPrefixes = ["411111"] };
        const string Text = "card 4111111111111111";
        Assert.Single(new MeezaDetector().Detect(Text, options));
        Assert.Empty(new PaymentCardDetector().Detect(Text, options));
    }

    /// <summary>Meeza is inactive when no BIN list is configured (no guessed BINs).</summary>
    [Fact]
    public void Meeza_InactiveWithoutBins() =>
        Assert.Empty(new MeezaDetector().Detect("card 4111111111111111", Options));

    /// <summary>Secrets never reveal any characters.</summary>
    [Fact]
    public void Secret_Match_RevealsNothing()
    {
        DetectorMatch match = Assert.Single(new SecretsDetector().Detect("key: AKIAIOSFODNN7EXAMPLE", Options));
        Assert.Equal(string.Empty, match.LastTwo);
    }

    /// <summary>The per-file character budget stops analysis.</summary>
    [Fact]
    public void Analyzer_EnforcesCharacterBudget()
    {
        var analyzer = new TextAnalyzer(new DetectionOptions { Today = Options.Today, MaxCharactersPerFile = 20 });
        analyzer.AddSegment("National ID: 29001011234567 and more text");
        Assert.True(analyzer.BudgetExceeded);
        Assert.Empty(analyzer.Counts);
    }

    /// <summary>Thresholds map counts to labels; the default label is Internal.</summary>
    [Theory]
    [InlineData(0, Label.Internal)]
    [InlineData(4, Label.Internal)]
    [InlineData(5, Label.Confidential)]
    [InlineData(50, Label.Secret)]
    public void Label_FromNidCount(int nids, Label expected)
    {
        var counts = new Dictionary<string, int> { [DetectorNames.Nid] = nids };
        Assert.Equal(expected, LabelResolver.Resolve(counts, LabelThresholds.Default));
    }

    /// <summary>A flag raises the label but never lowers it.</summary>
    [Fact]
    public void Label_FlagOnlyRaises()
    {
        var many = new Dictionary<string, int> { [DetectorNames.Nid] = 60 };
        Assert.Equal(Label.Secret, LabelResolver.Resolve(many, LabelThresholds.Default, Label.Public));
        Assert.Equal(Label.Secret, LabelResolver.Resolve(new Dictionary<string, int>(), LabelThresholds.Default, Label.Secret));
    }

    /// <summary>A zero or negative threshold is ignored so a malformed bundle cannot label everything.</summary>
    [Fact]
    public void Label_ZeroThreshold_IsDisabled()
    {
        var thresholds = new LabelThresholds(new Dictionary<Label, IReadOnlyDictionary<string, int>>
        {
            [Label.Secret] = new Dictionary<string, int> { [DetectorNames.Nid] = 0 },
        });
        Assert.Equal(Label.Internal, LabelResolver.Resolve(new Dictionary<string, int>(), thresholds));
    }

    /// <summary>Normalised IBAN passes mod-97.</summary>
    [Fact]
    public void Iban_Mod97() =>
        Assert.Equal(1, EgyptianIbanDetector.Mod97(ArabicNormalizer.Normalize("EG38 0019 0005 0000 0000 2631 8000 2")));
}
