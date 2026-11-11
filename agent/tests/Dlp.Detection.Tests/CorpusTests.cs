// Dlp.Detection.Tests / CorpusTests.cs
// Purpose: precision and recall harness (IMPL A1 exit criterion) over the synthetic corpora from
// tools/corpus. Per detector: tp = min(expected, found), fp = max(0, found - expected),
// fn = max(0, expected - found), summed over all samples. Rates are asserted rather than exact
// zero errors because reversed-run repair can produce rare false positives by design.

using Dlp.Corpus;

namespace Dlp.Detection.Tests;

public class CorpusTests
{
    private const double MinimumRate = 0.95;
    private static readonly DetectionOptions Options = new() { Today = new DateOnly(2026, 11, 11) };

    /// <summary>NID, IBAN, mobile and card precision and recall are at least 95%.</summary>
    /// <param name="detector">Detector name.</param>
    [Theory]
    [InlineData(DetectorNames.Nid)]
    [InlineData(DetectorNames.Iban)]
    [InlineData(DetectorNames.Mobile)]
    [InlineData(DetectorNames.Card)]
    public void PrecisionAndRecall_MeetTarget(string detector)
    {
        long tp = 0, fp = 0, fn = 0;
        foreach (CorpusSample sample in CorpusBuilder.BuildPositive().Concat(CorpusBuilder.BuildFalsePositive()))
        {
            var analyzer = new TextAnalyzer(Options);
            analyzer.AddSegment(sample.Text);
            int expected = sample.Expected.GetValueOrDefault(detector);
            int found = analyzer.Counts.GetValueOrDefault(detector);
            tp += Math.Min(expected, found);
            fp += Math.Max(0, found - expected);
            fn += Math.Max(0, expected - found);
        }

        double precision = tp + fp == 0 ? 1 : (double)tp / (tp + fp);
        double recall = tp + fn == 0 ? 1 : (double)tp / (tp + fn);
        Assert.True(precision >= MinimumRate, $"{detector} precision {precision:P1} (tp={tp}, fp={fp})");
        Assert.True(recall >= MinimumRate, $"{detector} recall {recall:P1} (tp={tp}, fn={fn})");
    }

    /// <summary>The corpus generator is deterministic for a seed.</summary>
    [Fact]
    public void Corpus_IsDeterministic() =>
        Assert.Equal(CorpusBuilder.BuildPositive()[5].Text, CorpusBuilder.BuildPositive()[5].Text);
}
