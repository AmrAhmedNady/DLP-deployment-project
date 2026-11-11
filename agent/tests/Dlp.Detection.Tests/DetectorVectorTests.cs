// Dlp.Detection.Tests / DetectorVectorTests.cs
// Purpose: runs the shared detector vectors in tools/test-vectors/detectors/*.json through the
// full normalise-and-detect path and asserts exact per-detector counts. The same files can be used
// by any other implementation (for example a server-side re-scan) to stay consistent.

using System.Globalization;
using System.Text.Json;

namespace Dlp.Detection.Tests;

public class DetectorVectorTests
{
    /// <summary>Supplies (file, case name) pairs from every vector file copied to the output.</summary>
    /// <returns>Theory data.</returns>
    public static TheoryData<string, string> Cases()
    {
        var data = new TheoryData<string, string>();
        foreach (string file in VectorFiles())
        {
            using JsonDocument doc = JsonDocument.Parse(File.ReadAllBytes(file));
            foreach (JsonElement item in doc.RootElement.GetProperty("cases").EnumerateArray())
            {
                data.Add(Path.GetFileName(file), item.GetProperty("name").GetString()!);
            }
        }

        return data;
    }

    /// <summary>Each vector produces exactly its expected counts.</summary>
    /// <param name="file">Vector file name.</param>
    /// <param name="name">Case name.</param>
    [Theory]
    [MemberData(nameof(Cases))]
    public void Vector_ProducesExpectedCounts(string file, string name)
    {
        using JsonDocument doc = JsonDocument.Parse(File.ReadAllBytes(Path.Combine(VectorDirectory, file)));
        DateOnly today = DateOnly.ParseExact(doc.RootElement.GetProperty("today").GetString()!, "yyyy-MM-dd", CultureInfo.InvariantCulture);
        JsonElement item = doc.RootElement.GetProperty("cases").EnumerateArray()
            .Single(c => c.GetProperty("name").GetString() == name);

        var analyzer = new TextAnalyzer(new DetectionOptions { Today = today });
        analyzer.AddSegment(item.GetProperty("text").GetString()!);

        var expected = item.GetProperty("expected").EnumerateObject().ToDictionary(p => p.Name, p => p.Value.GetInt32());
        Assert.Equal(
            expected.OrderBy(kv => kv.Key, StringComparer.Ordinal),
            analyzer.Counts.OrderBy(kv => kv.Key, StringComparer.Ordinal));
    }

    /// <summary>Directory the vectors are copied to by the test project.</summary>
    private static string VectorDirectory => Path.Combine(AppContext.BaseDirectory, "vectors");

    /// <summary>Lists the vector files.</summary>
    /// <returns>Absolute paths.</returns>
    private static string[] VectorFiles() =>
        Directory.Exists(VectorDirectory) ? Directory.GetFiles(VectorDirectory, "*.json") : [];
}
