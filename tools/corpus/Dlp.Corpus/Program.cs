// Dlp.Corpus / Program.cs
// Purpose: command-line entry point that writes the synthetic corpora to disk for manual review or
// for the Python detector mirror: one UTF-8 text file per sample plus expected.json with the
// expected detector counts. Usage: dotnet run --project tools/corpus/Dlp.Corpus -- <output-dir>

using System.Text;
using System.Text.Json;
using Dlp.Corpus;

if (args.Length != 1)
{
    Console.Error.WriteLine("Usage: Dlp.Corpus <output-directory>");
    return 2;
}

string output = Path.GetFullPath(args[0]);
Directory.CreateDirectory(output);
var all = CorpusBuilder.BuildPositive().Concat(CorpusBuilder.BuildFalsePositive()).ToList();
var expected = new SortedDictionary<string, IReadOnlyDictionary<string, int>>(StringComparer.Ordinal);
foreach (CorpusSample sample in all)
{
    File.WriteAllText(Path.Combine(output, sample.Name + ".txt"), sample.Text, new UTF8Encoding(false));
    expected[sample.Name] = sample.Expected;
}

File.WriteAllText(Path.Combine(output, "expected.json"),
    JsonSerializer.Serialize(expected, new JsonSerializerOptions { WriteIndented = true }), new UTF8Encoding(false));
Console.WriteLine($"Wrote {all.Count} samples to {output}");
return 0;
