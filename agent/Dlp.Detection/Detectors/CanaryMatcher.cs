// Dlp.Detection / Detectors/CanaryMatcher.cs
// Purpose: hashed content canaries (REV7.2 4.2 and 4.5). The SHA-256 of every normalised 14-digit
// candidate is compared with the canary hash list from the signed bundle. Canary values are never
// present in clear text on the endpoint; a hit is a confirmed leak (risk score 100).

using System.Security.Cryptography;
using System.Text;

namespace Dlp.Detection.Detectors;

/// <summary>Matches 14-digit candidates against hashed canaries.</summary>
public sealed class CanaryMatcher : IDetector
{
    /// <inheritdoc />
    public string Name => DetectorNames.Canary;

    /// <inheritdoc />
    public IEnumerable<DetectorMatch> Detect(string text, DetectionOptions options)
    {
        ArgumentNullException.ThrowIfNull(text);
        ArgumentNullException.ThrowIfNull(options);
        if (options.CanarySha256.Count == 0)
        {
            return [];
        }

        var results = new List<DetectorMatch>();
        Span<char> reversed = stackalloc char[14];
        foreach (DigitRun run in DigitRuns.Find(text))
        {
            if (run.Length != 14)
            {
                continue;
            }

            ReadOnlySpan<char> digits = text.AsSpan(run.Start, run.Length);
            bool hit = options.CanarySha256.Contains(HashCandidate(digits));
            if (!hit && options.RepairReversedRuns)
            {
                // Visual-order PDF output reverses digit runs (same repair as the NID detector).
                digits.CopyTo(reversed);
                reversed.Reverse();
                hit = options.CanarySha256.Contains(HashCandidate(reversed));
            }

            if (hit)
            {
                results.Add(new DetectorMatch(Name, run.Start, run.Length, string.Empty, 1.0));
            }
        }

        return results;
    }

    /// <summary>
    /// Computes the canary hash: lower-case hex SHA-256 of the ASCII digits. This format is a
    /// contract with the server (which stores hashed canaries in the bundle) and must not change.
    /// </summary>
    /// <param name="digits">Normalised ASCII digits (at most 64).</param>
    /// <returns>64-character lower-case hex string.</returns>
    public static string HashCandidate(ReadOnlySpan<char> digits)
    {
        if (digits.Length > 64)
        {
            throw new ArgumentOutOfRangeException(nameof(digits), "Canary candidates are short digit runs.");
        }

        Span<byte> ascii = stackalloc byte[digits.Length];
        int written = Encoding.ASCII.GetBytes(digits, ascii);
        Span<byte> hash = stackalloc byte[SHA256.HashSizeInBytes];
        SHA256.HashData(ascii[..written], hash);
        return Convert.ToHexStringLower(hash);
    }
}
