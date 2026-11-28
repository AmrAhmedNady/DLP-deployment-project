// Dlp.Detection / Detectors/SecretsDetector.cs
// Purpose: credential and secret detector with rules adapted from gitleaks (MIT licence, REV7.2
// 4.2): AWS access key IDs, GitHub tokens, JWTs, PEM private key headers and .env KEY=VALUE pairs
// whose key name suggests a secret and whose value has high Shannon entropy.
// Security: every expression uses RegexOptions.NonBacktracking (guaranteed linear time) and a
// match timeout, so a crafted document cannot stall the worker through regex backtracking.

using System.Text.RegularExpressions;

namespace Dlp.Detection.Detectors;

/// <summary>Detects secrets and credentials.</summary>
public sealed class SecretsDetector : IDetector
{
    private const double EntropyThreshold = 3.5;
    private const double EnvConfidence = 0.75;
    private const RegexOptions Options = RegexOptions.NonBacktracking | RegexOptions.CultureInvariant;
    private static readonly TimeSpan Timeout = TimeSpan.FromSeconds(2);

    private static readonly Regex AwsAccessKey =
        new(@"\b(?:AKIA|ASIA|ABIA|ACCA)[A-Z0-9]{16}\b", Options, Timeout);

    private static readonly Regex GitHubToken =
        new(@"\b(?:gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{82})\b", Options, Timeout);

    private static readonly Regex Jwt =
        new(@"\beyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}", Options, Timeout);

    private static readonly Regex PemPrivateKey =
        new(@"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----", Options, Timeout);

    private static readonly Regex EnvAssignment =
        new(@"^[ \t]*(?:export[ \t]+)?([A-Za-z_][A-Za-z0-9_]{1,63})[ \t]*[=:][ \t]*[""']?([^\s""'#]{16,256})",
            Options | RegexOptions.Multiline, Timeout);

    /// <summary>Key-name fragments that mark an assignment as a likely secret.</summary>
    private static readonly string[] SecretKeyHints =
    [
        "SECRET", "TOKEN", "PASSWORD", "PASSWD", "PWD", "API_KEY", "APIKEY", "PRIVATE",
        "ACCESS_KEY", "CREDENTIAL", "AUTH",
    ];

    /// <inheritdoc />
    public string Name => DetectorNames.Secret;

    /// <inheritdoc />
    public IEnumerable<DetectorMatch> Detect(string text, DetectionOptions options)
    {
        ArgumentNullException.ThrowIfNull(text);
        ArgumentNullException.ThrowIfNull(options);

        var results = new List<DetectorMatch>();
        AddAll(results, AwsAccessKey, text, 0.95, options);
        AddAll(results, GitHubToken, text, 0.95, options);
        AddAll(results, Jwt, text, 0.8, options);
        AddAll(results, PemPrivateKey, text, 0.99, options);
        if (EnvConfidence < options.MinConfidence)
        {
            return results;
        }

        foreach (Match m in EnvAssignment.Matches(text))
        {
            string key = m.Groups[1].Value;
            string value = m.Groups[2].Value;
            if (IsSecretKeyName(key) && ShannonEntropy(value) >= EntropyThreshold)
            {
                results.Add(new DetectorMatch(Name, m.Groups[2].Index, value.Length, string.Empty, EnvConfidence));
            }
        }

        return results;
    }

    /// <summary>
    /// Adds every match of <paramref name="regex"/> to <paramref name="results"/>. Secrets are
    /// never partially revealed, so LastTwo is left empty.
    /// </summary>
    /// <param name="results">Accumulator.</param>
    /// <param name="regex">Expression to run.</param>
    /// <param name="text">Normalised text.</param>
    /// <param name="confidence">Confidence assigned to each match.</param>
    /// <param name="options">Scan options (minimum confidence).</param>
    private void AddAll(List<DetectorMatch> results, Regex regex, string text, double confidence, DetectionOptions options)
    {
        if (confidence < options.MinConfidence)
        {
            return;
        }

        foreach (Match m in regex.Matches(text))
        {
            results.Add(new DetectorMatch(Name, m.Index, m.Length, string.Empty, confidence));
        }
    }

    /// <summary>Returns true if the variable name contains a secret-indicating fragment.</summary>
    /// <param name="key">Variable name.</param>
    /// <returns>True for names such as DB_PASSWORD or STRIPE_API_KEY.</returns>
    internal static bool IsSecretKeyName(string key)
    {
        foreach (string hint in SecretKeyHints)
        {
            if (key.Contains(hint, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    /// <summary>Computes Shannon entropy in bits per character.</summary>
    /// <param name="value">String to measure.</param>
    /// <returns>Entropy; random base64 is about 5-6, English words about 2.5-3.5.</returns>
    internal static double ShannonEntropy(string value)
    {
        if (value.Length == 0)
        {
            return 0;
        }

        var counts = new Dictionary<char, int>();
        foreach (char c in value)
        {
            counts[c] = counts.GetValueOrDefault(c) + 1;
        }

        double entropy = 0;
        foreach (int count in counts.Values)
        {
            double p = (double)count / value.Length;
            entropy -= p * Math.Log2(p);
        }

        return entropy;
    }
}
