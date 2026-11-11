// Dlp.Detection / DetectionOptions.cs
// Purpose: per-scan configuration handed to the detectors by the worker: reference date for NID
// date validation, hashed canaries from the signed policy bundle, Meeza BIN prefixes and limits.
// Values come from the signed bundle or from the installation, never from the scanned file.

namespace Dlp.Detection;

/// <summary>Immutable configuration of one detection run.</summary>
public sealed class DetectionOptions
{
    /// <summary>Default minimum confidence for a match to be counted.</summary>
    public const double DefaultMinConfidence = 0.5;

    /// <summary>
    /// Reference "today" used to reject NIDs with a future birth date. Supplied by the caller so
    /// results are reproducible in tests.
    /// </summary>
    public DateOnly Today { get; init; } = DateOnly.FromDateTime(DateTime.UtcNow);

    /// <summary>
    /// Lower-case hex SHA-256 values of normalised 14-digit canary candidates (from the signed
    /// bundle field <c>canaries_sha256</c>). Canary values themselves never reach the endpoint.
    /// </summary>
    public IReadOnlySet<string> CanarySha256 { get; init; } = new HashSet<string>(StringComparer.Ordinal);

    /// <summary>
    /// Meeza BIN prefixes populated from verified issuer data (REV7.2 4.2). Empty by default:
    /// no BIN is guessed, so the Meeza detector is inactive until the list is configured.
    /// </summary>
    public IReadOnlyList<string> MeezaBinPrefixes { get; init; } = [];

    /// <summary>Minimum confidence for a match to be counted.</summary>
    public double MinConfidence { get; init; } = DefaultMinConfidence;

    /// <summary>Number of characters inspected on each side of a match for keywords.</summary>
    public int ContextWindow { get; init; } = 60;

    /// <summary>
    /// When true, digit runs that fail validation are also tried reversed, and reversed Arabic
    /// keywords are matched, to repair visual-order text produced by some PDF generators.
    /// </summary>
    public bool RepairReversedRuns { get; init; } = true;

    /// <summary>Maximum number of characters analysed per file (bounds CPU time per job).</summary>
    public long MaxCharactersPerFile { get; init; } = 50_000_000;

    /// <summary>Total decompressed-bytes ceiling for archives and OOXML containers.</summary>
    public long MaxDecompressedBytes { get; init; } = 200L * 1024 * 1024;

    /// <summary>Maximum compression ratio accepted for a single archive entry (zip bomb guard).</summary>
    public int MaxCompressionRatio { get; init; } = 200;
}
