// Dlp.Detection / Models.cs
// Purpose: shared value types of the classification pipeline: labels, file states, detector matches
// and the finding record that leaves the worker. Privacy rule (REV7.2 section 9): none of these
// types may carry file content, extracted text or an unmasked identifier.

namespace Dlp.Detection;

/// <summary>
/// Classification label of a file, ordered from least to most sensitive. The numeric order is
/// used by policy evaluation ("label is at least X"), so values must not be reordered.
/// </summary>
public enum Label
{
    /// <summary>Public information.</summary>
    Public = 0,

    /// <summary>Default label when no detector threshold is reached.</summary>
    Internal = 1,

    /// <summary>Sensitive records (for example five or more NIDs, or one secret).</summary>
    Confidential = 2,

    /// <summary>Highly sensitive records (for example fifty or more NIDs, or any canary).</summary>
    Secret = 3,
}

/// <summary>
/// Scan state of a file when no reliable label can be given. A state is reported alongside the
/// label; the policy engine applies the rule's pending action to any state other than <see cref="Scanned"/>.
/// </summary>
public enum ScanState
{
    /// <summary>The file was fully scanned and the label is authoritative.</summary>
    Scanned = 0,

    /// <summary>The scan has not completed (queued, failed or timed out).</summary>
    Pending = 1,

    /// <summary>Image or text-less PDF; content needs OCR (Should-have) to be classified.</summary>
    UnscannedImage = 2,

    /// <summary>Encrypted archive or document whose content cannot be read.</summary>
    EncryptedArchive = 3,
}

/// <summary>
/// One detector hit inside normalised text. Carries only the masked information that REV7.2
/// section 9 allows on the server: detector name, position, and the last two digits.
/// </summary>
/// <param name="Detector">Detector identifier such as <c>nid</c> or <c>iban</c>.</param>
/// <param name="Start">Character offset of the match in the normalised text segment.</param>
/// <param name="Length">Length of the match in characters.</param>
/// <param name="LastTwo">Last two characters of the matched value (masking rule), or empty.</param>
/// <param name="Confidence">Confidence between 0 and 1 after keyword context adjustments.</param>
public sealed record DetectorMatch(string Detector, int Start, int Length, string LastTwo, double Confidence);

/// <summary>
/// Result of classifying one file. This is the only object that leaves the parser worker, so it
/// contains hashes, counts and reason codes only.
/// </summary>
/// <param name="Sha256">Lower-case hex SHA-256 of the exact file bytes.</param>
/// <param name="Label">Resolved label.</param>
/// <param name="State">Scan state (Scanned unless the content could not be read).</param>
/// <param name="DetectorCounts">Number of accepted matches per detector name.</param>
/// <param name="Reasons">Reason codes (for example <c>nid:7</c>, <c>type_mismatch</c>).</param>
/// <param name="Size">File size in bytes.</param>
/// <param name="FileType">Detected file type (from magic bytes, not from the extension).</param>
public sealed record FindingRecord(
    string Sha256,
    Label Label,
    ScanState State,
    IReadOnlyDictionary<string, int> DetectorCounts,
    IReadOnlyList<string> Reasons,
    long Size,
    FileKind FileType);

/// <summary>File type determined from content (magic bytes), never from the extension.</summary>
public enum FileKind
{
    /// <summary>Empty or unrecognised content.</summary>
    Unknown = 0,

    /// <summary>Text (plain text, CSV, source code, configuration).</summary>
    PlainText,

    /// <summary>PDF document.</summary>
    Pdf,

    /// <summary>Word document (DOCX).</summary>
    Docx,

    /// <summary>Excel workbook (XLSX).</summary>
    Xlsx,

    /// <summary>PowerPoint presentation (PPTX).</summary>
    Pptx,

    /// <summary>ZIP archive that is not an Office document.</summary>
    Zip,

    /// <summary>Raster image (PNG, JPEG, GIF, BMP, TIFF).</summary>
    Image,

    /// <summary>OLE compound file (legacy .doc, .xls, .msg): dropped from scope.</summary>
    LegacyOle,

    /// <summary>Other binary content.</summary>
    Binary,
}

/// <summary>Reason codes attached to finding records (stable strings shared with the server).</summary>
public static class ReasonCodes
{
    /// <summary>Content type contradicts the file extension.</summary>
    public const string TypeMismatch = "type_mismatch";

    /// <summary>Per-file character budget exhausted; remaining text not analysed.</summary>
    public const string CharacterBudgetExceeded = "char_budget_exceeded";

    /// <summary>Archive decompression limit reached (size, ratio or entry count).</summary>
    public const string ArchiveLimit = "archive_limit";

    /// <summary>Archive inside an archive was not scanned (nesting depth 1).</summary>
    public const string NestedArchiveSkipped = "nested_archive_skipped";

    /// <summary>Encrypted document or archive entry.</summary>
    public const string Encrypted = "encrypted_content";

    /// <summary>Image or text-less PDF page; needs OCR.</summary>
    public const string ImageOnly = "image_only";

    /// <summary>Unsupported format (legacy OLE, unknown binary).</summary>
    public const string Unsupported = "unsupported_format";

    /// <summary>Parser error; file is left Pending.</summary>
    public const string ParseError = "parse_error";

    /// <summary>File larger than the worker input limit; hashed but not parsed.</summary>
    public const string SizeLimit = "size_limit";

    /// <summary>Worker exceeded its wall-clock limit and was killed.</summary>
    public const string ScanTimeout = "scan_timeout";

    /// <summary>Worker hit its memory limit.</summary>
    public const string ResourceLimit = "resource_limit";

    /// <summary>Worker crashed or returned an invalid result after all retries.</summary>
    public const string WorkerFailed = "worker_failed";
}

/// <summary>Well-known detector identifiers used in counts, thresholds and reason codes.</summary>
public static class DetectorNames
{
    /// <summary>Egyptian national identity number.</summary>
    public const string Nid = "nid";

    /// <summary>Meeza domestic payment card.</summary>
    public const string Meeza = "meeza";

    /// <summary>Visa or Mastercard payment card.</summary>
    public const string Card = "card";

    /// <summary>Egyptian IBAN.</summary>
    public const string Iban = "iban";

    /// <summary>Egyptian mobile number.</summary>
    public const string Mobile = "mobile";

    /// <summary>Egyptian tax registration number (keyword-gated).</summary>
    public const string TaxId = "tax_id";

    /// <summary>Passport number (keyword-gated).</summary>
    public const string Passport = "passport";

    /// <summary>Credential or secret (gitleaks-derived rules).</summary>
    public const string Secret = "secret";

    /// <summary>Hashed content canary hit.</summary>
    public const string Canary = "canary";
}
