// Dlp.Trust / StrictJson.cs
// Purpose: strict JSON reading helpers for signed files. Duplicate property names are rejected so
// that the agent and the Python server/CLI can never read different values from the same signed
// bytes; comments and trailing commas are rejected; depth is limited.

using System.Globalization;
using System.Text.Json;

namespace Dlp.Trust;

/// <summary>
/// Strict accessors over <see cref="JsonElement"/>. Public so that every consumer of signed JSON
/// (trust manifests here, policy bundles in Dlp.Service) uses one parser with one set of rules.
/// </summary>
public static class StrictJson
{
    private static readonly JsonDocumentOptions DocumentOptions = new()
    {
        AllowTrailingCommas = false,
        CommentHandling = JsonCommentHandling.Disallow,
        MaxDepth = 16,
        AllowDuplicateProperties = false,
    };

    /// <summary>Parses bytes into a document, mapping parser errors to <see cref="TrustFailure.Malformed"/>.</summary>
    /// <param name="bytes">UTF-8 JSON.</param>
    /// <returns>The parsed document (caller disposes).</returns>
    public static JsonDocument Parse(ReadOnlyMemory<byte> bytes)
    {
        try
        {
            JsonDocument doc = JsonDocument.Parse(bytes, DocumentOptions);
            if (doc.RootElement.ValueKind != JsonValueKind.Object)
            {
                doc.Dispose();
                throw new TrustVerificationException(TrustFailure.Malformed, "Root must be a JSON object.");
            }

            return doc;
        }
        catch (JsonException ex)
        {
            throw new TrustVerificationException("Invalid JSON.", ex);
        }
    }

    /// <summary>Returns a required property.</summary>
    /// <param name="obj">Object element.</param>
    /// <param name="name">Property name.</param>
    /// <param name="kind">Expected value kind.</param>
    /// <returns>The property value.</returns>
    public static JsonElement Required(JsonElement obj, string name, JsonValueKind kind)
    {
        if (!obj.TryGetProperty(name, out JsonElement value) || value.ValueKind != kind)
        {
            throw new TrustVerificationException(TrustFailure.Malformed, $"Field '{name}' is missing or has the wrong type.");
        }

        return value;
    }

    /// <summary>Returns a required non-empty string property.</summary>
    /// <param name="obj">Object element.</param>
    /// <param name="name">Property name.</param>
    /// <returns>The string value.</returns>
    public static string RequiredString(JsonElement obj, string name)
    {
        string? value = Required(obj, name, JsonValueKind.String).GetString();
        if (string.IsNullOrEmpty(value))
        {
            throw new TrustVerificationException(TrustFailure.Malformed, $"Field '{name}' is empty.");
        }

        return value;
    }

    /// <summary>Returns a required positive 64-bit integer property.</summary>
    /// <param name="obj">Object element.</param>
    /// <param name="name">Property name.</param>
    /// <returns>The value (at least 1).</returns>
    public static long RequiredPositiveInt64(JsonElement obj, string name)
    {
        JsonElement value = Required(obj, name, JsonValueKind.Number);
        if (!value.TryGetInt64(out long result) || result < 1)
        {
            throw new TrustVerificationException(TrustFailure.Malformed, $"Field '{name}' must be a positive integer.");
        }

        return result;
    }

    /// <summary>
    /// Exact timestamp formats accepted in signed files: RFC 3339 in UTC with a literal 'Z',
    /// optionally with fractional seconds. Any other spelling is rejected so that the agent and the
    /// Python tools can never interpret the same signed bytes differently.
    /// </summary>
    private static readonly string[] TimestampFormats =
    [
        "yyyy-MM-dd'T'HH:mm:ss'Z'",
        "yyyy-MM-dd'T'HH:mm:ss.FFFFFFF'Z'",
    ];

    /// <summary>
    /// Returns a required RFC 3339 UTC timestamp (must end in 'Z', for example 2027-12-31T00:00:00Z).
    /// </summary>
    /// <param name="obj">Object element.</param>
    /// <param name="name">Property name.</param>
    /// <returns>The instant.</returns>
    public static DateTimeOffset RequiredTimestamp(JsonElement obj, string name)
    {
        string text = RequiredString(obj, name);
        if (!DateTimeOffset.TryParseExact(text, TimestampFormats, CultureInfo.InvariantCulture,
                DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out DateTimeOffset value))
        {
            throw new TrustVerificationException(TrustFailure.Malformed, $"Field '{name}' must be an RFC 3339 UTC timestamp.");
        }

        return value;
    }
}
