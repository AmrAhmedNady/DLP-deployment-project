// Dlp.Service / Policy/PolicyBundle.cs
// Purpose: typed model and strict parser of policy.json (IMPL-DLP-01 Appendix A.3, REV7.2 6.2).
// Parsing happens only on bytes whose signature has already been verified by Dlp.Trust, but the
// parser still validates every field because a correctly signed bundle can still be malformed
// (authoring bug) and the agent must fail safely rather than enforce something unintended.
// Security: duplicate keys are rejected (StrictJson), sizes are bounded, unknown actions or modes
// reject the whole bundle, and the pre-signed panic override must name this bundle's own version
// with at most 72 hours, so even a signed bundle cannot grant a longer Monitor window.

using System.Globalization;
using System.Security.Principal;
using System.Text.Json;
using Dlp.Detection;
using Dlp.Trust;

namespace Dlp.Service.Policy;

/// <summary>Bundle mode; caps every rule's action (REV7.2 6.2).</summary>
public enum PolicyMode
{
    /// <summary>Every action becomes audit.</summary>
    Monitor,

    /// <summary>Block becomes warn.</summary>
    Warn,

    /// <summary>Actions apply as written.</summary>
    Enforce,
}

/// <summary>Rule action, ordered from least to most restrictive.</summary>
public enum PolicyAction
{
    /// <summary>Allow without recording.</summary>
    Allow = 0,

    /// <summary>Allow and record the event.</summary>
    Audit = 1,

    /// <summary>Chrome warn dialog with bypass.</summary>
    Warn = 2,

    /// <summary>Block.</summary>
    Block = 3,
}

/// <summary>Per-machine USB storage mode (REV7.2 4.4).</summary>
public enum UsbMode
{
    /// <summary>Detection only.</summary>
    Audit = 0,

    /// <summary>Read allowed, write and execute denied.</summary>
    ReadOnly = 1,

    /// <summary>Read, write and execute denied.</summary>
    Block = 2,
}

/// <summary>One policy rule.</summary>
/// <param name="Id">Rule identifier.</param>
/// <param name="MinLabel">Rule applies to files at or above this label.</param>
/// <param name="Channel">Channel name (browser_upload, browser_paste, browser_print, ...).</param>
/// <param name="Groups">Group names, or "*" for everyone.</param>
/// <param name="Action">Action for scanned files.</param>
/// <param name="PendingAction">Action for Pending, Unscanned-image and Encrypted-archive files.</param>
/// <param name="ElevatedAction">Action for users in the Elevated risk tier (can only tighten).</param>
public sealed record PolicyRule(
    string Id,
    Label MinLabel,
    string Channel,
    IReadOnlyList<string> Groups,
    PolicyAction Action,
    PolicyAction? PendingAction,
    PolicyAction? ElevatedAction);

/// <summary>Pre-signed panic override (REV7.2 6.2).</summary>
/// <param name="PolicyVersion">Must equal the bundle version.</param>
/// <param name="MaxHours">Duration from activation, at most 72.</param>
public sealed record PanicOverride(long PolicyVersion, int MaxHours);

/// <summary>A parsed, validated policy bundle.</summary>
public sealed class PolicyBundle
{
    /// <summary>Channels this agent version knows. Rules on other channels are kept but never match.</summary>
    public static readonly IReadOnlySet<string> KnownChannels = new HashSet<string>(StringComparer.Ordinal)
    {
        "browser_upload", "browser_paste", "browser_print", "clipboard", "usb", "print",
    };

    private const int MaxRules = 1_000;
    private const int MaxGroups = 500;
    private const int MaxEntriesPerList = 10_000;
    private const int MaxHoursPanic = 72;

    private PolicyBundle()
    {
    }

    /// <summary>
    /// Built-in fail-safe used while no verified bundle is enforced (first start, or the installed
    /// bundle failed re-verification): Monitor mode, no rules, REV7.2 default thresholds. Detection
    /// and findings keep running; nothing is blocked on unverified configuration.
    /// </summary>
    public static PolicyBundle Baseline { get; } = new()
    {
        Version = 0,
        Created = DateTimeOffset.UnixEpoch,
        Mode = PolicyMode.Monitor,
        SignedBy = "builtin",
    };

    /// <summary>Global bundle version.</summary>
    public long Version { get; private init; }

    /// <summary>Creation time.</summary>
    public DateTimeOffset Created { get; private init; }

    /// <summary>Bundle mode.</summary>
    public PolicyMode Mode { get; private init; }

    /// <summary>Delegated key that signed the bundle.</summary>
    public string SignedBy { get; private init; } = string.Empty;

    /// <summary>Detector thresholds per label.</summary>
    public LabelThresholds Thresholds { get; private init; } = LabelThresholds.Default;

    /// <summary>Group name to local account SIDs.</summary>
    public IReadOnlyDictionary<string, IReadOnlyList<string>> Groups { get; private init; } =
        new Dictionary<string, IReadOnlyList<string>>();

    /// <summary>Group name (or "*") to USB mode.</summary>
    public IReadOnlyDictionary<string, UsbMode> Usb { get; private init; } = new Dictionary<string, UsbMode>();

    /// <summary>Label to sanctioned destination domains (allowed and audited).</summary>
    public IReadOnlyDictionary<Label, IReadOnlyList<string>> Sanctioned { get; private init; } =
        new Dictionary<Label, IReadOnlyList<string>>();

    /// <summary>Rules in bundle order.</summary>
    public IReadOnlyList<PolicyRule> Rules { get; private init; } = [];

    /// <summary>Action applied when an exception cannot be checked offline (default block).</summary>
    public PolicyAction OfflineFallback { get; private init; } = PolicyAction.Block;

    /// <summary>Hashed canaries (lower-case hex SHA-256).</summary>
    public IReadOnlySet<string> CanarySha256 { get; private init; } = new HashSet<string>(StringComparer.Ordinal);

    /// <summary>Edge URLAllowlist entries.</summary>
    public IReadOnlyList<string> EdgeAllowlist { get; private init; } = [];

    /// <summary>Pre-signed panic override, if present.</summary>
    public PanicOverride? Panic { get; private init; }

    /// <summary>Parses and validates verified bundle bytes.</summary>
    /// <param name="verifiedBytes">Exact bytes whose signature was verified.</param>
    /// <returns>The bundle.</returns>
    /// <exception cref="TrustVerificationException">With <see cref="TrustFailure.Malformed"/> on any problem.</exception>
    public static PolicyBundle Parse(byte[] verifiedBytes)
    {
        ArgumentNullException.ThrowIfNull(verifiedBytes);
        using JsonDocument doc = StrictJson.Parse(verifiedBytes);
        JsonElement root = doc.RootElement;
        long version = StrictJson.RequiredPositiveInt64(root, "version");

        return new PolicyBundle
        {
            Version = version,
            Created = StrictJson.RequiredTimestamp(root, "created"),
            Mode = ParseMode(StrictJson.RequiredString(root, "mode")),
            SignedBy = StrictJson.RequiredString(root, "signed_by"),
            Thresholds = ParseThresholds(root),
            Groups = ParseGroups(root),
            Usb = ParseUsb(root),
            Sanctioned = ParseSanctioned(root),
            Rules = ParseRules(root),
            OfflineFallback = root.TryGetProperty("offline_fallback", out JsonElement fb)
                ? ParseAction(ExpectString(fb, "offline_fallback"))
                : PolicyAction.Block,
            CanarySha256 = ParseCanaries(root),
            EdgeAllowlist = ParseStringArray(root, "edge_allowlist", required: false),
            Panic = ParsePanic(root, version),
        };
    }

    /// <summary>Maps a mode string.</summary>
    /// <param name="value">monitor | warn | enforce.</param>
    /// <returns>The mode.</returns>
    private static PolicyMode ParseMode(string value) => value switch
    {
        "monitor" => PolicyMode.Monitor,
        "warn" => PolicyMode.Warn,
        "enforce" => PolicyMode.Enforce,
        _ => throw Malformed("mode must be monitor, warn or enforce."),
    };

    /// <summary>Maps an action string.</summary>
    /// <param name="value">allow | audit | warn | block.</param>
    /// <returns>The action.</returns>
    internal static PolicyAction ParseAction(string value) => value switch
    {
        "allow" => PolicyAction.Allow,
        "audit" => PolicyAction.Audit,
        "warn" => PolicyAction.Warn,
        "block" => PolicyAction.Block,
        _ => throw Malformed("Unknown action."),
    };

    /// <summary>Maps a label name used in the bundle.</summary>
    /// <param name="value">public | internal | confidential | secret.</param>
    /// <returns>The label.</returns>
    private static Label ParseLabel(string value) => value switch
    {
        "public" => Label.Public,
        "internal" => Label.Internal,
        "confidential" => Label.Confidential,
        "secret" => Label.Secret,
        _ => throw Malformed("Unknown label."),
    };

    /// <summary>Parses <c>labels.thresholds</c>; falls back to the REV7.2 defaults when absent.</summary>
    /// <param name="root">Bundle root.</param>
    /// <returns>Thresholds.</returns>
    private static LabelThresholds ParseThresholds(JsonElement root)
    {
        if (!root.TryGetProperty("labels", out JsonElement labels))
        {
            return LabelThresholds.Default;
        }

        JsonElement thresholds = StrictJson.Required(labels, "thresholds", JsonValueKind.Object);
        var byLabel = new Dictionary<Label, IReadOnlyDictionary<string, int>>();
        foreach (JsonProperty label in thresholds.EnumerateObject())
        {
            if (label.Value.ValueKind != JsonValueKind.Object)
            {
                throw Malformed("Threshold entries must be objects.");
            }

            var perDetector = new Dictionary<string, int>(StringComparer.Ordinal);
            foreach (JsonProperty detector in label.Value.EnumerateObject())
            {
                if (!IsIdentifier(detector.Name) || !detector.Value.TryGetInt32(out int min) || min < 1)
                {
                    throw Malformed("Thresholds must map detector names to positive integers.");
                }

                perDetector[detector.Name] = min;
            }

            byLabel[ParseLabel(label.Name)] = perDetector;
        }

        return new LabelThresholds(byLabel);
    }

    /// <summary>Parses <c>groups</c>: group name to local account SIDs.</summary>
    /// <param name="root">Bundle root.</param>
    /// <returns>Groups.</returns>
    private static Dictionary<string, IReadOnlyList<string>> ParseGroups(JsonElement root)
    {
        var groups = new Dictionary<string, IReadOnlyList<string>>(StringComparer.Ordinal);
        if (!root.TryGetProperty("groups", out JsonElement element))
        {
            return groups;
        }

        foreach (JsonProperty group in ExpectObject(element, "groups", MaxGroups))
        {
            if (!IsIdentifier(group.Name))
            {
                throw Malformed("Invalid group name.");
            }

            var sids = new List<string>();
            foreach (string sid in ExpectStrings(group.Value, "groups"))
            {
                sids.Add(NormalizeSid(sid));
            }

            groups[group.Name] = sids;
        }

        return groups;
    }

    /// <summary>Parses the <c>usb</c> map.</summary>
    /// <param name="root">Bundle root.</param>
    /// <returns>USB modes per group.</returns>
    private static Dictionary<string, UsbMode> ParseUsb(JsonElement root)
    {
        var usb = new Dictionary<string, UsbMode>(StringComparer.Ordinal);
        if (!root.TryGetProperty("usb", out JsonElement element))
        {
            return usb;
        }

        foreach (JsonProperty entry in ExpectObject(element, "usb", MaxGroups))
        {
            if (entry.Name != "*" && !IsIdentifier(entry.Name))
            {
                throw Malformed("Invalid USB group name.");
            }

            usb[entry.Name] = ExpectString(entry.Value, "usb") switch
            {
                "audit" => UsbMode.Audit,
                "readonly" => UsbMode.ReadOnly,
                "block" => UsbMode.Block,
                _ => throw Malformed("USB mode must be audit, readonly or block."),
            };
        }

        return usb;
    }

    /// <summary>Parses <c>sanctioned</c>: label to destination domains.</summary>
    /// <param name="root">Bundle root.</param>
    /// <returns>Sanctioned domains per label.</returns>
    private static Dictionary<Label, IReadOnlyList<string>> ParseSanctioned(JsonElement root)
    {
        var sanctioned = new Dictionary<Label, IReadOnlyList<string>>();
        if (!root.TryGetProperty("sanctioned", out JsonElement element))
        {
            return sanctioned;
        }

        foreach (JsonProperty entry in ExpectObject(element, "sanctioned", 8))
        {
            var domains = new List<string>();
            foreach (string domain in ExpectStrings(entry.Value, "sanctioned"))
            {
                domains.Add(DestinationMatcher.NormalizeDomainEntry(domain)
                    ?? throw Malformed("Invalid sanctioned domain."));
            }

            sanctioned[ParseLabel(entry.Name)] = domains;
        }

        return sanctioned;
    }

    /// <summary>Parses <c>rules</c>.</summary>
    /// <param name="root">Bundle root.</param>
    /// <returns>Rules in order.</returns>
    private static List<PolicyRule> ParseRules(JsonElement root)
    {
        JsonElement array = StrictJson.Required(root, "rules", JsonValueKind.Array);
        if (array.GetArrayLength() > MaxRules)
        {
            throw Malformed("Too many rules.");
        }

        var ids = new HashSet<string>(StringComparer.Ordinal);
        var rules = new List<PolicyRule>();
        foreach (JsonElement item in array.EnumerateArray())
        {
            if (item.ValueKind != JsonValueKind.Object)
            {
                throw Malformed("Rules must be objects.");
            }

            string id = StrictJson.RequiredString(item, "id");
            if (!ids.Add(id))
            {
                throw Malformed("Duplicate rule id.");
            }

            string channel = StrictJson.RequiredString(item, "channel");
            if (!IsIdentifier(channel))
            {
                throw Malformed("Invalid channel name.");
            }

            JsonElement groupsElement = StrictJson.Required(item, "groups", JsonValueKind.Array);
            List<string> groups = ExpectStrings(groupsElement, "rules.groups").ToList();
            if (groups.Count == 0 || groups.Any(g => g != "*" && !IsIdentifier(g)))
            {
                throw Malformed("Rule groups must be '*' or group names.");
            }

            rules.Add(new PolicyRule(
                id,
                ParseLabel(StrictJson.RequiredString(item, "min_label")),
                channel,
                groups,
                ParseAction(StrictJson.RequiredString(item, "action")),
                OptionalAction(item, "pending_action"),
                OptionalAction(item, "elevated_action")));
        }

        return rules;
    }

    /// <summary>Parses <c>canaries_sha256</c> (64 lower-case hex characters each).</summary>
    /// <param name="root">Bundle root.</param>
    /// <returns>Canary hash set.</returns>
    private static HashSet<string> ParseCanaries(JsonElement root)
    {
        var set = new HashSet<string>(StringComparer.Ordinal);
        foreach (string hash in ParseStringArray(root, "canaries_sha256", required: false))
        {
            if (hash.Length != 64 || !hash.All(c => char.IsAsciiDigit(c) || c is >= 'a' and <= 'f'))
            {
                throw Malformed("Canary hashes must be 64 lower-case hex characters.");
            }

            set.Add(hash);
        }

        return set;
    }

    /// <summary>Parses <c>panic_override</c>; it must name this bundle's version and at most 72 hours.</summary>
    /// <param name="root">Bundle root.</param>
    /// <param name="version">Bundle version.</param>
    /// <returns>The override or null.</returns>
    private static PanicOverride? ParsePanic(JsonElement root, long version)
    {
        if (!root.TryGetProperty("panic_override", out JsonElement element))
        {
            return null;
        }

        if (element.ValueKind != JsonValueKind.Object)
        {
            throw Malformed("panic_override must be an object.");
        }

        long policyVersion = StrictJson.RequiredPositiveInt64(element, "policy_version");
        long maxHours = StrictJson.RequiredPositiveInt64(element, "max_hours");
        if (policyVersion != version || maxHours > MaxHoursPanic)
        {
            throw Malformed("panic_override must name this bundle version and at most 72 hours.");
        }

        return new PanicOverride(policyVersion, (int)maxHours);
    }

    /// <summary>Reads an optional action property.</summary>
    /// <param name="item">Rule object.</param>
    /// <param name="name">Property name.</param>
    /// <returns>The action or null.</returns>
    private static PolicyAction? OptionalAction(JsonElement item, string name) =>
        item.TryGetProperty(name, out JsonElement value) ? ParseAction(ExpectString(value, name)) : null;

    /// <summary>Reads an optional or required array of strings.</summary>
    /// <param name="root">Parent object.</param>
    /// <param name="name">Property name.</param>
    /// <param name="required">Whether the property must exist.</param>
    /// <returns>The strings.</returns>
    private static List<string> ParseStringArray(JsonElement root, string name, bool required)
    {
        if (!root.TryGetProperty(name, out JsonElement element))
        {
            return required ? throw Malformed($"Field '{name}' is required.") : [];
        }

        return ExpectStrings(element, name).ToList();
    }

    /// <summary>Enumerates a bounded array of non-empty strings.</summary>
    /// <param name="element">Array element.</param>
    /// <param name="name">Field name for errors.</param>
    /// <returns>The strings.</returns>
    private static IEnumerable<string> ExpectStrings(JsonElement element, string name)
    {
        if (element.ValueKind != JsonValueKind.Array || element.GetArrayLength() > MaxEntriesPerList)
        {
            throw Malformed($"Field '{name}' must be an array of at most {MaxEntriesPerList} strings.");
        }

        foreach (JsonElement item in element.EnumerateArray())
        {
            string value = ExpectString(item, name);
            if (value.Length > 2048)
            {
                throw Malformed($"Entry in '{name}' is too long.");
            }

            yield return value;
        }
    }

    /// <summary>Returns a non-empty string value.</summary>
    /// <param name="element">Element.</param>
    /// <param name="name">Field name for errors.</param>
    /// <returns>The string.</returns>
    private static string ExpectString(JsonElement element, string name)
    {
        string? value = element.ValueKind == JsonValueKind.String ? element.GetString() : null;
        return string.IsNullOrEmpty(value) ? throw Malformed($"Field '{name}' must be a non-empty string.") : value;
    }

    /// <summary>Returns the properties of a bounded object.</summary>
    /// <param name="element">Object element.</param>
    /// <param name="name">Field name for errors.</param>
    /// <param name="max">Maximum property count.</param>
    /// <returns>The properties.</returns>
    private static List<JsonProperty> ExpectObject(JsonElement element, string name, int max)
    {
        if (element.ValueKind != JsonValueKind.Object)
        {
            throw Malformed($"Field '{name}' must be an object.");
        }

        List<JsonProperty> properties = element.EnumerateObject().ToList();
        return properties.Count > max ? throw Malformed($"Field '{name}' has too many entries.") : properties;
    }

    /// <summary>Validates and canonicalises a SID string.</summary>
    /// <param name="sid">SID text such as S-1-5-21-...-1001.</param>
    /// <returns>Canonical SID string.</returns>
    private static string NormalizeSid(string sid)
    {
        if (!sid.StartsWith("S-1-", StringComparison.Ordinal))
        {
            throw Malformed("Invalid SID.");
        }

        try
        {
            return new SecurityIdentifier(sid).Value;
        }
        catch (ArgumentException)
        {
            throw Malformed("Invalid SID.");
        }
    }

    /// <summary>Returns true for identifiers of the form [a-z0-9_-]{1,64}.</summary>
    /// <param name="value">Candidate.</param>
    /// <returns>True when valid.</returns>
    private static bool IsIdentifier(string value) =>
        value.Length is > 0 and <= 64 && value.All(c => char.IsAsciiLetterLower(c) || char.IsAsciiDigit(c) || c is '_' or '-');

    /// <summary>Creates a malformed-bundle exception.</summary>
    /// <param name="message">Detail.</param>
    /// <returns>The exception.</returns>
    private static TrustVerificationException Malformed(string message) =>
        new(TrustFailure.Malformed, string.Create(CultureInfo.InvariantCulture, $"Policy bundle: {message}"));
}
