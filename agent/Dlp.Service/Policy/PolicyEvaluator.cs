// Dlp.Service / Policy/PolicyEvaluator.cs
// Purpose: deterministic policy evaluation (REV7.2 6.2, IMPL 2.1.2 "Evaluate(label, channel, groups,
// destination, tier)"). Rule form: IF label is at least X ON channel Y FOR group Z AND destination
// is not sanctioned THEN action. A sanctioned destination exempts uploads of scanned files at or
// below the label it is listed for. The most restrictive matching rule wins; the bundle mode then caps
// the result (Monitor -> audit, Warn -> block becomes warn). Panic activation and its 72-hour clock
// are build step A10; this class only accepts a "panic active" input that forces Monitor.
// Security: the Elevated tier can only tighten (max of action and elevated action), for scanned and
// unscanned files alike; files that could not be scanned use the rule's pending action, defaulting
// to the normal action, never allow.

using Dlp.Detection;

namespace Dlp.Service.Policy;

/// <summary>Input of one policy decision.</summary>
public sealed record EvaluationRequest
{
    /// <summary>File or content label.</summary>
    public required Label Label { get; init; }

    /// <summary>Scan state of the content.</summary>
    public ScanState State { get; init; } = ScanState.Scanned;

    /// <summary>Channel name (browser_upload, browser_paste, ...).</summary>
    public required string Channel { get; init; }

    /// <summary>Groups of the acting user, resolved from the bundle by SID.</summary>
    public IReadOnlySet<string> UserGroups { get; init; } = new HashSet<string>(StringComparer.Ordinal);

    /// <summary>Destination URL or host, if the channel has one.</summary>
    public string? Destination { get; init; }

    /// <summary>True when the server reports the user in the Elevated risk tier.</summary>
    public bool Elevated { get; init; }

    /// <summary>True while a valid panic activation is in force (A10).</summary>
    public bool PanicActive { get; init; }
}

/// <summary>Result of a policy decision.</summary>
/// <param name="Action">Action after mode capping; this is what is enforced.</param>
/// <param name="UncappedAction">Action the rules asked for before capping (recorded for review).</param>
/// <param name="RuleId">Rule that produced the action, or null.</param>
/// <param name="Reason">Short machine-readable reason.</param>
public sealed record PolicyDecision(PolicyAction Action, PolicyAction UncappedAction, string? RuleId, string Reason);

/// <summary>Evaluates requests against a bundle.</summary>
public static class PolicyEvaluator
{
    /// <summary>The only channel sanctioned destinations apply to.</summary>
    public const string UploadChannel = "browser_upload";

    /// <summary>Evaluates <paramref name="request"/> against <paramref name="bundle"/>.</summary>
    /// <param name="bundle">Installed bundle.</param>
    /// <param name="request">Decision input.</param>
    /// <returns>The decision.</returns>
    public static PolicyDecision Evaluate(PolicyBundle bundle, EvaluationRequest request)
    {
        ArgumentNullException.ThrowIfNull(bundle);
        ArgumentNullException.ThrowIfNull(request);

        if (IsSanctionedUpload(bundle, request))
        {
            return new PolicyDecision(PolicyAction.Audit, PolicyAction.Audit, null, "sanctioned_destination");
        }

        PolicyAction strongest = PolicyAction.Allow;
        string? ruleId = null;
        foreach (PolicyRule rule in bundle.Rules)
        {
            if (!string.Equals(rule.Channel, request.Channel, StringComparison.Ordinal) || !AppliesToUser(rule, request.UserGroups))
            {
                continue;
            }

            PolicyAction? candidate = RuleAction(rule, request);
            if (candidate is { } action && (ruleId is null || action > strongest))
            {
                strongest = action;
                ruleId = rule.Id;
            }
        }

        PolicyMode effectiveMode = request.PanicActive ? PolicyMode.Monitor : bundle.Mode;
        PolicyAction capped = Cap(strongest, effectiveMode);
        string reason = ruleId is null ? "no_rule" : request.PanicActive ? "panic_monitor" : "rule";
        return new PolicyDecision(capped, strongest, ruleId, reason);
    }

    /// <summary>Applies the bundle mode cap.</summary>
    /// <param name="action">Uncapped action.</param>
    /// <param name="mode">Effective mode.</param>
    /// <returns>Capped action.</returns>
    public static PolicyAction Cap(PolicyAction action, PolicyMode mode) => mode switch
    {
        PolicyMode.Monitor => action == PolicyAction.Allow ? PolicyAction.Allow : PolicyAction.Audit,
        PolicyMode.Warn => action == PolicyAction.Block ? PolicyAction.Warn : action,
        _ => action,
    };

    /// <summary>
    /// True for an upload of a scanned file to a destination sanctioned for its label or a higher
    /// one (a destination trusted with Confidential data is trusted with Internal data too).
    /// Only uploads are exempt (REV7.2 5.1); pasting or printing to the same host is evaluated by
    /// the rules. Pending files are never exempt: their real label is unknown.
    /// </summary>
    /// <param name="bundle">Bundle.</param>
    /// <param name="request">Request.</param>
    /// <returns>True when the upload is allowed and audited.</returns>
    private static bool IsSanctionedUpload(PolicyBundle bundle, EvaluationRequest request)
    {
        if (request.State != ScanState.Scanned || !string.Equals(request.Channel, UploadChannel, StringComparison.Ordinal))
        {
            return false;
        }

        foreach ((Label label, IReadOnlyList<string> domains) in bundle.Sanctioned)
        {
            if (label >= request.Label && DestinationMatcher.IsSanctioned(request.Destination, domains))
            {
                return true;
            }
        }

        return false;
    }

    /// <summary>Returns the rule's action for this request, or null if the label is below the rule.</summary>
    /// <param name="rule">Rule.</param>
    /// <param name="request">Request.</param>
    /// <returns>Action or null.</returns>
    private static PolicyAction? RuleAction(PolicyRule rule, EvaluationRequest request)
    {
        PolicyAction action;
        if (request.State != ScanState.Scanned)
        {
            action = rule.PendingAction ?? rule.Action;
            if (request.Label >= rule.MinLabel && rule.Action > action)
            {
                // A known label that already triggers the rule (e.g. an admin-flagged oversize or
                // encrypted file) must never be softened by pending_action.
                action = rule.Action;
            }
        }
        else if (request.Label < rule.MinLabel)
        {
            return null;
        }
        else
        {
            action = rule.Action;
        }

        if (request.Elevated && rule.ElevatedAction is { } elevated && elevated > action)
        {
            action = elevated;
        }

        return action;
    }

    /// <summary>Returns true if the rule targets everyone or one of the user's groups.</summary>
    /// <param name="rule">Rule.</param>
    /// <param name="userGroups">User groups ("default" when unmapped).</param>
    /// <returns>True when the rule applies.</returns>
    private static bool AppliesToUser(PolicyRule rule, IReadOnlySet<string> userGroups)
    {
        foreach (string group in rule.Groups)
        {
            if (group == "*" || userGroups.Contains(group) || (userGroups.Count == 0 && group == "default"))
            {
                return true;
            }
        }

        return false;
    }
}
