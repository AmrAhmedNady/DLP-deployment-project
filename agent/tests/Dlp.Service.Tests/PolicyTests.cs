// Dlp.Service.Tests / PolicyTests.cs
// Purpose: PolicyBundle parsing limits, PolicyEvaluator semantics (mode caps, sanctioned
// destinations, pending and Elevated tightening, panic) and DestinationMatcher suffix attacks.

using System.Text;
using Dlp.Detection;
using Dlp.Service.Policy;
using Dlp.Trust;
using Dlp.Trust.Tests;

namespace Dlp.Service.Tests;

public class PolicyTests
{
    /// <summary>The signed vector bundle parses with all fields.</summary>
    [Fact]
    public void Bundle_VectorV1_Parses()
    {
        PolicyBundle bundle = PolicyBundle.Parse(TrustTestSupport.Read("policy/v1/policy.json"));
        Assert.Equal(1, bundle.Version);
        Assert.Equal(PolicyMode.Monitor, bundle.Mode);
        Assert.Equal(2, bundle.Rules.Count);
        Assert.Equal(PolicyAction.Warn, bundle.Rules[0].PendingAction);
        Assert.Equal(UsbMode.ReadOnly, bundle.Usb["finance"]);
        Assert.Equal(72, bundle.Panic!.MaxHours);
        Assert.Single(bundle.CanarySha256);
    }

    /// <summary>Malformed but signed bundles are rejected as a whole.</summary>
    /// <param name="find">Text to replace in the vector bundle.</param>
    /// <param name="replace">Replacement.</param>
    [Theory]
    [InlineData("\"max_hours\": 72", "\"max_hours\": 73")]
    [InlineData("\"policy_version\": 1", "\"policy_version\": 2")]
    [InlineData("\"mode\": \"monitor\"", "\"mode\": \"off\"")]
    [InlineData("\"action\": \"block\"", "\"action\": \"deny\"")]
    [InlineData("\"nid\": 5", "\"nid\": 0")]
    [InlineData("\"id\": \"r2\"", "\"id\": \"r1\"")]
    [InlineData("S-1-5-21-1000000000-2000000000-3000000000-1001", "not-a-sid")]
    [InlineData("\"drive.google.com\"", "\"https://drive.google.com/\"")]
    [InlineData("\"mode\": \"monitor\",", "\"mode\": \"monitor\", \"mode\": \"enforce\",")]
    public void Bundle_Malformed_IsRejected(string find, string replace)
    {
        string json = Encoding.UTF8.GetString(TrustTestSupport.Read("policy/v1/policy.json"));
        Assert.Contains(find, json, StringComparison.Ordinal);
        byte[] bytes = Encoding.UTF8.GetBytes(json.Replace(find, replace, StringComparison.Ordinal));
        var ex = Assert.Throws<TrustVerificationException>(() => PolicyBundle.Parse(bytes));
        Assert.Equal(TrustFailure.Malformed, ex.Failure);
    }

    /// <summary>The built-in baseline is Monitor with no rules, so it never blocks.</summary>
    [Fact]
    public void Baseline_IsMonitorWithoutRules()
    {
        Assert.Equal(PolicyMode.Monitor, PolicyBundle.Baseline.Mode);
        Assert.Empty(PolicyBundle.Baseline.Rules);
        PolicyDecision d = PolicyEvaluator.Evaluate(PolicyBundle.Baseline, Upload(Label.Secret));
        Assert.Equal(PolicyAction.Allow, d.Action);
    }

    /// <summary>Mode caps: Monitor audits, Warn turns block into warn, Enforce applies as written.</summary>
    /// <param name="mode">Bundle mode.</param>
    /// <param name="expected">Enforced action for a Confidential upload (rule action block).</param>
    [Theory]
    [InlineData("monitor", PolicyAction.Audit)]
    [InlineData("warn", PolicyAction.Warn)]
    [InlineData("enforce", PolicyAction.Block)]
    public void Evaluate_ModeCaps(string mode, PolicyAction expected)
    {
        PolicyDecision d = PolicyEvaluator.Evaluate(Bundle(mode), Upload(Label.Confidential));
        Assert.Equal(expected, d.Action);
        Assert.Equal(PolicyAction.Block, d.UncappedAction);
        Assert.Equal("r1", d.RuleId);
    }

    /// <summary>Below the rule's minimum label nothing matches.</summary>
    [Fact]
    public void Evaluate_BelowMinLabel_Allows() =>
        Assert.Equal(PolicyAction.Allow, PolicyEvaluator.Evaluate(Bundle("enforce"), Upload(Label.Internal)).Action);

    /// <summary>Sanctioned destinations are allowed and audited, but only for scanned content.</summary>
    [Fact]
    public void Evaluate_SanctionedDestination_Audits()
    {
        PolicyBundle bundle = Bundle("enforce");
        PolicyDecision ok = PolicyEvaluator.Evaluate(bundle, Upload(Label.Confidential) with { Destination = "https://drive.google.com/upload" });
        Assert.Equal(PolicyAction.Audit, ok.Action);
        Assert.Equal("sanctioned_destination", ok.Reason);

        PolicyDecision pending = PolicyEvaluator.Evaluate(bundle,
            Upload(Label.Internal) with { Destination = "https://drive.google.com/upload", State = ScanState.Pending });
        Assert.Equal(PolicyAction.Warn, pending.Action);
    }

    /// <summary>
    /// A destination sanctioned for Confidential also takes Internal uploads, never Secret ones,
    /// and the exemption covers uploads only (a paste to the same host is evaluated by the rules).
    /// </summary>
    [Fact]
    public void Evaluate_Sanctioned_CoversLowerLabelsAndUploadsOnly()
    {
        PolicyBundle bundle = Bundle("enforce");
        const string drive = "https://drive.google.com/upload";

        Assert.Equal("sanctioned_destination",
            PolicyEvaluator.Evaluate(bundle, Upload(Label.Internal) with { Destination = drive }).Reason);

        PolicyDecision secret = PolicyEvaluator.Evaluate(bundle, Upload(Label.Secret) with { Destination = drive });
        Assert.Equal(PolicyAction.Block, secret.Action);
        Assert.Equal("r1", secret.RuleId);

        PolicyDecision paste = PolicyEvaluator.Evaluate(bundle,
            new EvaluationRequest { Label = Label.Confidential, Channel = "browser_paste", Destination = drive });
        Assert.NotEqual("sanctioned_destination", paste.Reason);
    }

    /// <summary>Unscanned content uses the pending action regardless of its provisional label.</summary>
    [Fact]
    public void Evaluate_Pending_UsesPendingAction()
    {
        PolicyDecision d = PolicyEvaluator.Evaluate(Bundle("enforce"), Upload(Label.Internal) with { State = ScanState.EncryptedArchive });
        Assert.Equal(PolicyAction.Warn, d.Action);
    }

    /// <summary>
    /// A pending/encrypted file whose label is already known to trigger the rule (e.g. an admin-flagged
    /// oversize or encrypted file) is never softened by a weaker pending_action.
    /// </summary>
    [Theory]
    [InlineData(ScanState.Pending, Label.Confidential)]
    [InlineData(ScanState.EncryptedArchive, Label.Secret)]
    public void Evaluate_PendingWithKnownSensitiveLabel_IsNotSoftenedByPendingAction(ScanState state, Label label)
    {
        PolicyDecision d = PolicyEvaluator.Evaluate(Bundle("enforce"), Upload(label) with { State = state });
        Assert.Equal(PolicyAction.Block, d.Action);
        Assert.Equal("r1", d.RuleId);
    }

    /// <summary>The Elevated tier tightens pending content too (regression: it used to be ignored).</summary>
    [Fact]
    public void Evaluate_Elevated_TightensPending()
    {
        PolicyDecision d = PolicyEvaluator.Evaluate(Bundle("enforce"),
            Upload(Label.Internal) with { State = ScanState.Pending, Elevated = true });
        Assert.Equal(PolicyAction.Block, d.Action);
    }

    /// <summary>An elevated action weaker than the normal action never loosens it.</summary>
    [Fact]
    public void Evaluate_Elevated_NeverLoosens()
    {
        PolicyBundle bundle = Bundle("enforce", elevated: "audit");
        Assert.Equal(PolicyAction.Block, PolicyEvaluator.Evaluate(bundle, Upload(Label.Confidential) with { Elevated = true }).Action);
    }

    /// <summary>Panic forces Monitor even for an Enforce bundle.</summary>
    [Fact]
    public void Evaluate_Panic_ForcesMonitor()
    {
        PolicyDecision d = PolicyEvaluator.Evaluate(Bundle("enforce"), Upload(Label.Secret) with { PanicActive = true });
        Assert.Equal(PolicyAction.Audit, d.Action);
        Assert.Equal("panic_monitor", d.Reason);
    }

    /// <summary>Rules on other channels or for other groups do not match.</summary>
    [Fact]
    public void Evaluate_ChannelAndGroupScoping()
    {
        PolicyBundle bundle = Bundle("enforce", groups: "\"finance\"");
        Assert.Equal(PolicyAction.Allow, PolicyEvaluator.Evaluate(bundle, Upload(Label.Secret)).Action);
        Assert.Equal(PolicyAction.Block, PolicyEvaluator.Evaluate(bundle,
            Upload(Label.Secret) with { UserGroups = new HashSet<string>(StringComparer.Ordinal) { "finance" } }).Action);
        Assert.Equal(PolicyAction.Allow, PolicyEvaluator.Evaluate(bundle,
            Upload(Label.Secret) with { Channel = "browser_print", UserGroups = new HashSet<string>(StringComparer.Ordinal) { "finance" } }).Action);
    }

    /// <summary>Host matching is on label boundaries after normalisation; anything else fails closed.</summary>
    /// <param name="destination">Destination as reported.</param>
    /// <param name="expected">Expected match against drive.google.com.</param>
    [Theory]
    [InlineData("https://drive.google.com/x", true)]
    [InlineData("https://DRIVE.Google.COM./x", true)]
    [InlineData("https://eu.drive.google.com", true)]
    [InlineData("drive.google.com", true)]
    [InlineData("https://drive.google.com.evil.example/", false)]
    [InlineData("https://evildrive.google.com/", false)]
    [InlineData("https://drive.google.com@evil.example/", false)]
    [InlineData("ftp://drive.google.com/", false)]
    [InlineData("file://drive.google.com/share", false)]
    [InlineData("https://google.com/", false)]
    [InlineData("", false)]
    [InlineData("not a host", false)]
    public void Destination_Matching(string destination, bool expected) =>
        Assert.Equal(expected, DestinationMatcher.IsSanctioned(destination, ["drive.google.com"]));

    /// <summary>IDN destinations are compared in punycode form.</summary>
    [Fact]
    public void Destination_Idn_IsNormalised()
    {
        string entry = DestinationMatcher.NormalizeDomainEntry("مثال.مصر")!;
        Assert.StartsWith("xn--", entry, StringComparison.Ordinal);
        Assert.True(DestinationMatcher.IsSanctioned("https://مثال.مصر/upload", [entry]));
    }

    /// <summary>A Confidential upload request from an unmapped user.</summary>
    /// <param name="label">Label.</param>
    /// <returns>Request.</returns>
    private static EvaluationRequest Upload(Label label) => new() { Label = label, Channel = "browser_upload" };

    /// <summary>Builds a bundle with one upload rule (block, pending warn) and drive.google.com sanctioned.</summary>
    /// <param name="mode">Mode.</param>
    /// <param name="elevated">Elevated action.</param>
    /// <param name="groups">Rule groups as JSON array items.</param>
    /// <returns>Parsed bundle.</returns>
    private static PolicyBundle Bundle(string mode, string elevated = "block", string groups = "\"*\"") =>
        PolicyBundle.Parse(Encoding.UTF8.GetBytes($$"""
            {"version":5,"created":"2026-11-10T09:00:00Z","mode":"{{mode}}","signed_by":"pol-test-1",
             "groups":{"finance":["S-1-5-21-1000000000-2000000000-3000000000-1001"]},
             "sanctioned":{"confidential":["drive.google.com"]},
             "rules":[{"id":"r1","min_label":"confidential","channel":"browser_upload","groups":[{{groups}}],
                       "action":"block","pending_action":"warn","elevated_action":"{{elevated}}"}]}
            """));
}
