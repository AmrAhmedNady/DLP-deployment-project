// Dlp.Detection / LabelResolver.cs
// Purpose: label resolution (REV7.2 4.2): administrator flag, then exact fingerprint, then detector
// thresholds from the signed bundle, then the default label Internal. A flag can only raise the
// label above the detector result, never lower it. Any canary hit is Secret regardless of thresholds.

namespace Dlp.Detection;

/// <summary>
/// Detector-count thresholds per label, taken from the bundle field <c>labels.thresholds</c>.
/// A label is reached when any listed detector count meets its threshold.
/// </summary>
public sealed class LabelThresholds
{
    /// <summary>
    /// Thresholds used when no bundle is installed yet: five NIDs or one secret gives
    /// Confidential; fifty NIDs or one canary gives Secret (REV7.2 4.2 example).
    /// </summary>
    public static LabelThresholds Default { get; } = new(new Dictionary<Label, IReadOnlyDictionary<string, int>>
    {
        [Label.Confidential] = new Dictionary<string, int>
        {
            [DetectorNames.Nid] = 5,
            [DetectorNames.Secret] = 1,
            [DetectorNames.Card] = 5,
            [DetectorNames.Meeza] = 5,
            [DetectorNames.Iban] = 5,
        },
        [Label.Secret] = new Dictionary<string, int>
        {
            [DetectorNames.Nid] = 50,
            [DetectorNames.Canary] = 1,
        },
    });

    /// <summary>Creates thresholds from a label-to-detector map.</summary>
    /// <param name="byLabel">Map of label to (detector name to minimum count).</param>
    public LabelThresholds(IReadOnlyDictionary<Label, IReadOnlyDictionary<string, int>> byLabel)
    {
        ArgumentNullException.ThrowIfNull(byLabel);
        ByLabel = byLabel;
    }

    /// <summary>Map of label to detector minimum counts.</summary>
    public IReadOnlyDictionary<Label, IReadOnlyDictionary<string, int>> ByLabel { get; }
}

/// <summary>Resolves the final label of a file.</summary>
public static class LabelResolver
{
    /// <summary>
    /// Resolves the label from detector counts and an optional administrator flag.
    /// </summary>
    /// <param name="counts">Accepted matches per detector.</param>
    /// <param name="thresholds">Bundle thresholds.</param>
    /// <param name="flaggedLabel">Label assigned by an administrator flag on the file hash, if any.</param>
    /// <returns>The higher of the flag label and the detector label (default Internal).</returns>
    public static Label Resolve(
        IReadOnlyDictionary<string, int> counts, LabelThresholds thresholds, Label? flaggedLabel = null)
    {
        ArgumentNullException.ThrowIfNull(counts);
        ArgumentNullException.ThrowIfNull(thresholds);

        // A canary is a planted copy of known-Secret content (REV7.2 4.2): it forces Secret even
        // when a bundle omits or misconfigures the canary threshold.
        if (counts.TryGetValue(DetectorNames.Canary, out int canaries) && canaries > 0)
        {
            return Label.Secret;
        }

        Label detected = Label.Internal;
        foreach (Label candidate in new[] { Label.Secret, Label.Confidential })
        {
            if (Reaches(counts, thresholds, candidate))
            {
                detected = candidate;
                break;
            }
        }

        return flaggedLabel is { } flag && flag > detected ? flag : detected;
    }

    /// <summary>Returns true if any detector count meets the threshold configured for <paramref name="label"/>.</summary>
    /// <param name="counts">Detector counts.</param>
    /// <param name="thresholds">Bundle thresholds.</param>
    /// <param name="label">Label to test.</param>
    /// <returns>True when at least one threshold is met.</returns>
    private static bool Reaches(IReadOnlyDictionary<string, int> counts, LabelThresholds thresholds, Label label)
    {
        if (!thresholds.ByLabel.TryGetValue(label, out IReadOnlyDictionary<string, int>? perDetector))
        {
            return false;
        }

        foreach ((string detector, int minimum) in perDetector)
        {
            // A threshold of zero or less is treated as "disabled" so a malformed bundle cannot
            // label every file Secret.
            if (minimum > 0 && counts.TryGetValue(detector, out int count) && count >= minimum)
            {
                return true;
            }
        }

        return false;
    }
}
