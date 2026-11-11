// Dlp.Detection / Detectors/IDetector.cs
// Purpose: contract implemented by every deterministic detector (REV7.2 4.2). Detectors are
// stateless, receive normalised text and return masked matches only.

namespace Dlp.Detection.Detectors;

/// <summary>A deterministic detector over normalised text.</summary>
public interface IDetector
{
    /// <summary>Detector identifier used in counts and thresholds (see <see cref="DetectorNames"/>).</summary>
    string Name { get; }

    /// <summary>
    /// Finds matches in one normalised text segment. Implementations must run in time linear in
    /// the segment length and must not retain the text.
    /// </summary>
    /// <param name="text">Normalised text segment.</param>
    /// <param name="options">Scan options.</param>
    /// <returns>Accepted matches (confidence at or above <see cref="DetectionOptions.MinConfidence"/>).</returns>
    IEnumerable<DetectorMatch> Detect(string text, DetectionOptions options);
}
