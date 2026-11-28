// Dlp.Worker / Program.cs
// Purpose: sandboxed parser process (IMPL-DLP-01 2.1.1, build step A4). Started by the service's
// WorkerSandbox inside an AppContainer and a Job object (256 MB, one CPU, 60 s), it reads one
// WorkerJob and the file bytes from stdin, runs DetectionPipeline and writes one WorkerResult to
// stdout, then exits. It opens no files, sockets or registry keys of its own.
// Security: the process never writes text to stdout or stderr (nothing a hostile document controls
// can reach the service except the bounded result frame), and exits with a distinct code per
// failure class so the service can tell a protocol error from a resource limit.

using System.Diagnostics.CodeAnalysis;
using System.Globalization;
using Dlp.Contracts;
using Dlp.Contracts.Worker;
using Dlp.Detection;
using Google.Protobuf;

namespace Dlp.Worker;

/// <summary>Worker entry point.</summary>
internal static class Program
{
    /// <summary>Processes one job.</summary>
    /// <returns>Exit code from <see cref="WorkerFraming"/>.</returns>
    private static int Main()
    {
        WorkerJob job;
        byte[] content;
        try
        {
            using Stream stdin = Console.OpenStandardInput();
            (job, content) = WorkerFraming.ReadJob(stdin, WorkerFraming.MaxContentBytes);
        }
        catch (Exception ex) when (ex is InvalidDataException or InvalidProtocolBufferException or IOException)
        {
            return WorkerFraming.ExitBadJob;
        }
        catch (OutOfMemoryException)
        {
            return WorkerFraming.ExitResourceLimit;
        }

        try
        {
            if (!TryBuildOptions(job, out DetectionOptions? options, out LabelThresholds? thresholds))
            {
                return WorkerFraming.ExitBadJob;
            }

            Label? flagged = job.FlaggedLabel >= 0 ? (Label)job.FlaggedLabel : null;
            using var stream = new MemoryStream(content, writable: false);
            FindingRecord record = DetectionPipeline.Analyze(stream, job.FileName, options, thresholds, flagged);

            using Stream stdout = Console.OpenStandardOutput();
            WorkerFraming.WriteResult(stdout, ToResult(record));
            return WorkerFraming.ExitOk;
        }
        catch (OutOfMemoryException)
        {
            return WorkerFraming.ExitResourceLimit;
        }
    }

    /// <summary>Maps the job fields to detection options; false when a field is invalid.</summary>
    /// <param name="job">Job header.</param>
    /// <param name="options">Detection options.</param>
    /// <param name="thresholds">Label thresholds.</param>
    /// <returns>True when valid.</returns>
    private static bool TryBuildOptions(
        WorkerJob job,
        [NotNullWhen(true)] out DetectionOptions? options,
        [NotNullWhen(true)] out LabelThresholds? thresholds)
    {
        options = null;
        thresholds = null;
        if (!DateOnly.TryParseExact(job.Today, "yyyy-MM-dd", CultureInfo.InvariantCulture, DateTimeStyles.None, out DateOnly today)
            || job.MaxDecompressedBytes <= 0 || job.MaxCharacters <= 0
            || job.FlaggedLabel > (int)Label.Secret)
        {
            return false;
        }

        var byLabel = new Dictionary<Label, Dictionary<string, int>>();
        foreach (LabelThreshold t in job.Thresholds)
        {
            if (!Enum.IsDefined((Label)t.Label) || string.IsNullOrEmpty(t.Detector) || t.Minimum < 1)
            {
                return false;
            }

            if (!byLabel.TryGetValue((Label)t.Label, out Dictionary<string, int>? perDetector))
            {
                perDetector = new Dictionary<string, int>(StringComparer.Ordinal);
                byLabel[(Label)t.Label] = perDetector;
            }

            perDetector[t.Detector] = t.Minimum;
        }

        options = new DetectionOptions
        {
            Today = today,
            CanarySha256 = new HashSet<string>(job.CanarySha256, StringComparer.Ordinal),
            MeezaBinPrefixes = [.. job.MeezaBinPrefixes],
            MaxDecompressedBytes = job.MaxDecompressedBytes,
            MaxCharactersPerFile = job.MaxCharacters,
        };
        thresholds = new LabelThresholds(byLabel.ToDictionary(
            kv => kv.Key, kv => (IReadOnlyDictionary<string, int>)kv.Value));
        return true;
    }

    /// <summary>Converts a finding record to the wire result.</summary>
    /// <param name="record">Finding.</param>
    /// <returns>Result message.</returns>
    private static WorkerResult ToResult(FindingRecord record)
    {
        var result = new WorkerResult
        {
            Sha256 = record.Sha256,
            Label = (int)record.Label,
            State = (int)record.State,
            FileType = (int)record.FileType,
        };
        foreach ((string detector, int count) in record.DetectorCounts)
        {
            result.DetectorCounts[detector] = count;
        }

        result.Reasons.AddRange(record.Reasons);
        return result;
    }
}
