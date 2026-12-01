// Dlp.Service / Scanning/ScanScheduler.cs
// Purpose: IMPL 2.1.2 "ScanScheduler" (build step A4). Takes paths from the ScanQueue one at a
// time, reads the cache key and the bytes from one handle, answers from the label cache when the
// key is unchanged, otherwise hashes the bytes and sends them to the sandboxed worker, applies the
// administrator flag and stores the result and a finding record (REV7.2 4.2, 4.3).
// Security:
// - the worker is untrusted (it parses hostile documents): its result is validated field by
//   field, its hash must equal the service's own, and a flag can only raise its label;
// - failures never mark content clean: timeout, resource limit, worker failure and oversize all
//   end as Pending with a reason, so the policy's pending action applies;
// - file bytes pass through the service in 1 MiB chunks (hash, then stream to the worker) that
//   are wiped after use; whole files are never buffered (REV7.2 3.2 memory budget);
// - a cached label is reused only if it was computed with the same detection settings;
// - paths are never logged (the Event Log is readable by users) and are stored encrypted.

using System.Globalization;
using System.Security.Cryptography;
using System.Text.Json;
using Dlp.Contracts;
using Dlp.Contracts.Worker;
using Dlp.Detection;
using Dlp.Service.Cache;
using Dlp.Service.Hosting;
using Dlp.Service.Infrastructure;
using Dlp.Service.Policy;
using Google.Protobuf;
using Microsoft.Data.Sqlite;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace Dlp.Service.Scanning;

/// <summary>Scheduler settings.</summary>
public sealed class ScanSchedulerOptions
{
    /// <summary>Files larger than this are not parsed (Pending, <c>size_limit</c>).</summary>
    public long MaxFileBytes { get; init; } = WorkerFraming.MaxContentBytes;

    /// <summary>Extra attempts after a <see cref="WorkerOutcomeKind.Failed"/> outcome.</summary>
    public int FailedRetries { get; init; } = 2;

    /// <summary>Delay before the first retry (doubled for each further one).</summary>
    public TimeSpan RetryDelay { get; init; } = TimeSpan.FromSeconds(1);
}

/// <summary>What happened to one request.</summary>
public enum ScanDisposition
{
    /// <summary>The cache key was unchanged; the stored result was reused.</summary>
    Cached,

    /// <summary>The file was hashed and analysed (the state may still be Pending).</summary>
    Scanned,

    /// <summary>The file was not read (gone, link, directory, not local, rejected path).</summary>
    Skipped,

    /// <summary>The file changed while it was read; the next change event queues it again.</summary>
    Changed,
}

/// <summary>Counters reported by dlpctl status.</summary>
public sealed class ScanStatistics
{
    private long _scanned;
    private long _cached;
    private long _skipped;
    private long _workerFailures;

    /// <summary>Files analysed since start.</summary>
    public long Scanned => Interlocked.Read(ref _scanned);

    /// <summary>Requests answered from the cache since start.</summary>
    public long Cached => Interlocked.Read(ref _cached);

    /// <summary>Requests skipped since start.</summary>
    public long Skipped => Interlocked.Read(ref _skipped);

    /// <summary>Files that ended Pending because the worker failed, timed out or hit a limit.</summary>
    public long WorkerFailures => Interlocked.Read(ref _workerFailures);

    internal void Count(ScanDisposition disposition)
    {
        switch (disposition)
        {
            case ScanDisposition.Scanned:
                Interlocked.Increment(ref _scanned);
                break;
            case ScanDisposition.Cached:
                Interlocked.Increment(ref _cached);
                break;
            case ScanDisposition.Skipped or ScanDisposition.Changed:
                Interlocked.Increment(ref _skipped);
                break;
        }
    }

    internal void CountWorkerFailure() => Interlocked.Increment(ref _workerFailures);
}

/// <summary>Background scan loop (concurrency 1).</summary>
public sealed partial class ScanScheduler : BackgroundService
{
    /// <summary>Outbox record kind for finding records.</summary>
    public const string FindingKind = "finding";

    /// <summary>Column name binding the encrypted path in finding records.</summary>
    public const string FindingPathColumn = "outbox.finding.path";

    private const int HashChunkBytes = 1024 * 1024;
    private const long LastSeenRefreshSeconds = 24 * 60 * 60;
    private const int MaxResultDetectors = 32;
    private const int MaxResultReasons = 64;
    private const int MaxReasonLength = 64;

    private static readonly HashSet<string> KnownDetectors = new(StringComparer.Ordinal)
    {
        DetectorNames.Nid, DetectorNames.Meeza, DetectorNames.Card, DetectorNames.Iban, DetectorNames.Mobile,
        DetectorNames.TaxId, DetectorNames.Passport, DetectorNames.Secret, DetectorNames.Canary,
    };

    private readonly ScanQueue _queue;
    private readonly IWorkerSandbox _sandbox;
    private readonly LabelCache _cache;
    private readonly IColumnProtector _protector;
    private readonly PolicyStore _policy;
    private readonly AgentState _state;
    private readonly TimeProvider _time;
    private readonly ScanSchedulerOptions _options;
    private readonly ILogger<ScanScheduler> _logger;
    private volatile DetectionFingerprint? _detectionConfig;

    /// <summary>Creates the scheduler.</summary>
    /// <param name="queue">Input queue.</param>
    /// <param name="sandbox">Worker sandbox.</param>
    /// <param name="cache">Label cache.</param>
    /// <param name="protector">Column protector (encrypts the path in finding records).</param>
    /// <param name="policy">Policy store (thresholds and canaries from the effective bundle).</param>
    /// <param name="state">Readiness state.</param>
    /// <param name="time">Clock.</param>
    /// <param name="options">Settings.</param>
    /// <param name="logger">Logger.</param>
    public ScanScheduler(ScanQueue queue, IWorkerSandbox sandbox, LabelCache cache, IColumnProtector protector,
        PolicyStore policy, AgentState state, TimeProvider time, ScanSchedulerOptions options, ILogger<ScanScheduler> logger)
    {
        ArgumentNullException.ThrowIfNull(options);
        if (options.MaxFileBytes < 1 || options.MaxFileBytes > WorkerFraming.MaxContentBytes || options.FailedRetries < 0)
        {
            throw new ArgumentOutOfRangeException(nameof(options));
        }

        _queue = queue;
        _sandbox = sandbox;
        _cache = cache;
        _protector = protector;
        _policy = policy;
        _state = state;
        _time = time;
        _options = options;
        _logger = logger;
    }

    /// <summary>Counters since start.</summary>
    public ScanStatistics Statistics { get; } = new();

    /// <summary>Number of queued paths.</summary>
    public int QueueDepth => _queue.Count;

    /// <summary>Scans one path now (the loop calls this for every dequeued path).</summary>
    /// <param name="path">Absolute path.</param>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <returns>What happened.</returns>
    public Task<ScanDisposition> ScanFileAsync(string path, CancellationToken cancellationToken) =>
        ScanFileAsync(path, ScanPriority.Change, cancellationToken);

    /// <summary>
    /// Scans one path. Initial-priority files (the inventory) are read with very-low I/O priority
    /// and parsed by a below-normal-priority worker (REV7.2 4.3 "background mode").
    /// </summary>
    /// <param name="path">Absolute path.</param>
    /// <param name="priority">Queue priority the path was dequeued at.</param>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <returns>What happened.</returns>
    public async Task<ScanDisposition> ScanFileAsync(string path, ScanPriority priority, CancellationToken cancellationToken)
    {
        ArgumentException.ThrowIfNullOrEmpty(path);
        OpenStatus status = ScanFile.TryOpen(path, out ScanFile? file);
        if (status != OpenStatus.Opened)
        {
            LogSkipped(_logger, status);
            return Done(ScanDisposition.Skipped);
        }

        using (file)
        {
            bool background = priority == ScanPriority.Initial;
            if (background)
            {
                file!.UseBackgroundIo();
            }

            FileIdentity identity = file!.Identity;
            PolicyBundle bundle = _policy.Effective;
            string config = DetectionConfig(bundle);
            CachedFile? cached = _cache.TryGetFresh(identity.VolumeSerial, identity.FileId, identity.Size,
                identity.LastWriteUtcTicks, identity.Usn, config);
            if (cached is not null)
            {
                Label raised = Raise(cached.Label, _cache.GetFlag(cached.Sha256));
                DateTimeOffset now = _time.GetUtcNow();

                // Rewrite only when something changed: the label (flag), the path (renames keep the
                // file ID) or a last-seen time old enough to matter for pruning.
                if (raised != cached.Label || !string.Equals(cached.Path, path, StringComparison.Ordinal)
                    || now.ToUnixTimeSeconds() - cached.LastSeen >= LastSeenRefreshSeconds)
                {
                    _cache.UpsertFile(cached with { Label = raised, Path = path, Name = Path.GetFileName(path) }, now);
                }

                return Done(ScanDisposition.Cached);
            }

            return identity.Size > _options.MaxFileBytes
                ? Done(RecordOversize(file, path, bundle, config))
                : Done(await AnalyzeAsync(file, path, bundle, config, background, cancellationToken).ConfigureAwait(false));
        }
    }

    /// <inheritdoc />
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        await _state.Ready.WaitAsync(stoppingToken).ConfigureAwait(false);
        while (!stoppingToken.IsCancellationRequested)
        {
            (string path, ScanPriority priority) = await _queue.DequeueAsync(stoppingToken).ConfigureAwait(false);
            try
            {
                await ScanFileAsync(path, priority, stoppingToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                break;
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or SqliteException
                                           or InvalidOperationException or System.ComponentModel.Win32Exception)
            {
                LogScanFailed(_logger, ex.GetType().Name);
            }
        }
    }

    /// <summary>Validates an untrusted worker result against the content the service hashed.</summary>
    /// <param name="result">Worker result.</param>
    /// <param name="sha256">Service-computed hash.</param>
    /// <returns>True when every field is in range.</returns>
    internal static bool IsValidResult(WorkerResult result, string sha256)
    {
        if (!string.Equals(result.Sha256, sha256, StringComparison.Ordinal)
            || !Enum.IsDefined((Label)result.Label) || !Enum.IsDefined((ScanState)result.State)
            || !Enum.IsDefined((FileKind)result.FileType)
            || result.DetectorCounts.Count > MaxResultDetectors || result.Reasons.Count > MaxResultReasons)
        {
            return false;
        }

        foreach ((string detector, int count) in result.DetectorCounts)
        {
            if (!KnownDetectors.Contains(detector) || count < 0)
            {
                return false;
            }
        }

        foreach (string reason in result.Reasons)
        {
            if (reason.Length is 0 or > MaxReasonLength
                || !reason.All(c => char.IsAsciiLetterLower(c) || char.IsAsciiDigit(c) || c is '_' or ':'))
            {
                return false;
            }
        }

        return true;
    }

    /// <summary>Returns the higher of a label and an optional flag (flags only raise).</summary>
    /// <param name="label">Label.</param>
    /// <param name="flag">Flag label.</param>
    /// <returns>Label.</returns>
    private static Label Raise(Label label, Label? flag) => flag is { } f && f > label ? f : label;

    /// <summary>Converts a .NET enum name to the snake_case wire form (UnscannedImage -> unscanned_image).</summary>
    /// <param name="name">Enum member name.</param>
    /// <returns>Wire name.</returns>
    private static string Snake(string name)
    {
        var builder = new System.Text.StringBuilder(name.Length + 4);
        for (int i = 0; i < name.Length; i++)
        {
            if (char.IsAsciiLetterUpper(name[i]) && i > 0)
            {
                builder.Append('_');
            }

            builder.Append(char.ToLowerInvariant(name[i]));
        }

        return builder.ToString();
    }

    /// <summary>
    /// Hashes the file, streams it to the worker and stores the outcome. The file is never held
    /// in service memory as a whole (REV7.2 3.2: service under 100 MB); the worker's hash must
    /// equal the service's, and the identity is checked again after the run, so the stored label
    /// belongs to exactly the hashed version of the file.
    /// </summary>
    /// <param name="file">Open file.</param>
    /// <param name="path">Path.</param>
    /// <param name="bundle">Effective policy snapshot for this scan.</param>
    /// <param name="config">Detection fingerprint.</param>
    /// <param name="background">Run the worker at below-normal priority.</param>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <returns>Disposition.</returns>
    private async Task<ScanDisposition> AnalyzeAsync(ScanFile file, string path, PolicyBundle bundle, string config, bool background,
        CancellationToken cancellationToken)
    {
        string? sha256 = HashFile(file);
        if (sha256 is null || !IsUnchanged(file))
        {
            return ScanDisposition.Changed;
        }

        Label? flag = _cache.GetFlag(sha256);
        WorkerJob job = BuildJob(path, checked((int)file.Identity.Size), flag, bundle);

        (WorkerResult? result, string failureReason) = await RunWithRetriesAsync(
            job, (stream, ct) => CopyContentAsync(file, stream, ct), background, sha256, cancellationToken).ConfigureAwait(false);
        if (!IsUnchanged(file))
        {
            return ScanDisposition.Changed;
        }

        if (result is null)
        {
            Statistics.CountWorkerFailure();
            Store(file.Identity, path, sha256, LabelResolver.Resolve(new Dictionary<string, int>(), bundle.Thresholds, flag),
                ScanState.Pending, FileKind.Unknown, new Dictionary<string, int>(), [failureReason], bundle, config);
        }
        else
        {
            Store(file.Identity, path, sha256, Raise((Label)result.Label, flag), (ScanState)result.State,
                (FileKind)result.FileType, new Dictionary<string, int>(result.DetectorCounts, StringComparer.Ordinal),
                [.. result.Reasons], bundle, config);
        }

        return ScanDisposition.Scanned;
    }

    /// <summary>Streams the file from offset 0 to the worker in bounded chunks.</summary>
    /// <param name="file">Open file.</param>
    /// <param name="destination">Worker stdin.</param>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <returns>A task.</returns>
    /// <exception cref="IOException">If the file became shorter (the identity check then reports Changed).</exception>
    private static async Task CopyContentAsync(ScanFile file, Stream destination, CancellationToken cancellationToken)
    {
        byte[] chunk = new byte[HashChunkBytes];
        try
        {
            long offset = 0;
            while (offset < file.Identity.Size)
            {
                int wanted = (int)Math.Min(chunk.Length, file.Identity.Size - offset);
                int read = RandomAccess.Read(file.Handle, chunk.AsSpan(0, wanted), offset);
                if (read == 0)
                {
                    throw new IOException("File shrank while it was read.");
                }

                await destination.WriteAsync(chunk.AsMemory(0, read), cancellationToken).ConfigureAwait(false);
                offset += read;
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(chunk);
        }
    }

    /// <summary>
    /// Runs the job, retrying <see cref="WorkerOutcomeKind.Failed"/> outcomes and invalid results
    /// with back-off. Timeout and resource limit are not retried: the same file would hit them again.
    /// </summary>
    /// <param name="job">Job.</param>
    /// <param name="content">Streams the file bytes (called once per attempt).</param>
    /// <param name="background">Run the worker at below-normal priority.</param>
    /// <param name="sha256">Service-computed hash.</param>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <returns>A validated result, or null and the reason code to record.</returns>
    private async Task<(WorkerResult? Result, string FailureReason)> RunWithRetriesAsync(
        WorkerJob job, WorkerContentWriter content, bool background, string sha256, CancellationToken cancellationToken)
    {
        TimeSpan delay = _options.RetryDelay;
        for (int attempt = 1; attempt <= _options.FailedRetries + 1; attempt++)
        {
            if (attempt > 1)
            {
                await Task.Delay(delay, _time, cancellationToken).ConfigureAwait(false);
                delay += delay;
            }

            WorkerOutcome outcome = await _sandbox.RunAsync(job, content, background, cancellationToken).ConfigureAwait(false);
            if (outcome.Kind == WorkerOutcomeKind.Completed && outcome.Result is not null && IsValidResult(outcome.Result, sha256))
            {
                return (outcome.Result, string.Empty);
            }

            LogWorkerOutcome(_logger, outcome.Kind,
                outcome.Kind == WorkerOutcomeKind.Completed ? "invalid_result" : outcome.Detail, attempt);
            switch (outcome.Kind)
            {
                case WorkerOutcomeKind.Timeout:
                    return (null, ReasonCodes.ScanTimeout);
                case WorkerOutcomeKind.ResourceLimit:
                    return (null, ReasonCodes.ResourceLimit);
            }
        }

        return (null, ReasonCodes.WorkerFailed);
    }

    /// <summary>Records a file above the size limit as Pending without parsing it (the hash is still computed).</summary>
    /// <param name="file">Open file.</param>
    /// <param name="path">Path.</param>
    /// <param name="bundle">Effective policy snapshot for this scan.</param>
    /// <param name="config">Detection fingerprint.</param>
    /// <returns>Disposition.</returns>
    private ScanDisposition RecordOversize(ScanFile file, string path, PolicyBundle bundle, string config)
    {
        string? sha256 = HashFile(file);
        if (sha256 is null || !IsUnchanged(file))
        {
            return ScanDisposition.Changed;
        }

        Store(file.Identity, path, sha256,
            LabelResolver.Resolve(new Dictionary<string, int>(), bundle.Thresholds, _cache.GetFlag(sha256)),
            ScanState.Pending, FileKind.Unknown, new Dictionary<string, int>(), [ReasonCodes.SizeLimit], bundle, config);
        return ScanDisposition.Scanned;
    }

    /// <summary>Hashes the file from offset 0 in bounded chunks.</summary>
    /// <param name="file">Open file.</param>
    /// <returns>Lower-case hex SHA-256, or null when the file became shorter.</returns>
    private static string? HashFile(ScanFile file)
    {
        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        byte[] chunk = new byte[HashChunkBytes];
        try
        {
            long offset = 0;
            while (offset < file.Identity.Size)
            {
                int wanted = (int)Math.Min(chunk.Length, file.Identity.Size - offset);
                int read = RandomAccess.Read(file.Handle, chunk.AsSpan(0, wanted), offset);
                if (read == 0)
                {
                    return null;
                }

                hash.AppendData(chunk, 0, read);
                offset += read;
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(chunk);
        }

        return Convert.ToHexStringLower(hash.GetHashAndReset());
    }

    /// <summary>
    /// Fingerprint of everything besides the bytes that decides a label: the detection engine
    /// version and the bundle's thresholds, canaries and limits as sent to the worker. Cached per
    /// bundle instance, because the bundle object is replaced whenever a new policy is installed.
    /// </summary>
    /// <param name="bundle">Effective policy.</param>
    /// <returns>Lower-case hex SHA-256.</returns>
    private string DetectionConfig(PolicyBundle bundle)
    {
        DetectionFingerprint? last = _detectionConfig;
        if (last is not null && ReferenceEquals(last.Bundle, bundle))
        {
            return last.Value;
        }

        WorkerJob template = BuildJob(string.Empty, 0, null, bundle);
        template.Today = string.Empty;

        // The module version ID changes whenever the detection library is rebuilt from different source.
        Guid engine = typeof(DetectionPipeline).Assembly.ManifestModule.ModuleVersionId;
        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        hash.AppendData(engine.ToByteArray());
        hash.AppendData(template.ToByteArray());
        string value = Convert.ToHexStringLower(hash.GetHashAndReset());
        _detectionConfig = new DetectionFingerprint(bundle, value);
        return value;
    }

    /// <summary>True when the file's key is the same as when it was opened.</summary>
    /// <param name="file">Open file.</param>
    /// <returns>True when unchanged.</returns>
    private static bool IsUnchanged(ScanFile file) =>
        file.ReadCurrentIdentity() is { } now && file.Identity.IsSameVersion(now);

    /// <summary>Builds the worker job from the effective bundle (never from the file).</summary>
    /// <param name="path">Path (only the file name is sent, for the extension check).</param>
    /// <param name="length">Content length.</param>
    /// <param name="flag">Flag label.</param>
    /// <param name="bundle">Effective policy.</param>
    /// <returns>Job.</returns>
    private WorkerJob BuildJob(string path, int length, Label? flag, PolicyBundle bundle)
    {
        var defaults = new DetectionOptions();
        var job = new WorkerJob
        {
            FileName = Path.GetFileName(path),
            Today = DateOnly.FromDateTime(_time.GetUtcNow().UtcDateTime).ToString("yyyy-MM-dd", CultureInfo.InvariantCulture),
            FlaggedLabel = flag is { } f ? (int)f : -1,
            MaxDecompressedBytes = defaults.MaxDecompressedBytes,
            MaxCharacters = defaults.MaxCharactersPerFile,
            ContentLength = length,
        };
        job.CanarySha256.AddRange(bundle.CanarySha256.Order(StringComparer.Ordinal));
        foreach ((Label label, IReadOnlyDictionary<string, int> perDetector) in bundle.Thresholds.ByLabel.OrderBy(kv => kv.Key))
        {
            foreach ((string detector, int minimum) in perDetector.OrderBy(kv => kv.Key, StringComparer.Ordinal))
            {
                // The worker rejects thresholds below 1; zero means "disabled" in the bundle.
                if (minimum >= 1)
                {
                    job.Thresholds.Add(new LabelThreshold { Label = (int)label, Detector = detector, Minimum = minimum });
                }
            }
        }

        return job;
    }

    /// <summary>Stores the entry and, when it matters to the server, a finding record.</summary>
    /// <param name="identity">Cache key.</param>
    /// <param name="path">Path.</param>
    /// <param name="sha256">Hash.</param>
    /// <param name="label">Final label.</param>
    /// <param name="state">Scan state.</param>
    /// <param name="fileType">File type.</param>
    /// <param name="counts">Detector counts.</param>
    /// <param name="reasons">Reason codes.</param>
    /// <param name="bundle">Policy the label was computed with.</param>
    /// <param name="config">Detection fingerprint the label was computed with.</param>
    private void Store(FileIdentity identity, string path, string sha256, Label label, ScanState state, FileKind fileType,
        IReadOnlyDictionary<string, int> counts, IReadOnlyList<string> reasons, PolicyBundle bundle, string config)
    {
        DateTimeOffset now = _time.GetUtcNow();
        _cache.UpsertFile(new CachedFile
        {
            VolumeSerial = identity.VolumeSerial,
            FileId = identity.FileId,
            Size = identity.Size,
            LastWriteUtcTicks = identity.LastWriteUtcTicks,
            Usn = identity.Usn,
            Sha256 = sha256,
            Label = label,
            State = state,
            FileType = fileType,
            Reasons = reasons,
            Path = path,
            Name = Path.GetFileName(path),
            DetectionConfig = config,
        }, now);

        if (label >= Label.Confidential || state != ScanState.Scanned)
        {
            _cache.Enqueue(FindingKind, BuildFinding(path, sha256, label, state, fileType, identity.Size, counts, reasons, bundle, now), now);
        }
    }

    /// <summary>
    /// Serialises a finding record (docs/contracts/agent-server-crypto.md C9): hash, label, state,
    /// type, size, counts and reasons in clear; the path only as an AES-GCM blob under the column key.
    /// </summary>
    /// <returns>UTF-8 JSON.</returns>
    private byte[] BuildFinding(string path, string sha256, Label label, ScanState state, FileKind fileType, long size,
        IReadOnlyDictionary<string, int> counts, IReadOnlyList<string> reasons, PolicyBundle bundle, DateTimeOffset now)
    {
        using var buffer = new MemoryStream();
        using (var writer = new Utf8JsonWriter(buffer))
        {
            writer.WriteStartObject();
            writer.WriteString("sha256", sha256);
            writer.WriteString("label", Snake(label.ToString()));
            writer.WriteString("state", Snake(state.ToString()));
            writer.WriteString("file_type", Snake(fileType.ToString()));
            writer.WriteNumber("size", size);
            writer.WriteStartObject("detector_counts");
            foreach ((string detector, int count) in counts.OrderBy(kv => kv.Key, StringComparer.Ordinal))
            {
                writer.WriteNumber(detector, count);
            }

            writer.WriteEndObject();
            writer.WriteStartArray("reasons");
            foreach (string reason in reasons)
            {
                writer.WriteStringValue(reason);
            }

            writer.WriteEndArray();
            writer.WriteNumber("policy_version", bundle.Version);
            writer.WriteString("scanned_at", now.UtcDateTime.ToString("yyyy-MM-ddTHH:mm:ssZ", CultureInfo.InvariantCulture));
            writer.WriteBase64String("path_enc", _protector.Protect(FindingPathColumn, path));
            writer.WriteEndObject();
        }

        return buffer.ToArray();
    }

    /// <summary>Updates the counters.</summary>
    /// <param name="disposition">Disposition.</param>
    /// <returns>The same disposition.</returns>
    private ScanDisposition Done(ScanDisposition disposition)
    {
        Statistics.Count(disposition);
        return disposition;
    }

    /// <summary>Detection fingerprint computed for one bundle instance.</summary>
    /// <param name="Bundle">Bundle the value belongs to.</param>
    /// <param name="Value">Fingerprint.</param>
    private sealed record DetectionFingerprint(PolicyBundle Bundle, string Value);

    [LoggerMessage(EventId = EventIds.ScanSkipped, Level = LogLevel.Debug, Message = "scan request skipped ({Status})")]
    private static partial void LogSkipped(ILogger logger, OpenStatus status);

    [LoggerMessage(EventId = EventIds.ScanWorkerFailed, Level = LogLevel.Warning,
        Message = "parser worker outcome {Kind} ({Detail}), attempt {Attempt}")]
    private static partial void LogWorkerOutcome(ILogger logger, WorkerOutcomeKind kind, string detail, int attempt);

    [LoggerMessage(EventId = EventIds.ScanFailed, Level = LogLevel.Warning,
        Message = "scan failed ({ErrorType}); continuing with the next file")]
    private static partial void LogScanFailed(ILogger logger, string errorType);
}
