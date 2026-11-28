// Dlp.Service.Tests / ScanSchedulerTests.cs
// Purpose: ScanScheduler behaviour with a scripted fake sandbox (IMPL A4 "tests drive the
// scheduler with a fake sandbox"): cache reuse, retries, failure reasons, untrusted-result
// validation, flags, the size limit, finding records and path handling. ScanQueue ordering and
// bounds are tested at the end.

using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Dlp.Contracts.Admin;
using Dlp.Contracts.Worker;
using Dlp.Detection;
using Dlp.Service.Cache;
using Dlp.Service.Hosting;
using Dlp.Service.Scanning;
using Microsoft.Extensions.Logging.Abstractions;

namespace Dlp.Service.Tests;

/// <summary>Sandbox that replays scripted outcomes and records every job.</summary>
internal sealed class FakeSandbox : IWorkerSandbox
{
    private readonly Queue<Func<WorkerJob, ReadOnlyMemory<byte>, WorkerOutcome>> _script = new();

    public List<WorkerJob> Jobs { get; } = [];

    /// <summary>Background flag of every run, in order.</summary>
    public List<bool> Background { get; } = [];

    /// <summary>Default when the script is empty: Completed, Internal, no counts, correct hash.</summary>
    public Func<WorkerJob, ReadOnlyMemory<byte>, WorkerOutcome> Fallback { get; set; } = (_, content) => Completed(content, Label.Internal);

    public static WorkerOutcome Completed(ReadOnlyMemory<byte> content, Label label, int nid = 0, Action<WorkerResult>? edit = null)
    {
        var result = new WorkerResult
        {
            Sha256 = Convert.ToHexStringLower(SHA256.HashData(content.Span)),
            Label = (int)label,
            State = (int)ScanState.Scanned,
            FileType = (int)FileKind.PlainText,
        };
        if (nid > 0)
        {
            result.DetectorCounts[DetectorNames.Nid] = nid;
            result.Reasons.Add("nid:" + nid.ToString(System.Globalization.CultureInfo.InvariantCulture));
        }

        edit?.Invoke(result);
        return new WorkerOutcome(WorkerOutcomeKind.Completed, result, "exit:0x0");
    }

    public void Then(Func<WorkerJob, ReadOnlyMemory<byte>, WorkerOutcome> step) => _script.Enqueue(step);

    public void Then(WorkerOutcomeKind kind) => _script.Enqueue((_, _) => new WorkerOutcome(kind, null, "scripted"));

    public async Task<WorkerOutcome> RunAsync(WorkerJob job, WorkerContentWriter writeContent, bool background, CancellationToken cancellationToken)
    {
        Jobs.Add(job);
        Background.Add(background);
        using var received = new MemoryStream();
        await writeContent(received, cancellationToken);
        Assert.Equal(job.ContentLength, received.Length);
        return (_script.Count > 0 ? _script.Dequeue() : Fallback)(job, received.ToArray());
    }
}

public sealed class ScanSchedulerTests : IDisposable
{
    private readonly ServiceTestEnvironment _env = new();
    private readonly FakeSandbox _sandbox = new();
    private readonly ScanQueue _queue = new();

    public void Dispose() => _env.Dispose();

    [Fact]
    public async Task Confidential_IsStoredWithFinding()
    {
        byte[] content = Encoding.UTF8.GetBytes("roster");
        string path = _env.WriteUserFile("roster.txt", content);
        _sandbox.Fallback = (_, c) => FakeSandbox.Completed(c, Label.Confidential, nid: 5);

        Assert.Equal(ScanDisposition.Scanned, await Scheduler().ScanFileAsync(path, CancellationToken.None));

        CachedFile stored = Assert.Single(_env.Cache.FindByHash(Sha(content)));
        Assert.Equal(Label.Confidential, stored.Label);
        Assert.Equal(path, stored.Path);
        WorkerJob job = Assert.Single(_sandbox.Jobs);
        Assert.Equal("roster.txt", job.FileName);
        Assert.Equal(content.Length, job.ContentLength);
        Assert.Equal(-1, job.FlaggedLabel);
        Assert.Contains(job.Thresholds, t => t.Detector == DetectorNames.Nid && t.Label == (int)Label.Confidential && t.Minimum == 5);

        using JsonDocument finding = SingleFinding();
        JsonElement root = finding.RootElement;
        Assert.Equal(Sha(content), root.GetProperty("sha256").GetString());
        Assert.Equal("confidential", root.GetProperty("label").GetString());
        Assert.Equal("scanned", root.GetProperty("state").GetString());
        Assert.Equal("plain_text", root.GetProperty("file_type").GetString());
        Assert.Equal(5, root.GetProperty("detector_counts").GetProperty("nid").GetInt32());
        Assert.Equal(0, root.GetProperty("policy_version").GetInt64());
        Assert.Equal(path, _env.Protector.Unprotect(ScanScheduler.FindingPathColumn, root.GetProperty("path_enc").GetBytesFromBase64()));
    }

    [Fact]
    public async Task Finding_NeverContainsPlainPath()
    {
        string path = _env.WriteUserFile("salaries-q3.txt", "x"u8.ToArray());
        _sandbox.Fallback = (_, c) => FakeSandbox.Completed(c, Label.Secret);
        await Scheduler().ScanFileAsync(path, CancellationToken.None);

        string payload = Encoding.UTF8.GetString(Assert.Single(_env.Cache.PeekOutbox(10)).Payload);
        Assert.DoesNotContain("salaries", payload, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task InternalScanned_HasNoFinding()
    {
        string path = _env.WriteUserFile("memo.txt", "memo"u8.ToArray());
        await Scheduler().ScanFileAsync(path, CancellationToken.None);
        Assert.Equal(0, _env.Cache.CountOutbox());
        Assert.Equal(1, _env.Cache.CountFiles());
    }

    [Fact]
    public async Task UnchangedFile_IsAnsweredFromCache()
    {
        string path = _env.WriteUserFile("memo.txt", "memo"u8.ToArray());
        ScanScheduler scheduler = Scheduler();

        Assert.Equal(ScanDisposition.Scanned, await scheduler.ScanFileAsync(path, CancellationToken.None));
        Assert.Equal(ScanDisposition.Cached, await scheduler.ScanFileAsync(path, CancellationToken.None));
        Assert.Single(_sandbox.Jobs);
        Assert.Equal(1, scheduler.Statistics.Scanned);
        Assert.Equal(1, scheduler.Statistics.Cached);
    }

    [Fact]
    public async Task ModifiedFile_IsRescanned()
    {
        string path = _env.WriteUserFile("memo.txt", "memo"u8.ToArray());
        ScanScheduler scheduler = Scheduler();
        await scheduler.ScanFileAsync(path, CancellationToken.None);

        File.WriteAllBytes(path, "memo, longer now"u8.ToArray());
        Assert.Equal(ScanDisposition.Scanned, await scheduler.ScanFileAsync(path, CancellationToken.None));
        Assert.Equal(2, _sandbox.Jobs.Count);
    }

    /// <summary>
    /// A rename writes a USN record, so the cache key (which includes the USN) no longer matches
    /// and the file is rescanned; the entry is keyed by file ID, so it is replaced, not duplicated.
    /// </summary>
    [Fact]
    public async Task RenamedFile_KeepsOneEntryWithNewPath()
    {
        string path = _env.WriteUserFile("a.txt", "memo"u8.ToArray());
        ScanScheduler scheduler = Scheduler();
        await scheduler.ScanFileAsync(path, CancellationToken.None);

        string renamed = Path.Combine(Path.GetDirectoryName(path)!, "b.txt");
        File.Move(path, renamed);
        await scheduler.ScanFileAsync(renamed, CancellationToken.None);
        Assert.Equal(1, _env.Cache.CountFiles());
        Assert.Equal(renamed, Assert.Single(_env.Cache.FindByHash(Sha("memo"u8.ToArray()))).Path);
    }

    [Fact]
    public async Task FailedTwice_ThenSucceeds()
    {
        string path = _env.WriteUserFile("memo.txt", "memo"u8.ToArray());
        _sandbox.Then(WorkerOutcomeKind.Failed);
        _sandbox.Then(WorkerOutcomeKind.Failed);
        _sandbox.Then((_, c) => FakeSandbox.Completed(c, Label.Confidential, nid: 5));

        ScanScheduler scheduler = Scheduler();
        await scheduler.ScanFileAsync(path, CancellationToken.None);
        Assert.Equal(3, _sandbox.Jobs.Count);
        Assert.Equal(Label.Confidential, Stored(path).Label);
        Assert.Equal(0, scheduler.Statistics.WorkerFailures);
    }

    [Fact]
    public async Task FailedThreeTimes_IsPendingWorkerFailed()
    {
        string path = _env.WriteUserFile("memo.txt", "memo"u8.ToArray());
        _sandbox.Fallback = (_, _) => new WorkerOutcome(WorkerOutcomeKind.Failed, null, "scripted");

        ScanScheduler scheduler = Scheduler();
        await scheduler.ScanFileAsync(path, CancellationToken.None);

        Assert.Equal(3, _sandbox.Jobs.Count);
        CachedFile stored = Stored(path);
        Assert.Equal(ScanState.Pending, stored.State);
        Assert.Equal(Label.Internal, stored.Label);
        Assert.Equal([ReasonCodes.WorkerFailed], stored.Reasons);
        Assert.Equal(1, scheduler.Statistics.WorkerFailures);
        using JsonDocument finding = SingleFinding();
        Assert.Equal("pending", finding.RootElement.GetProperty("state").GetString());
    }

    [Theory]
    [InlineData(WorkerOutcomeKind.Timeout, ReasonCodes.ScanTimeout)]
    [InlineData(WorkerOutcomeKind.ResourceLimit, ReasonCodes.ResourceLimit)]
    public async Task Limits_AreNotRetried(WorkerOutcomeKind kind, string reason)
    {
        string path = _env.WriteUserFile("big.zip", "PK"u8.ToArray());
        _sandbox.Then(kind);

        await Scheduler().ScanFileAsync(path, CancellationToken.None);
        Assert.Single(_sandbox.Jobs);
        CachedFile stored = Stored(path);
        Assert.Equal(ScanState.Pending, stored.State);
        Assert.Equal([reason], stored.Reasons);
    }

    public static TheoryData<string> InvalidResults => new()
    {
        "wrong_hash", "label_out_of_range", "state_out_of_range", "unknown_detector", "negative_count", "bad_reason", "too_many_reasons",
    };

    /// <summary>A result the service cannot trust is retried and, if it persists, the file ends Pending.</summary>
    [Theory]
    [MemberData(nameof(InvalidResults))]
    public async Task InvalidWorkerResult_IsRejected(string defect)
    {
        string path = _env.WriteUserFile("memo.txt", "memo"u8.ToArray());
        _sandbox.Fallback = (_, c) => FakeSandbox.Completed(c, Label.Public, edit: r =>
        {
            switch (defect)
            {
                case "wrong_hash": r.Sha256 = new string('0', 64); break;
                case "label_out_of_range": r.Label = 9; break;
                case "state_out_of_range": r.State = -1; break;
                case "unknown_detector": r.DetectorCounts["exfil"] = 1; break;
                case "negative_count": r.DetectorCounts[DetectorNames.Nid] = -5; break;
                case "bad_reason": r.Reasons.Add("Path C:\\Users\\x"); break;
                case "too_many_reasons": r.Reasons.AddRange(Enumerable.Repeat("x", 65)); break;
            }
        });

        await Scheduler().ScanFileAsync(path, CancellationToken.None);
        Assert.Equal(3, _sandbox.Jobs.Count);
        CachedFile stored = Stored(path);
        Assert.Equal(ScanState.Pending, stored.State);
        Assert.Equal([ReasonCodes.WorkerFailed], stored.Reasons);
    }

    [Fact]
    public async Task Flag_IsSentAndRaisesLabel()
    {
        byte[] content = "memo"u8.ToArray();
        string path = _env.WriteUserFile("memo.txt", content);
        _env.Cache.SetFlag(Sha(content), Label.Secret, _env.Time.GetUtcNow());

        await Scheduler().ScanFileAsync(path, CancellationToken.None);
        Assert.Equal((int)Label.Secret, Assert.Single(_sandbox.Jobs).FlaggedLabel);
        Assert.Equal(Label.Secret, Stored(path).Label);
    }

    [Fact]
    public async Task FlagAfterScan_RaisesCachedLabel()
    {
        byte[] content = "memo"u8.ToArray();
        string path = _env.WriteUserFile("memo.txt", content);
        ScanScheduler scheduler = Scheduler();
        await scheduler.ScanFileAsync(path, CancellationToken.None);

        _env.Cache.SetFlag(Sha(content), Label.Confidential, _env.Time.GetUtcNow());
        Assert.Equal(ScanDisposition.Cached, await scheduler.ScanFileAsync(path, CancellationToken.None));
        Assert.Equal(Label.Confidential, Stored(path).Label);
    }

    [Fact]
    public async Task FlagOnPendingFile_StillApplies()
    {
        byte[] content = "memo"u8.ToArray();
        string path = _env.WriteUserFile("memo.txt", content);
        _env.Cache.SetFlag(Sha(content), Label.Secret, _env.Time.GetUtcNow());
        _sandbox.Fallback = (_, _) => new WorkerOutcome(WorkerOutcomeKind.Failed, null, "scripted");

        await Scheduler().ScanFileAsync(path, CancellationToken.None);
        CachedFile stored = Stored(path);
        Assert.Equal(ScanState.Pending, stored.State);
        Assert.Equal(Label.Secret, stored.Label);
    }

    [Fact]
    public async Task Oversize_IsPendingWithoutParsing()
    {
        byte[] content = new byte[100];
        string path = _env.WriteUserFile("disk.img", content);

        await Scheduler(new ScanSchedulerOptions { MaxFileBytes = 10, RetryDelay = TimeSpan.Zero }).ScanFileAsync(path, CancellationToken.None);
        Assert.Empty(_sandbox.Jobs);
        CachedFile stored = Assert.Single(_env.Cache.FindByHash(Sha(content)));
        Assert.Equal(ScanState.Pending, stored.State);
        Assert.Equal([ReasonCodes.SizeLimit], stored.Reasons);
    }

    [Fact]
    public async Task MissingFileAndDirectory_AreSkipped()
    {
        ScanScheduler scheduler = Scheduler();
        string file = _env.WriteUserFile("gone.txt", "x"u8.ToArray());
        File.Delete(file);

        Assert.Equal(ScanDisposition.Skipped, await scheduler.ScanFileAsync(file, CancellationToken.None));
        Assert.Equal(ScanDisposition.Skipped, await scheduler.ScanFileAsync(Path.GetDirectoryName(file)!, CancellationToken.None));
        Assert.Empty(_sandbox.Jobs);
    }

    /// <summary>
    /// A symbolic link is refused, so a user cannot point the SYSTEM scanner at a protected file.
    /// Creating one needs Developer Mode or elevation; without either the scenario cannot arise
    /// for this user and the test has nothing to check (xunit 2 has no dynamic skip).
    /// </summary>
    [Fact]
    public async Task SymbolicLink_IsSkipped()
    {
        string target = _env.WriteUserFile("target.txt", "secret"u8.ToArray());
        string link = Path.Combine(Path.GetDirectoryName(target)!, "link.txt");
        try
        {
            File.CreateSymbolicLink(link, target);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return;
        }

        Assert.Equal(OpenStatus.Link, ScanFile.TryOpen(link, out ScanFile? file));
        Assert.Null(file);
        Assert.Equal(ScanDisposition.Skipped, await Scheduler().ScanFileAsync(link, CancellationToken.None));
    }

    [Theory]
    [InlineData(@"relative\file.txt")]
    [InlineData(@"\\?\C:\Windows\win.ini")]
    [InlineData(@"\\.\PhysicalDrive0")]
    [InlineData(@"\\server\share\file.txt")]
    [InlineData(@"C:\Windows\win.ini:hidden")]
    [InlineData(@"C:\Windows\..\Windows\win.ini")]
    [InlineData(@"C:/Windows/win.ini")]
    [InlineData("")]
    public void UnsafePaths_AreRejected(string path) => Assert.False(ScanFile.IsPlainLocalPath(path));

    [Fact]
    public void PlainPath_IsAccepted() => Assert.True(ScanFile.IsPlainLocalPath(@"C:\Users\someone\Documents\report.docx"));

    [Fact]
    public async Task Job_CarriesEffectivePolicy()
    {
        _env.DropInInbox("policy/v1");
        Policy.PolicyStore policy = _env.LoadPolicy();
        policy.ProcessInbox();
        Assert.NotNull(policy.Current);

        string path = _env.WriteUserFile("memo.txt", "memo"u8.ToArray());
        await Scheduler(policy: policy).ScanFileAsync(path, CancellationToken.None);

        WorkerJob job = Assert.Single(_sandbox.Jobs);
        Assert.Equal(policy.Effective.CanarySha256.Order(StringComparer.Ordinal), job.CanarySha256);
        Assert.Equal("2026-", job.Today[..5]);
    }

    // ScanQueue

    [Fact]
    public void Queue_DequeuesByPriority()
    {
        var queue = new ScanQueue();
        queue.TryEnqueue(@"C:\a", ScanPriority.Initial);
        queue.TryEnqueue(@"C:\b", ScanPriority.Change);
        queue.TryEnqueue(@"C:\c", ScanPriority.Connector);

        Assert.Equal([@"C:\c", @"C:\b", @"C:\a"], Drain(queue));
    }

    [Fact]
    public void Queue_CountsByPriority()
    {
        var queue = new ScanQueue();
        queue.TryEnqueue(@"C:\a", ScanPriority.Initial);
        queue.TryEnqueue(@"C:\b", ScanPriority.Initial);
        queue.TryEnqueue(@"C:\b", ScanPriority.Change);

        Assert.Equal(1, queue.CountAt(ScanPriority.Initial));
        Assert.Equal(1, queue.CountAt(ScanPriority.Change));
        Assert.Equal(0, queue.CountAt(ScanPriority.Connector));
    }

    [Fact]
    public void FileLookup_ReportsNoneCurrentStaleAndMissing()
    {
        string path = _env.WriteUserFile("lookup.txt", Encoding.UTF8.GetBytes("v1"));
        FileResponse none = FileLookup.Describe(_env.Cache, path);
        Assert.Equal("opened", none.OpenStatus);
        Assert.Equal("none", none.Entry);

        Assert.Equal(OpenStatus.Opened, ScanFile.TryOpen(path, out ScanFile? file));
        using (file)
        {
            FileIdentity id = file!.Identity;
            _env.Cache.UpsertFile(new CachedFile
            {
                VolumeSerial = id.VolumeSerial, FileId = id.FileId, Size = id.Size, LastWriteUtcTicks = id.LastWriteUtcTicks,
                Usn = id.Usn, Sha256 = new string('a', 64), Label = Label.Confidential, State = ScanState.Scanned,
                FileType = FileKind.PlainText, Reasons = [], Path = path, Name = "lookup.txt",
            }, _env.Time.GetUtcNow());
        }

        FileResponse current = FileLookup.Describe(_env.Cache, path);
        Assert.Equal(("current", "Confidential", "Scanned", "PlainText"), (current.Entry, current.Label, current.State, current.FileType));

        File.AppendAllText(path, " and more");
        Assert.Equal("stale", FileLookup.Describe(_env.Cache, path).Entry);

        File.Delete(path);
        Assert.Equal(("not_found", "none"), (FileLookup.Describe(_env.Cache, path).OpenStatus, FileLookup.Describe(_env.Cache, path).Entry));
        Assert.Equal("rejected_path", FileLookup.Describe(_env.Cache, @"\\server\share\x.txt").OpenStatus);
    }

    [Fact]
    public void Queue_DeduplicatesAndUpgrades()
    {
        var queue = new ScanQueue();
        queue.TryEnqueue(@"C:\a", ScanPriority.Initial);
        queue.TryEnqueue(@"C:\b", ScanPriority.Change);
        queue.TryEnqueue(@"C:\A", ScanPriority.Connector);
        queue.TryEnqueue(@"C:\b", ScanPriority.Initial);

        Assert.Equal(2, queue.Count);
        Assert.Equal([@"C:\A", @"C:\b"], Drain(queue));
        Assert.Equal(0, queue.Count);
    }

    [Fact]
    public void Queue_IsBounded()
    {
        var queue = new ScanQueue(capacity: 2);
        Assert.True(queue.TryEnqueue(@"C:\a", ScanPriority.Initial));
        Assert.True(queue.TryEnqueue(@"C:\b", ScanPriority.Initial));
        Assert.False(queue.TryEnqueue(@"C:\c", ScanPriority.Connector));
        Assert.True(queue.TryEnqueue(@"C:\a", ScanPriority.Connector));
    }

    [Fact]
    public void Queue_UpgradeChurn_StaysBounded()
    {
        var queue = new ScanQueue(capacity: 4);
        for (int i = 0; i < 1000; i++)
        {
            queue.TryEnqueue(@"C:\a", ScanPriority.Initial);
            queue.TryEnqueue(@"C:\a", ScanPriority.Connector);
            Assert.True(queue.TryDequeue(out _, out _));
        }

        Assert.Equal(0, queue.Count);
        Assert.False(queue.TryDequeue(out _, out _));
    }

    [Fact]
    public async Task Queue_DequeueWaitsForWork()
    {
        var queue = new ScanQueue();
        Task<(string Path, ScanPriority Priority)> pending = queue.DequeueAsync(CancellationToken.None);
        Assert.False(pending.IsCompleted);

        queue.TryEnqueue(@"C:\a", ScanPriority.Change);
        (string path, ScanPriority priority) = await pending.WaitAsync(TimeSpan.FromSeconds(5));
        Assert.Equal(@"C:\a", path);
        Assert.Equal(ScanPriority.Change, priority);
    }

    private static List<string> Drain(ScanQueue queue)
    {
        var paths = new List<string>();
        while (queue.TryDequeue(out string? path, out _))
        {
            paths.Add(path);
        }

        return paths;
    }

    private static string Sha(byte[] content) => Convert.ToHexStringLower(SHA256.HashData(content));

    /// <summary>Initial-scan files run the worker in background mode; change-driven files do not.</summary>
    [Fact]
    public async Task InitialPriority_RunsWorkerInBackground()
    {
        ScanScheduler scheduler = Scheduler();
        string inventory = _env.WriteUserFile("inventory.txt", "old"u8.ToArray());
        string edited = _env.WriteUserFile("edited.txt", "new"u8.ToArray());

        Assert.Equal(ScanDisposition.Scanned, await scheduler.ScanFileAsync(inventory, ScanPriority.Initial, CancellationToken.None));
        Assert.Equal(ScanDisposition.Scanned, await scheduler.ScanFileAsync(edited, ScanPriority.Change, CancellationToken.None));
        Assert.Equal([true, false], _sandbox.Background);
    }

    private ScanScheduler Scheduler(ScanSchedulerOptions? options = null, Policy.PolicyStore? policy = null) =>
        new(_queue, _sandbox, _env.Cache, _env.Protector, policy ?? _env.LoadPolicy(), new AgentState(_env.Time), _env.Time,
            options ?? new ScanSchedulerOptions { RetryDelay = TimeSpan.Zero }, NullLogger<ScanScheduler>.Instance);

    private CachedFile Stored(string path) =>
        Assert.Single(_env.Cache.FindByHash(Sha(File.ReadAllBytes(path))));

    private JsonDocument SingleFinding()
    {
        OutboxRecord record = Assert.Single(_env.Cache.PeekOutbox(10));
        Assert.Equal(ScanScheduler.FindingKind, record.Kind);
        return JsonDocument.Parse(record.Payload);
    }
}
