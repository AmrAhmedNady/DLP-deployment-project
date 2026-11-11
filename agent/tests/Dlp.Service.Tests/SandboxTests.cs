// Dlp.Service.Tests / SandboxTests.cs
// Purpose: integration tests that launch the real Dlp.Worker inside WorkerSandbox (A4 "done when":
// normal documents return findings, a zip bomb and a malformed PDF are contained, the memory cap
// is observed). The test output directory lives under the user profile, which an AppContainer
// cannot read, so the fixture grants the worker container read access to it (the installer gets
// this for free from the %ProgramFiles% ACL, which allows ALL APPLICATION PACKAGES).

using System.IO.Compression;
using System.Security.AccessControl;
using System.Text;
using Dlp.Contracts.Worker;
using Dlp.Detection;
using Dlp.Service.Scanning;

namespace Dlp.Service.Tests;

/// <summary>One sandbox per test class, with read access granted to the worker binaries.</summary>
public sealed class SandboxFixture : IDisposable
{
    public SandboxFixture()
    {
        Sandbox = new WorkerSandbox(new WorkerSandboxOptions
        {
            WorkerPath = Path.Combine(AppContext.BaseDirectory, "Dlp.Worker.exe"),
            Timeout = TimeSpan.FromSeconds(20),
        });

        var directory = new DirectoryInfo(AppContext.BaseDirectory);
        DirectorySecurity security = directory.GetAccessControl();
        security.AddAccessRule(new FileSystemAccessRule(Sandbox.ContainerSid, FileSystemRights.ReadAndExecute,
            InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.None, AccessControlType.Allow));
        directory.SetAccessControl(security);
    }

    public WorkerSandbox Sandbox { get; }

    public void Dispose() => Sandbox.Dispose();
}

public class SandboxTests : IClassFixture<SandboxFixture>
{
    private readonly WorkerSandbox _sandbox;

    public SandboxTests(SandboxFixture fixture) => _sandbox = fixture.Sandbox;

    /// <summary>A text file with five NIDs comes back Confidential from the sandboxed worker.</summary>
    [Fact]
    public async Task Worker_ReturnsFinding()
    {
        string text = string.Join('\n', Enumerable.Range(0, 5).Select(i => $"National ID: 2900101123456{i}"));
        WorkerOutcome outcome = await RunAsync(Encoding.UTF8.GetBytes(text), "roster.txt");

        Assert.True(outcome.Kind == WorkerOutcomeKind.Completed, outcome.Kind + " " + outcome.Detail);
        Assert.Equal((int)Label.Confidential, outcome.Result!.Label);
        Assert.Equal(5, outcome.Result.DetectorCounts[DetectorNames.Nid]);
    }

    /// <summary>A zip bomb is contained: the worker reports the archive limit instead of expanding it.</summary>
    [Fact]
    public async Task Worker_ContainsZipBomb()
    {
        using var zip = new MemoryStream();
        using (var archive = new ZipArchive(zip, ZipArchiveMode.Create, leaveOpen: true))
        {
            using Stream s = archive.CreateEntry("bomb.txt", CompressionLevel.SmallestSize).Open();
            s.Write(new byte[64 * 1024 * 1024]);
        }

        WorkerOutcome outcome = await RunAsync(zip.ToArray(), "bomb.zip");
        Assert.Equal(WorkerOutcomeKind.Completed, outcome.Kind);
        Assert.Contains(ReasonCodes.ArchiveLimit, outcome.Result!.Reasons);
        Assert.NotEqual((int)ScanState.Scanned, outcome.Result.State);
    }

    /// <summary>A malformed PDF is reported Pending, not a worker crash.</summary>
    [Fact]
    public async Task Worker_ContainsMalformedPdf()
    {
        WorkerOutcome outcome = await RunAsync(Encoding.ASCII.GetBytes("%PDF-1.7\n1 0 obj << /Length 99999999 >> stream\n\u0000\u0001"), "broken.pdf");
        Assert.Equal(WorkerOutcomeKind.Completed, outcome.Kind);
        Assert.NotEqual((int)ScanState.Scanned, outcome.Result!.State);
    }

    /// <summary>
    /// Exceeding the memory cap ends in ResourceLimit. The decompression budget is raised so the
    /// archive guard does not trip first, and the entry stays under the 200:1 ratio limit (64 random
    /// bytes per 8 KiB block) so only the job memory limit can stop it.
    /// </summary>
    [Fact]
    public async Task Worker_MemoryCapIsEnforced()
    {
        using var zip = new MemoryStream();
        using (var archive = new ZipArchive(zip, ZipArchiveMode.Create, leaveOpen: true))
        {
            var random = new Random(7);
            byte[] block = new byte[8 * 1024];
            using Stream s = archive.CreateEntry("large.bin", CompressionLevel.Fastest).Open();
            for (int i = 0; i < 400 * 128; i++)
            {
                random.NextBytes(block.AsSpan(0, 64));
                s.Write(block);
            }
        }

        WorkerOutcome outcome = await RunAsync(zip.ToArray(), "big.zip", maxDecompressed: 4L * 1024 * 1024 * 1024);
        Assert.True(outcome.Kind == WorkerOutcomeKind.ResourceLimit, outcome.Kind + " " + outcome.Detail);
    }

    /// <summary>End to end: the scheduler reads a file, the real worker labels it, the cache stores it.</summary>
    [Fact]
    public async Task Scheduler_WithRealWorker_LabelsFile()
    {
        using var env = new ServiceTestEnvironment();
        string text = string.Join('\n', Enumerable.Range(0, 5).Select(i => $"National ID: 2900101123456{i}"));
        string path = env.WriteUserFile("roster.txt", Encoding.UTF8.GetBytes(text));
        var scheduler = new ScanScheduler(new ScanQueue(), _sandbox, env.Cache, env.Protector, env.LoadPolicy(),
            new Hosting.AgentState(env.Time), env.Time, new ScanSchedulerOptions(),
            Microsoft.Extensions.Logging.Abstractions.NullLogger<ScanScheduler>.Instance);

        Assert.Equal(ScanDisposition.Scanned, await scheduler.ScanFileAsync(path, CancellationToken.None));
        Assert.Equal(0, scheduler.Statistics.WorkerFailures);
        Cache.CachedFile stored = Assert.Single(env.Cache.FindByHash(
            Convert.ToHexStringLower(System.Security.Cryptography.SHA256.HashData(File.ReadAllBytes(path)))));
        Assert.Equal(Label.Confidential, stored.Label);
        Assert.Equal(ScanState.Scanned, stored.State);
        Assert.Equal(1, env.Cache.CountOutbox());
    }

    /// <summary>The wall-clock limit kills the job (50 ms is shorter than .NET start-up, so it always fires).</summary>
    [Fact]
    public async Task Worker_TimeoutKillsJob()
    {
        using var hasty = new WorkerSandbox(new WorkerSandboxOptions
        {
            WorkerPath = Path.Combine(AppContext.BaseDirectory, "Dlp.Worker.exe"),
            Timeout = TimeSpan.FromMilliseconds(50),
        });

        var job = new WorkerJob { FileName = "a.txt", Today = "2026-11-11", FlaggedLabel = -1, MaxCharacters = 10, MaxDecompressedBytes = 10, ContentLength = 1 };
        WorkerOutcome outcome = await hasty.RunAsync(job, new byte[] { (byte)'a' }, CancellationToken.None);
        Assert.Equal(WorkerOutcomeKind.Timeout, outcome.Kind);
    }

    /// <summary>A protocol violation from the service side is a Failed outcome, not an exception.</summary>
    [Fact]
    public async Task Worker_BadJob_IsFailed()
    {
        var job = new WorkerJob { Today = "not-a-date", MaxCharacters = 1, MaxDecompressedBytes = 1, ContentLength = 1 };
        WorkerOutcome outcome = await _sandbox.RunAsync(job, new byte[] { 1 }, CancellationToken.None);
        Assert.Equal(WorkerOutcomeKind.Failed, outcome.Kind);
    }

    /// <summary>Runs one job with default thresholds.</summary>
    /// <param name="content">File bytes.</param>
    /// <param name="name">File name.</param>
    /// <param name="maxDecompressed">Decompression budget.</param>
    /// <returns>Outcome.</returns>
    private Task<WorkerOutcome> RunAsync(byte[] content, string name, long maxDecompressed = 200L * 1024 * 1024)
    {
        var job = new WorkerJob
        {
            FileName = name,
            Today = "2026-11-11",
            FlaggedLabel = -1,
            MaxDecompressedBytes = maxDecompressed,
            MaxCharacters = 50_000_000,
            ContentLength = content.Length,
        };
        foreach ((Label label, IReadOnlyDictionary<string, int> perDetector) in LabelThresholds.Default.ByLabel)
        {
            foreach ((string detector, int minimum) in perDetector)
            {
                job.Thresholds.Add(new LabelThreshold { Label = (int)label, Detector = detector, Minimum = minimum });
            }
        }

        return _sandbox.RunAsync(job, content, CancellationToken.None);
    }
}
