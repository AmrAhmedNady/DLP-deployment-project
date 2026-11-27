// Dlp.Service.Tests / MonitoringTests.cs
// Purpose: A5 file monitoring: the USN record parser against well-formed and hostile buffers,
// path resolution by file ID, exclusions, the debouncer, the initial scan walk (exclusions,
// junctions, cancellation) and the removable-media watcher (attach, change, detach). Reading a
// live change journal needs administrator rights and is covered by the service smoke run.

using System.Buffers.Binary;
using System.Diagnostics;
using System.Text;
using Dlp.Service.Hosting;
using Dlp.Service.Monitoring;
using Dlp.Service.Scanning;
using Microsoft.Extensions.Logging.Abstractions;

namespace Dlp.Service.Tests;

/// <summary>Clock that tests move forward explicitly.</summary>
internal sealed class ManualTimeProvider(DateTimeOffset start) : TimeProvider
{
    private DateTimeOffset _now = start;

    public override DateTimeOffset GetUtcNow() => _now;

    public void Advance(TimeSpan by) => _now += by;
}

/// <summary>Volume catalogue with fixed contents.</summary>
internal sealed class FakeVolumes(params VolumeInfo[] volumes) : IVolumeCatalog
{
    public IReadOnlyList<VolumeInfo> GetVolumes() => volumes;
}

public sealed class MonitoringTests : IDisposable
{
    private readonly ServiceTestEnvironment _env = new();

    public void Dispose() => _env.Dispose();

    // UsnRecordParser

    [Fact]
    public void Parser_ReadsV2AndV3Records()
    {
        byte[] buffer = Buffer(42, V2(fileRef: 7, usn: 100, reason: UsnReasons.DataExtend, name: "a.docx"),
            V3(fileRef: 9, usn: 200, reason: UsnReasons.FileCreate, name: "b.txt"));

        Assert.True(UsnRecordParser.TryParse(buffer, out long next, out List<UsnRecord> records));
        Assert.Equal(42, next);
        Assert.Equal(2, records.Count);
        Assert.Equal("a.docx", records[0].FileName);
        Assert.Equal(100, records[0].Usn);
        Assert.Equal(UsnReasons.DataExtend, records[0].Reason);
        Assert.Equal(8, records[0].FileId.Length);
        Assert.Equal(7, BinaryPrimitives.ReadInt64LittleEndian(records[0].FileId));
        Assert.Equal("b.txt", records[1].FileName);
        Assert.Equal(16, records[1].FileId.Length);
        Assert.Equal(200, records[1].Usn);
    }

    [Fact]
    public void Parser_EmptyBatch_ReturnsNextUsn()
    {
        Assert.True(UsnRecordParser.TryParse(Buffer(77), out long next, out List<UsnRecord> records));
        Assert.Equal(77, next);
        Assert.Empty(records);
    }

    public static TheoryData<string> HostileBuffers => new()
    {
        "short_buffer", "length_zero", "length_past_buffer", "length_unaligned", "unknown_version",
        "name_past_record", "name_inside_header", "name_odd_length", "name_empty", "record_too_short",
    };

    /// <summary>Every inconsistency stops parsing; earlier valid records are kept.</summary>
    [Theory]
    [MemberData(nameof(HostileBuffers))]
    public void Parser_RejectsHostileBuffer(string defect)
    {
        byte[] good = V2(1, 10, UsnReasons.DataExtend, "ok.txt");
        byte[] bad = V2(2, 20, UsnReasons.DataExtend, "bad.txt");
        switch (defect)
        {
            case "length_zero": BinaryPrimitives.WriteUInt32LittleEndian(bad, 0); break;
            case "length_past_buffer": BinaryPrimitives.WriteUInt32LittleEndian(bad, (uint)bad.Length + 8); break;
            case "length_unaligned": BinaryPrimitives.WriteUInt32LittleEndian(bad, (uint)bad.Length - 2); break;
            case "unknown_version": BinaryPrimitives.WriteUInt16LittleEndian(bad.AsSpan(4), 9); break;
            case "name_past_record": BinaryPrimitives.WriteUInt16LittleEndian(bad.AsSpan(56), 400); break;
            case "name_inside_header": BinaryPrimitives.WriteUInt16LittleEndian(bad.AsSpan(58), 8); break;
            case "name_odd_length": BinaryPrimitives.WriteUInt16LittleEndian(bad.AsSpan(56), 3); break;
            case "name_empty": BinaryPrimitives.WriteUInt16LittleEndian(bad.AsSpan(56), 0); break;
            case "record_too_short": bad = [.. bad.AsSpan(0, 8)]; BinaryPrimitives.WriteUInt32LittleEndian(bad, 8); break;
        }

        byte[] buffer = defect == "short_buffer" ? [1, 2, 3] : Buffer(5, good, bad);
        Assert.False(UsnRecordParser.TryParse(buffer, out _, out List<UsnRecord> records));
        if (defect != "short_buffer")
        {
            Assert.Equal("ok.txt", Assert.Single(records).FileName);
        }
    }

    [Fact]
    public void Parser_SurvivesRandomBuffers()
    {
        var random = new Random(11);
        for (int i = 0; i < 2000; i++)
        {
            byte[] buffer = new byte[random.Next(0, 512)];
            random.NextBytes(buffer);
            UsnRecordParser.TryParse(buffer, out _, out _);
        }
    }

    // Path resolution

    [Fact]
    public void ResolvePath_FindsFileById()
    {
        string path = _env.WriteUserFile("resolve-me.txt", "x"u8.ToArray());
        Assert.Equal(OpenStatus.Opened, ScanFile.TryOpen(path, out ScanFile? file));
        byte[] id;
        using (file)
        {
            id = file!.Identity.FileId;
        }

        using Microsoft.Win32.SafeHandles.SafeFileHandle? hint = UsnVolume.OpenRootHint(path[0]);
        Assert.NotNull(hint);
        Assert.Equal(path, UsnVolume.ResolvePath(hint, id), StringComparer.OrdinalIgnoreCase);
        Assert.Null(UsnVolume.ResolvePath(hint, new byte[16]));
    }

    [Theory]
    [InlineData(@"\\?\C:\Users\a.txt", @"C:\Users\a.txt")]
    [InlineData(@"\\?\UNC\server\share\a.txt", null)]
    [InlineData(@"\\?\Volume{0b1c}\a.txt", null)]
    [InlineData(@"C:\a.txt", null)]
    public void StripExtendedPrefix_AcceptsOnlyDrivePaths(string input, string? expected) =>
        Assert.Equal(expected, UsnVolume.StripExtendedPrefix(input));

    // Exclusions

    [Theory]
    [InlineData(@"C:\Windows\System32\drivers\etc\hosts", true)]
    [InlineData(@"C:\Program Files\App\data.txt", true)]
    [InlineData(@"C:\ProgramData\Dlp\cache.db", true)]
    [InlineData(@"C:\Users\a\Documents\~$report.docx", true)]
    [InlineData(@"C:\$Recycle.Bin\S-1-5-21\$R1.docx", true)]
    [InlineData(@"C:\System Volume Information\x", true)]
    [InlineData(@"C:\Users\a\Documents\report.docx", false)]
    [InlineData(@"C:\Windows2\report.docx", false)]
    [InlineData(@"C:\Users\a\Documents\a~$b.docx", false)]
    public void Exclusions_Default(string path, bool excluded)
    {
        var exclusions = new ScanExclusions([@"C:\Windows", @"C:\Program Files", @"C:\ProgramData\Dlp"]);
        Assert.Equal(excluded, exclusions.IsExcluded(path));
    }

    [Fact]
    public void Exclusions_IncludeAgentDirectories()
    {
        var exclusions = new ScanExclusions(_env.Paths);
        Assert.True(exclusions.IsExcluded(_env.Paths.CacheDatabase));
        Assert.True(exclusions.IsExcludedDirectory(_env.Paths.BinaryRoot));
        Assert.True(exclusions.IsExcluded(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "win.ini")));
    }

    // Debouncer

    [Fact]
    public void Debouncer_WaitsForQuietPeriod()
    {
        var time = new ManualTimeProvider(DateTimeOffset.UnixEpoch);
        var debouncer = new ChangeDebouncer<string>(time, TimeSpan.FromSeconds(2), capacity: 10);
        debouncer.Touch("k", "first");
        time.Advance(TimeSpan.FromSeconds(1.5));
        debouncer.Touch("k", "second");
        time.Advance(TimeSpan.FromSeconds(1.5));
        Assert.Empty(debouncer.TakeDue());

        time.Advance(TimeSpan.FromSeconds(1));
        Assert.Equal(["second"], debouncer.TakeDue());
        Assert.Equal(0, debouncer.Count);
    }

    [Fact]
    public void Debouncer_RemoveAndCapacity()
    {
        var time = new ManualTimeProvider(DateTimeOffset.UnixEpoch);
        var debouncer = new ChangeDebouncer<string>(time, TimeSpan.Zero, capacity: 2);
        Assert.True(debouncer.Touch("a", "a"));
        Assert.True(debouncer.Touch("b", "b"));
        Assert.False(debouncer.Touch("c", "c"));
        Assert.True(debouncer.Touch("a", "a2"));

        debouncer.Remove("b");
        Assert.Equal(["a2"], debouncer.TakeDue());
    }

    // InitialScanner

    [Fact]
    public void Walk_QueuesFilesAndHonoursExclusions()
    {
        string root = Tree("walk");
        File.WriteAllText(Path.Combine(root, "a.txt"), "a");
        Directory.CreateDirectory(Path.Combine(root, "sub", "deeper"));
        File.WriteAllText(Path.Combine(root, "sub", "deeper", "b.docx"), "b");
        File.WriteAllText(Path.Combine(root, "sub", "~$b.docx"), "lock");
        File.SetAttributes(Path.Combine(root, "a.txt"), FileAttributes.Hidden);
        string excluded = Path.Combine(root, "excluded");
        Directory.CreateDirectory(excluded);
        File.WriteAllText(Path.Combine(excluded, "c.txt"), "c");

        var queue = new ScanQueue();
        InitialScanner scanner = Scanner(queue, new ScanExclusions([excluded]));
        Assert.True(scanner.Walk(root, CancellationToken.None));

        List<string> queued = Drain(queue);
        Assert.Equal(2, queued.Count);
        Assert.Contains(Path.Combine(root, "a.txt"), queued);
        Assert.Contains(Path.Combine(root, "sub", "deeper", "b.docx"), queued);
        Assert.Equal(2, scanner.Enumerated);
    }

    [Fact]
    public void Walk_DoesNotFollowJunctions()
    {
        string root = Tree("junction");
        string outside = Tree("outside");
        File.WriteAllText(Path.Combine(outside, "elsewhere.txt"), "x");
        string junction = Path.Combine(root, "link");
        using (Process mklink = Process.Start(new ProcessStartInfo("cmd.exe", $"/c mklink /J \"{junction}\" \"{outside}\"")
               { CreateNoWindow = true, UseShellExecute = false, RedirectStandardOutput = true })!)
        {
            mklink.WaitForExit();
            Assert.Equal(0, mklink.ExitCode);
        }

        try
        {
            var queue = new ScanQueue();
            Assert.True(Scanner(queue, new ScanExclusions([])).Walk(root, CancellationToken.None));
            Assert.Empty(Drain(queue));
        }
        finally
        {
            // Removes the junction itself; a recursive delete of the tree cannot.
            Directory.Delete(junction);
        }
    }

    [Fact]
    public void Walk_StopsWhenCancelledWhileQueueIsFull()
    {
        string root = Tree("full");
        File.WriteAllText(Path.Combine(root, "a.txt"), "a");
        File.WriteAllText(Path.Combine(root, "b.txt"), "b");
        var queue = new ScanQueue(capacity: 1);
        using var cts = new CancellationTokenSource(TimeSpan.FromMilliseconds(300));

        Assert.False(Scanner(queue, new ScanExclusions([])).Walk(root, cts.Token));
        Assert.Equal(1, queue.Count);
    }

    [Fact]
    public void FullRescan_RequestsFixedVolumesOnly()
    {
        var volumes = new FakeVolumes(new VolumeInfo(@"C:\", false, true), new VolumeInfo(@"E:\", true, false));
        InitialScanner scanner = Scanner(new ScanQueue(), new ScanExclusions([]), volumes);
        Assert.Equal([@"C:\"], scanner.RequestFullRescan());
        Assert.Equal(1, scanner.PendingRoots);

        scanner.RequestScan(@"C:\");
        Assert.Equal(1, scanner.PendingRoots);
        Assert.Equal("pending", _env.Cache.GetState("initial:C"));
    }

    [Fact]
    public void FixedVolume_IsDoneOnlyAfterItsFilesLeaveTheQueue()
    {
        var queue = new ScanQueue();
        var volumes = new FakeVolumes(new VolumeInfo(@"C:\", false, true), new VolumeInfo(@"E:\", true, false));
        InitialScanner scanner = Scanner(queue, new ScanExclusions([]), volumes);
        queue.TryEnqueue(@"C:\a.txt", ScanPriority.Initial);

        scanner.WalkCompleted(@"C:\");
        scanner.WalkCompleted(@"E:\");
        Assert.Equal(0, scanner.MarkDrainedVolumesDone());
        Assert.Null(_env.Cache.GetState("initial:C"));

        // A Change-priority path does not hold the volume back.
        Assert.True(queue.TryDequeue(out _, out _));
        queue.TryEnqueue(@"C:\b.txt", ScanPriority.Change);
        Assert.Equal(1, scanner.MarkDrainedVolumesDone());
        Assert.Equal("done", _env.Cache.GetState("initial:C"));
        Assert.Null(_env.Cache.GetState("initial:E"));

        // A walk requested again before the drain completes keeps the volume pending.
        scanner.WalkCompleted(@"C:\");
        scanner.RequestScan(@"C:\");
        Assert.Equal(0, scanner.MarkDrainedVolumesDone());
    }

    [Fact]
    public void WalkLimits_ReplaceFixedVolumesOnly()
    {
        string limit = Tree("limit");
        string volume = Path.GetPathRoot(limit)!;
        var volumes = new FakeVolumes(new VolumeInfo(volume, false, true), new VolumeInfo(@"Z:\", true, false));
        var limited = new InitialScanner(new ScanQueue(), new ScanExclusions([]), volumes, _env.Cache,
            new AgentState(_env.Time), NullLogger<InitialScanner>.Instance, [limit + @"\", Path.Combine(limit, "missing")]);

        Assert.Equal([limit], limited.RootsToWalk(volume));
        Assert.Equal([@"Z:\"], limited.RootsToWalk(@"Z:\"));
        Assert.Equal([volume], Scanner(new ScanQueue(), new ScanExclusions([]), volumes).RootsToWalk(volume));
    }

    // RemovableMediaWatcher

    [Fact]
    public async Task Removable_AttachChangeDetach()
    {
        string root = Tree("usb");
        var queue = new ScanQueue();
        var time = new ManualTimeProvider(DateTimeOffset.UnixEpoch);
        InitialScanner initial = Scanner(queue, new ScanExclusions([]));
        using var watcher = new RemovableMediaWatcher(queue, new ScanExclusions([]), new FakeVolumes(), initial,
            new AgentState(time), time, NullLogger<RemovableMediaWatcher>.Instance);

        watcher.Reconcile([root]);
        Assert.Equal([root], watcher.WatchedRoots);
        Assert.Equal(1, initial.PendingRoots);

        string file = Path.Combine(root, "copied.docx");
        await File.WriteAllTextAsync(file, "payroll");
        await File.WriteAllTextAsync(Path.Combine(root, "~$copied.docx"), "lock");

        // Watcher events arrive asynchronously; keep advancing past the debounce window until queued.
        var deadline = Stopwatch.StartNew();
        while (queue.Count == 0 && deadline.Elapsed < TimeSpan.FromSeconds(10))
        {
            await Task.Delay(100);
            time.Advance(TimeSpan.FromSeconds(3));
            watcher.Flush();
        }

        Assert.Equal([file], Drain(queue));

        watcher.Reconcile([]);
        Assert.Empty(watcher.WatchedRoots);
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

    private static byte[] Buffer(long nextUsn, params byte[][] records)
    {
        var buffer = new List<byte>(BitConverter.GetBytes(nextUsn));
        foreach (byte[] record in records)
        {
            buffer.AddRange(record);
        }

        return [.. buffer];
    }

    private static byte[] V2(long fileRef, long usn, uint reason, string name) =>
        Record(2, 60, name, r =>
        {
            BinaryPrimitives.WriteInt64LittleEndian(r.AsSpan(8), fileRef);
            BinaryPrimitives.WriteInt64LittleEndian(r.AsSpan(24), usn);
            BinaryPrimitives.WriteUInt32LittleEndian(r.AsSpan(40), reason);
            BinaryPrimitives.WriteUInt16LittleEndian(r.AsSpan(56), (ushort)(name.Length * 2));
            BinaryPrimitives.WriteUInt16LittleEndian(r.AsSpan(58), 60);
        });

    private static byte[] V3(long fileRef, long usn, uint reason, string name) =>
        Record(3, 76, name, r =>
        {
            BinaryPrimitives.WriteInt64LittleEndian(r.AsSpan(8), fileRef);
            BinaryPrimitives.WriteInt64LittleEndian(r.AsSpan(40), usn);
            BinaryPrimitives.WriteUInt32LittleEndian(r.AsSpan(56), reason);
            BinaryPrimitives.WriteUInt16LittleEndian(r.AsSpan(72), (ushort)(name.Length * 2));
            BinaryPrimitives.WriteUInt16LittleEndian(r.AsSpan(74), 76);
        });

    private static byte[] Record(ushort major, int header, string name, Action<byte[]> fill)
    {
        byte[] nameBytes = Encoding.Unicode.GetBytes(name);
        int length = (header + nameBytes.Length + 7) / 8 * 8;
        byte[] record = new byte[length];
        BinaryPrimitives.WriteUInt32LittleEndian(record, (uint)length);
        BinaryPrimitives.WriteUInt16LittleEndian(record.AsSpan(4), major);
        fill(record);
        nameBytes.CopyTo(record, header);
        return record;
    }

    private string Tree(string name)
    {
        string root = Path.Combine(Path.GetDirectoryName(_env.WriteUserFile("." + name, []))!, name);
        Directory.CreateDirectory(root);
        return root;
    }

    private InitialScanner Scanner(ScanQueue queue, ScanExclusions exclusions, IVolumeCatalog? volumes = null) =>
        new(queue, exclusions, volumes ?? new FakeVolumes(), _env.Cache, new AgentState(_env.Time), NullLogger<InitialScanner>.Instance);
}
