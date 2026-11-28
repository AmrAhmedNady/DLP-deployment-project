// Dlp.Service.Tests / MonitoringAuditTests.cs
// Purpose: regression tests for the monitoring findings of the A1-A5 code audit: the initial-scan
// scope (user profiles and configured shared folders, REV7.2 4.3), late fixed volumes requesting
// their walk exactly once, a rescan request cancelling a pending "done" mark, and the background
// I/O hint. Journal re-creation needs administrator rights and is covered by tools/verify.

using Dlp.Service.Hosting;
using Dlp.Service.Monitoring;
using Dlp.Service.Scanning;
using Microsoft.Extensions.Logging.Abstractions;

namespace Dlp.Service.Tests;

/// <summary>Scope with fixed contents.</summary>
internal sealed class FakeScope(params string[] roots) : IScanScope
{
    public IReadOnlyList<string> Roots() => roots;
}

public sealed class MonitoringAuditTests : IDisposable
{
    private readonly ServiceTestEnvironment _env = new();

    /// <inheritdoc />
    public void Dispose() => _env.Dispose();

    /// <summary>A fixed volume walks only its scope directories (nested ones once); removable volumes walk whole.</summary>
    [Fact]
    public void Scope_LimitsFixedVolumeWalk()
    {
        string profiles = Tree("profiles");
        string nested = Directory.CreateDirectory(Path.Combine(profiles, "alice")).FullName;
        string shares = Tree("shares");
        string volume = Path.GetPathRoot(profiles)!;
        var volumes = new FakeVolumes(new VolumeInfo(volume, false, true), new VolumeInfo(@"Z:\", true, false));
        InitialScanner scanner = Scanner(volumes, new FakeScope(nested, profiles, shares, Path.Combine(shares, "missing"), @"Q:\elsewhere"));

        Assert.Equal([profiles, shares], scanner.RootsToWalk(volume).Order(StringComparer.OrdinalIgnoreCase));
        Assert.Equal([@"Z:\"], scanner.RootsToWalk(@"Z:\"));
    }

    /// <summary>Without any scope directory on a fixed volume, nothing on it is walked.</summary>
    [Fact]
    public void Scope_EmptyOnVolume_WalksNothing()
    {
        string volume = Path.GetPathRoot(Tree("any"))!;
        InitialScanner scanner = Scanner(new FakeVolumes(new VolumeInfo(volume, false, true)), new FakeScope());
        Assert.Empty(scanner.RootsToWalk(volume));
    }

    [Theory]
    [InlineData(@"D:\Shares\", true, @"D:\Shares")]
    [InlineData(@"d:\Shares\..\Data", true, @"d:\Data")]
    [InlineData(@"E:\", true, @"E:\")]
    [InlineData(@"\\server\share", false, null)]
    [InlineData(@"\\?\C:\Users", false, null)]
    [InlineData(@"Shares", false, null)]
    [InlineData(@"C:relative", false, null)]
    [InlineData(@"\Shares", false, null)]
    public void Scope_SharedFolder_LocalAbsoluteOnly(string configured, bool accepted, string? expected)
    {
        Assert.Equal(accepted, SystemScanScope.TryNormalizeLocal(configured, out string? normalized));
        Assert.Equal(expected, normalized);
    }

    /// <summary>The system scope reads the profiles directory from the registry and keeps valid shared folders.</summary>
    [Fact]
    public void SystemScope_HasProfilesAndSharedFolders()
    {
        var scope = new SystemScanScope([@"D:\Shares", @"\\server\share", " "], NullLogger<SystemScanScope>.Instance);
        IReadOnlyList<string> roots = scope.Roots();

        string profilesDirectory = Path.GetDirectoryName(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile))!;
        Assert.Contains(profilesDirectory, roots, StringComparer.OrdinalIgnoreCase);
        Assert.Contains(@"D:\Shares", roots);
        Assert.DoesNotContain(roots, r => r.StartsWith(@"\\", StringComparison.Ordinal));
    }

    /// <summary>A late fixed volume requests its walk once, and never when it is done or draining.</summary>
    [Fact]
    public void EnsureInitialScan_RequestsOnce()
    {
        InitialScanner scanner = Scanner(new FakeVolumes(new VolumeInfo(@"D:\", false, true), new VolumeInfo(@"F:\", false, true)));

        scanner.EnsureInitialScan(@"D:\");
        scanner.EnsureInitialScan(@"D:\");
        Assert.Equal(1, scanner.PendingRoots);

        _env.Cache.SetState("initial:F", "done");
        scanner.EnsureInitialScan(@"F:\");
        Assert.Equal(1, scanner.PendingRoots);
    }

    /// <summary>A volume waiting for its queue to drain is not walked again by discovery.</summary>
    [Fact]
    public void EnsureInitialScan_SkipsDrainingVolume()
    {
        var queue = new ScanQueue();
        InitialScanner scanner = Scanner(new FakeVolumes(new VolumeInfo(@"D:\", false, true)), queue: queue);
        queue.TryEnqueue(@"D:\a.txt", ScanPriority.Initial);
        scanner.WalkCompleted(@"D:\");

        scanner.EnsureInitialScan(@"D:\");
        Assert.Equal(0, scanner.PendingRoots);
    }

    /// <summary>
    /// A rescan requested while a finished walk waits for the drain cancels that pending "done":
    /// the volume is not marked done on the old walk's account.
    /// </summary>
    [Fact]
    public void RequestScan_CancelsPendingDone()
    {
        var queue = new ScanQueue();
        InitialScanner scanner = Scanner(new FakeVolumes(new VolumeInfo(@"D:\", false, true)), queue: queue);
        scanner.WalkCompleted(@"D:\");
        scanner.RequestScan(@"D:\");

        Assert.Equal(0, scanner.MarkDrainedVolumesDone());
        Assert.Null(_env.Cache.GetState("initial:D"));
    }

    /// <summary>The very-low I/O priority hint is accepted and the file stays readable.</summary>
    [Fact]
    public void BackgroundIo_FileStaysReadable()
    {
        string path = _env.WriteUserFile("background.txt", "inventory"u8.ToArray());
        Assert.Equal(OpenStatus.Opened, ScanFile.TryOpen(path, out ScanFile? file));
        using (file)
        {
            file!.UseBackgroundIo();
            byte[] buffer = new byte[9];
            Assert.Equal(9, RandomAccess.Read(file.Handle, buffer, 0));
            Assert.Equal("inventory"u8.ToArray(), buffer);
        }
    }

    private string Tree(string name)
    {
        string root = Path.Combine(Path.GetDirectoryName(_env.WriteUserFile("." + name, []))!, name);
        Directory.CreateDirectory(root);
        return root;
    }

    private InitialScanner Scanner(IVolumeCatalog volumes, IScanScope? scope = null, ScanQueue? queue = null) =>
        new(queue ?? new ScanQueue(), new ScanExclusions([]), volumes, _env.Cache, new AgentState(_env.Time),
            NullLogger<InitialScanner>.Instance, scope: scope);
}
