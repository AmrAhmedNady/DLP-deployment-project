// Dlp.Service.Tests / ServiceAuditTests.cs
// Purpose: regression tests for the service crash findings of the A1-A5 code audit: hostile or
// locked inbox files, a removable volume that cannot be watched, an unreadable column key, cache
// rows sealed with an old key, and a data directory planted as a junction.

using System.Diagnostics;
using System.Security.Cryptography;
using Dlp.Service.Cache;
using Dlp.Service.Hosting;
using Dlp.Service.Infrastructure;
using Dlp.Service.Monitoring;
using Dlp.Service.Policy;
using Dlp.Service.Scanning;
using Dlp.Trust;
using Microsoft.Extensions.Logging.Abstractions;

namespace Dlp.Service.Tests;

public sealed class ServiceAuditTests : IDisposable
{
    private readonly ServiceTestEnvironment _env = new();

    /// <inheritdoc />
    public void Dispose() => _env.Dispose();

    /// <summary>An oversized inbox bundle is rejected and removed instead of crashing the service.</summary>
    [Fact]
    public void Inbox_Oversized_IsRejectedAndDeleted()
    {
        PolicyStore policy = _env.LoadPolicy();
        string json = Path.Combine(_env.Paths.PolicyInboxDirectory, "policy.json");
        string sig = Path.Combine(_env.Paths.PolicyInboxDirectory, "policy.sig");
        File.WriteAllBytes(json, new byte[DelegatedVerifier.MaxDocumentBytes + 1]);
        File.WriteAllBytes(sig, "{}"u8.ToArray());

        Assert.False(policy.ProcessInbox());
        Assert.False(File.Exists(json));
        Assert.False(File.Exists(sig));
    }

    /// <summary>An inbox file still being written (locked) is left for the next cycle.</summary>
    [Fact]
    public void Inbox_Locked_IsKeptForRetry()
    {
        PolicyStore policy = _env.LoadPolicy();
        _env.DropInInbox("policy/v1");
        string json = Path.Combine(_env.Paths.PolicyInboxDirectory, "policy.json");
        using (new FileStream(json, FileMode.Open, FileAccess.ReadWrite, FileShare.None))
        {
            Assert.False(policy.ProcessInbox());
        }

        Assert.True(File.Exists(json));
        Assert.True(policy.ProcessInbox());
        Assert.Empty(Directory.EnumerateFiles(_env.Paths.PolicyInboxDirectory));
    }

    /// <summary>A removable root that vanished before its watcher started is skipped, not fatal.</summary>
    [Fact]
    public void Removable_UnwatchableRoot_IsSkipped()
    {
        var queue = new ScanQueue();
        var time = new ManualTimeProvider(DateTimeOffset.UnixEpoch);
        var initial = new InitialScanner(queue, new ScanExclusions([]), new FakeVolumes(), _env.Cache,
            new AgentState(time), NullLogger<InitialScanner>.Instance);
        using var watcher = new RemovableMediaWatcher(queue, new ScanExclusions([]), new FakeVolumes(), initial,
            new AgentState(time), time, NullLogger<RemovableMediaWatcher>.Instance);

        string missing = Path.Combine(Path.GetTempPath(), "dlp-tests", Guid.NewGuid().ToString("N"));
        watcher.Reconcile([missing]);
        Assert.Empty(watcher.WatchedRoots);
        Assert.Equal(0, initial.PendingRoots);
    }

    /// <summary>An unreadable column key is quarantined and replaced instead of failing every start.</summary>
    [Fact]
    public void ColumnKey_Unreadable_IsRegenerated()
    {
        string keyPath = Path.Combine(_env.Paths.DataRoot, "column.key");
        File.WriteAllBytes(keyPath, RandomNumberGenerator.GetBytes(200));

        using ColumnProtector protector = ColumnProtector.LoadOrCreate(keyPath);
        Assert.True(protector.KeyRegenerated);
        Assert.True(File.Exists(keyPath + ".unreadable"));
        Assert.Equal("v", protector.Unprotect("c", protector.Protect("c", "v")));

        using ColumnProtector reloaded = ColumnProtector.LoadOrCreate(keyPath);
        Assert.False(reloaded.KeyRegenerated);
    }

    /// <summary>Rows sealed with a previous key read as cache misses, so the file is rescanned.</summary>
    [Fact]
    public void Cache_RowFromOldKey_IsMiss()
    {
        CachedFile file = CacheTests.Sample();
        _env.Cache.UpsertFile(file, _env.Time.GetUtcNow());

        using var newKey = new ColumnProtector(RandomNumberGenerator.GetBytes(32));
        var reopened = new LabelCache(_env.Paths.CacheDatabase, newKey);
        reopened.Initialize();
        Assert.Null(reopened.TryGetFresh(file.VolumeSerial, file.FileId, file.Size, file.LastWriteUtcTicks, file.Usn));
        Assert.Null(reopened.TryGetByFileId(file.VolumeSerial, file.FileId));
        Assert.Empty(reopened.FindByHash(file.Sha256));
    }

    /// <summary>A data directory planted as a junction is refused.</summary>
    [Fact]
    public void DataDirectory_Junction_IsRefused()
    {
        string target = Path.Combine(_env.Paths.DataRoot, "elsewhere");
        string link = Path.Combine(_env.Paths.DataRoot, "planted");
        Directory.CreateDirectory(target);
        using (Process mklink = Process.Start(new ProcessStartInfo("cmd.exe", $"/c mklink /J \"{link}\" \"{target}\"")
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
        })!)
        {
            mklink.WaitForExit();
            Assert.Equal(0, mklink.ExitCode);
        }

        Assert.Throws<IOException>(() => SecureDirectories.CreateRealDirectory(link));
        SecureDirectories.CreateRealDirectory(target);
    }
}
