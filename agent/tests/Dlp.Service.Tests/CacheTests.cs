// Dlp.Service.Tests / CacheTests.cs
// Purpose: ColumnProtector (AES-GCM with column binding, DPAPI key file) and LabelCache (cache-key
// freshness, encrypted path columns, flags only raise, pruning, schema guard, state and outbox).

using System.Security.Cryptography;
using System.Text;
using Dlp.Detection;
using Dlp.Service.Cache;
using Microsoft.Data.Sqlite;

namespace Dlp.Service.Tests;

public class CacheTests
{
    private const string SamplePath = @"C:\Users\finance\Desktop\salaries-2026.xlsx";

    /// <summary>Values round-trip and every encryption uses a fresh nonce.</summary>
    [Fact]
    public void Protector_RoundTrips_WithFreshNonces()
    {
        using var protector = new ColumnProtector(RandomNumberGenerator.GetBytes(32));
        byte[] a = protector.Protect("files.path_enc", SamplePath);
        byte[] b = protector.Protect("files.path_enc", SamplePath);
        Assert.NotEqual(a, b);
        Assert.Equal(SamplePath, protector.Unprotect("files.path_enc", a));
    }

    /// <summary>A ciphertext moved to another column, or altered, does not decrypt.</summary>
    [Fact]
    public void Protector_RejectsWrongColumnAndTampering()
    {
        using var protector = new ColumnProtector(RandomNumberGenerator.GetBytes(32));
        byte[] blob = protector.Protect("files.path_enc", SamplePath);
        Assert.ThrowsAny<CryptographicException>(() => protector.Unprotect("files.name_enc", blob));

        blob[^1] ^= 0x01;
        Assert.ThrowsAny<CryptographicException>(() => protector.Unprotect("files.path_enc", blob));
        Assert.ThrowsAny<CryptographicException>(() => protector.Unprotect("files.path_enc", [1, 2, 3]));
    }

    /// <summary>Only 256-bit keys are accepted.</summary>
    [Fact]
    public void Protector_RejectsShortKey() =>
        Assert.Throws<ArgumentException>(() => new ColumnProtector(new byte[16]));

    /// <summary>The key file is DPAPI-protected (not the raw key) and reloads to the same key.</summary>
    [Fact]
    public void Protector_KeyFile_PersistsAndReloads()
    {
        using var env = new ServiceTestEnvironment();
        string keyPath = Path.Combine(env.Paths.DataRoot, "column.key");
        byte[] blob;
        using (ColumnProtector first = ColumnProtector.LoadOrCreate(keyPath))
        {
            blob = first.Protect("c", "value");
        }

        Assert.NotEqual(32, new FileInfo(keyPath).Length);
        using ColumnProtector second = ColumnProtector.LoadOrCreate(keyPath);
        Assert.Equal("value", second.Unprotect("c", blob));
    }

    /// <summary>A fresh entry is returned only while every cache-key part matches.</summary>
    [Fact]
    public void Cache_TryGetFresh_RequiresFullKey()
    {
        using var env = new ServiceTestEnvironment();
        CachedFile file = Sample();
        env.Cache.UpsertFile(file, env.Time.GetUtcNow());

        CachedFile? hit = env.Cache.TryGetFresh(file.VolumeSerial, file.FileId, file.Size, file.LastWriteUtcTicks, file.Usn);
        Assert.NotNull(hit);
        Assert.Equal(SamplePath, hit.Path);
        Assert.Equal(Label.Confidential, hit.Label);
        Assert.Equal(file.Reasons, hit.Reasons);

        Assert.Null(env.Cache.TryGetFresh(file.VolumeSerial, file.FileId, file.Size, file.LastWriteUtcTicks, file.Usn + 1));
        Assert.Null(env.Cache.TryGetFresh(file.VolumeSerial, file.FileId, file.Size + 1, file.LastWriteUtcTicks, file.Usn));
        Assert.Null(env.Cache.TryGetFresh(file.VolumeSerial + 1, file.FileId, file.Size, file.LastWriteUtcTicks, file.Usn));
    }

    /// <summary>Lookup by file ID ignores freshness (used by dlpctl file).</summary>
    [Fact]
    public void Cache_TryGetByFileId_ReturnsStaleEntries()
    {
        using var env = new ServiceTestEnvironment();
        CachedFile file = Sample();
        env.Cache.UpsertFile(file, env.Time.GetUtcNow());

        Assert.Equal(file.Usn, env.Cache.TryGetByFileId(file.VolumeSerial, file.FileId)?.Usn);
        Assert.Null(env.Cache.TryGetByFileId(file.VolumeSerial, [9, 9, 9, 9, 9, 9, 9, 9]));
    }

    /// <summary>Paths and names never appear in clear in the database file.</summary>
    [Fact]
    public void Cache_DoesNotStorePathsInClear()
    {
        using var env = new ServiceTestEnvironment();
        env.Cache.UpsertFile(Sample(), env.Time.GetUtcNow());
        SqliteConnection.ClearAllPools();

        byte[] utf8 = Encoding.UTF8.GetBytes("salaries-2026");
        byte[] utf16 = Encoding.Unicode.GetBytes("salaries-2026");
        foreach (string file in Directory.EnumerateFiles(env.Paths.DataRoot, "cache.db*"))
        {
            byte[] bytes = File.ReadAllBytes(file);
            Assert.Equal(-1, bytes.AsSpan().IndexOf(utf8));
            Assert.Equal(-1, bytes.AsSpan().IndexOf(utf16));
        }
    }

    /// <summary>Flags only raise a label and are found by hash.</summary>
    [Fact]
    public void Cache_Flags_OnlyRaise()
    {
        using var env = new ServiceTestEnvironment();
        string sha = new('a', 64);
        env.Cache.SetFlag(sha, Label.Secret, env.Time.GetUtcNow());
        env.Cache.SetFlag(sha, Label.Internal, env.Time.GetUtcNow());
        Assert.Equal(Label.Secret, env.Cache.GetFlag(sha));
        Assert.Null(env.Cache.GetFlag(new string('b', 64)));
    }

    /// <summary>Entries not seen since the cutoff are pruned; recent ones stay.</summary>
    [Fact]
    public void Cache_Prune_RemovesOnlyOldEntries()
    {
        using var env = new ServiceTestEnvironment();
        DateTimeOffset now = env.Time.GetUtcNow();
        env.Cache.UpsertFile(Sample(), now.AddDays(-100));
        env.Cache.UpsertFile(Sample() with { FileId = [9, 9, 9, 9, 9, 9, 9, 9] }, now);

        Assert.Equal(1, env.Cache.PruneFiles(now.AddDays(-90)));
        Assert.Equal(1, env.Cache.CountFiles());
    }

    /// <summary>A database written by a newer agent is refused rather than silently downgraded.</summary>
    [Fact]
    public void Cache_RefusesNewerSchema()
    {
        using var env = new ServiceTestEnvironment();
        using (var connection = new SqliteConnection("Data Source=" + env.Paths.CacheDatabase))
        {
            connection.Open();
            using SqliteCommand command = connection.CreateCommand();
            command.CommandText = "PRAGMA user_version = 99;";
            command.ExecuteNonQuery();
        }

        Assert.Throws<InvalidOperationException>(env.Cache.Initialize);
    }

    /// <summary>Initialize is idempotent; state and outbox work.</summary>
    [Fact]
    public void Cache_StateAndOutbox()
    {
        using var env = new ServiceTestEnvironment();
        env.Cache.Initialize();
        env.Cache.SetState("k", "1");
        env.Cache.SetState("k", "2");
        Assert.Equal("2", env.Cache.GetState("k"));
        Assert.Null(env.Cache.GetState("missing"));

        env.Cache.Enqueue("finding", "{}"u8.ToArray(), env.Time.GetUtcNow());
        Assert.Equal(1, env.Cache.CountOutbox());
    }

    /// <summary>Builds a sample entry.</summary>
    /// <returns>Entry.</returns>
    internal static CachedFile Sample() => new()
    {
        VolumeSerial = 0x1234_5678,
        FileId = [1, 2, 3, 4, 5, 6, 7, 8],
        Size = 4096,
        LastWriteUtcTicks = 638_000_000_000_000_000,
        Usn = 77,
        Sha256 = new string('c', 64),
        Label = Label.Confidential,
        State = ScanState.Scanned,
        FileType = FileKind.Xlsx,
        Reasons = ["nid:7"],
        Path = SamplePath,
        Name = "salaries-2026.xlsx",
    };
}
