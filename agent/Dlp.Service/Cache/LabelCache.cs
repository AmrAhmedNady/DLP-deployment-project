// Dlp.Service / Cache/LabelCache.cs
// Purpose: the label cache (REV7.2 4.3, IMPL 2.1.2 "LabelCache"): SQLite in WAL mode at
// %ProgramData%\Dlp\cache.db with tables files, flags, outbox and state. The cache key is volume
// serial number, NTFS file ID, size, last-write time and USN; a secondary index on SHA-256 serves
// the flagged-hash list and the inventory. Entries not seen for 90 days are pruned.
// Security: every statement is parameterised (no SQL is built from data); path and name columns
// are AES-GCM encrypted by IColumnProtector; secure_delete overwrites deleted rows; the file lives
// in a SYSTEM-only directory. Hashes and reason codes are stored in clear, as specified.

using System.Diagnostics.CodeAnalysis;
using System.Globalization;
using System.Security.Cryptography;
using System.Text.Json;
using Dlp.Detection;
using Microsoft.Data.Sqlite;

namespace Dlp.Service.Cache;

/// <summary>One file entry in the label cache.</summary>
public sealed record CachedFile
{
    /// <summary>Volume serial number.</summary>
    public required long VolumeSerial { get; init; }

    /// <summary>NTFS file identifier (8 or 16 bytes).</summary>
    public required byte[] FileId { get; init; }

    /// <summary>File size in bytes at scan time.</summary>
    public required long Size { get; init; }

    /// <summary>Last-write time (UTC ticks) at scan time.</summary>
    public required long LastWriteUtcTicks { get; init; }

    /// <summary>USN of the last change seen for the file.</summary>
    public required long Usn { get; init; }

    /// <summary>Lower-case hex SHA-256 of the content.</summary>
    public required string Sha256 { get; init; }

    /// <summary>Resolved label.</summary>
    public required Label Label { get; init; }

    /// <summary>Scan state.</summary>
    public required ScanState State { get; init; }

    /// <summary>Detected file type.</summary>
    public required FileKind FileType { get; init; }

    /// <summary>Reason codes from the finding record.</summary>
    public required IReadOnlyList<string> Reasons { get; init; }

    /// <summary>Full path (encrypted at rest).</summary>
    public required string Path { get; init; }

    /// <summary>File name (encrypted at rest).</summary>
    public required string Name { get; init; }

    /// <summary>First time the file was recorded (Unix seconds).</summary>
    public long FirstSeen { get; init; }

    /// <summary>Last time the file was seen (Unix seconds).</summary>
    public long LastSeen { get; init; }

    /// <summary>
    /// Fingerprint of the detection settings (engine version, thresholds, canaries, limits) the
    /// label was computed with; a different fingerprint makes the entry stale.
    /// </summary>
    public string DetectionConfig { get; init; } = string.Empty;
}

/// <summary>One queued telemetry record.</summary>
/// <param name="Id">Row id (ascending in creation order).</param>
/// <param name="Kind">Record kind (finding, tamper, event).</param>
/// <param name="Payload">Serialised record.</param>
/// <param name="CreatedAt">Creation time (Unix seconds).</param>
/// <param name="Attempts">Delivery attempts so far.</param>
public sealed record OutboxRecord(long Id, string Kind, byte[] Payload, long CreatedAt, int Attempts);

/// <summary>SQLite-backed label cache.</summary>
public sealed class LabelCache
{
    private const int SchemaVersion = 2;
    private const string SetSchemaVersionSql = "PRAGMA user_version = 2;";
    private const string PathColumn = "files.path_enc";
    private const string NameColumn = "files.name_enc";

    private readonly string _connectionString;
    private readonly IColumnProtector _protector;

    /// <summary>Creates the cache for <paramref name="databasePath"/>; call <see cref="Initialize"/> before use.</summary>
    /// <param name="databasePath">Path of cache.db.</param>
    /// <param name="protector">Column protector for path and name.</param>
    public LabelCache(string databasePath, IColumnProtector protector)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(databasePath);
        ArgumentNullException.ThrowIfNull(protector);
        _protector = protector;
        _connectionString = new SqliteConnectionStringBuilder
        {
            DataSource = databasePath,
            Mode = SqliteOpenMode.ReadWriteCreate,
            Cache = SqliteCacheMode.Private,
            Pooling = true,
        }.ToString();
    }

    /// <summary>
    /// Creates the schema if needed, switches the database to WAL mode and records the schema
    /// version. Refuses to open a database created by a newer agent.
    /// </summary>
    public void Initialize()
    {
        using SqliteConnection connection = Open();
        Execute(connection, "PRAGMA journal_mode = WAL;");
        long version = Scalar<long>(connection, "PRAGMA user_version;");
        if (version > SchemaVersion)
        {
            throw new InvalidOperationException("Label cache was created by a newer agent version.");
        }

        using SqliteTransaction tx = connection.BeginTransaction();
        Execute(connection, """
            CREATE TABLE IF NOT EXISTS files (
                volume_serial INTEGER NOT NULL,
                file_id       BLOB    NOT NULL,
                size          INTEGER NOT NULL,
                last_write    INTEGER NOT NULL,
                usn           INTEGER NOT NULL,
                sha256        TEXT    NOT NULL,
                label         INTEGER NOT NULL,
                state         INTEGER NOT NULL,
                file_type     INTEGER NOT NULL,
                reasons       TEXT    NOT NULL,
                path_enc      BLOB    NOT NULL,
                name_enc      BLOB    NOT NULL,
                first_seen    INTEGER NOT NULL,
                last_seen     INTEGER NOT NULL,
                detection_config TEXT NOT NULL DEFAULT '',
                PRIMARY KEY (volume_serial, file_id)
            ) WITHOUT ROWID;
            CREATE INDEX IF NOT EXISTS ix_files_sha256 ON files (sha256);
            CREATE INDEX IF NOT EXISTS ix_files_last_seen ON files (last_seen);
            CREATE TABLE IF NOT EXISTS flags (
                sha256      TEXT PRIMARY KEY,
                label       INTEGER NOT NULL,
                received_at INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS outbox (
                id         INTEGER PRIMARY KEY AUTOINCREMENT,
                kind       TEXT    NOT NULL,
                payload    BLOB    NOT NULL,
                created_at INTEGER NOT NULL,
                attempts   INTEGER NOT NULL DEFAULT 0
            );
            CREATE TABLE IF NOT EXISTS state (
                key   TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );
            """, tx);

        // v1 -> v2: rows written before the detection fingerprint existed match no fingerprint,
        // so each file is analysed again under the current policy on its next scan request.
        if (version == 1)
        {
            Execute(connection, "ALTER TABLE files ADD COLUMN detection_config TEXT NOT NULL DEFAULT '';", tx);
        }

        Execute(connection, SetSchemaVersionSql, tx);
        tx.Commit();
    }

    /// <summary>Inserts or replaces a file entry, keeping its original first-seen time.</summary>
    /// <param name="file">Entry to store.</param>
    /// <param name="now">Current time.</param>
    public void UpsertFile(CachedFile file, DateTimeOffset now)
    {
        ArgumentNullException.ThrowIfNull(file);
        long seen = now.ToUnixTimeSeconds();
        using SqliteConnection connection = Open();
        using SqliteCommand command = connection.CreateCommand();
        command.CommandText = """
            INSERT INTO files (volume_serial, file_id, size, last_write, usn, sha256, label, state, file_type,
                               reasons, path_enc, name_enc, first_seen, last_seen, detection_config)
            VALUES ($vol, $fid, $size, $lw, $usn, $sha, $label, $state, $type, $reasons, $path, $name, $seen, $seen, $cfg)
            ON CONFLICT (volume_serial, file_id) DO UPDATE SET
                size = excluded.size, last_write = excluded.last_write, usn = excluded.usn,
                sha256 = excluded.sha256, label = excluded.label, state = excluded.state,
                file_type = excluded.file_type, reasons = excluded.reasons,
                path_enc = excluded.path_enc, name_enc = excluded.name_enc, last_seen = excluded.last_seen,
                detection_config = excluded.detection_config;
            """;
        command.Parameters.AddWithValue("$cfg", file.DetectionConfig);
        command.Parameters.AddWithValue("$vol", file.VolumeSerial);
        command.Parameters.AddWithValue("$fid", file.FileId);
        command.Parameters.AddWithValue("$size", file.Size);
        command.Parameters.AddWithValue("$lw", file.LastWriteUtcTicks);
        command.Parameters.AddWithValue("$usn", file.Usn);
        command.Parameters.AddWithValue("$sha", file.Sha256);
        command.Parameters.AddWithValue("$label", (int)file.Label);
        command.Parameters.AddWithValue("$state", (int)file.State);
        command.Parameters.AddWithValue("$type", (int)file.FileType);
        command.Parameters.AddWithValue("$reasons", JsonSerializer.Serialize(file.Reasons));
        command.Parameters.AddWithValue("$path", _protector.Protect(PathColumn, file.Path));
        command.Parameters.AddWithValue("$name", _protector.Protect(NameColumn, file.Name));
        command.Parameters.AddWithValue("$seen", seen);
        command.ExecuteNonQuery();
    }

    /// <summary>
    /// Returns the cached entry only if every part of the cache key still matches (size,
    /// last-write time and USN) and the label was computed with the same detection settings;
    /// otherwise the file must be re-hashed and analysed (REV7.2 4.3).
    /// </summary>
    /// <param name="volumeSerial">Volume serial.</param>
    /// <param name="fileId">File ID.</param>
    /// <param name="size">Current size.</param>
    /// <param name="lastWriteUtcTicks">Current last-write time.</param>
    /// <param name="usn">Current USN.</param>
    /// <param name="detectionConfig">Fingerprint of the current detection settings.</param>
    /// <returns>The entry, or null on a miss or stale key.</returns>
    public CachedFile? TryGetFresh(long volumeSerial, byte[] fileId, long size, long lastWriteUtcTicks, long usn,
        string detectionConfig = "")
    {
        ArgumentNullException.ThrowIfNull(fileId);
        ArgumentNullException.ThrowIfNull(detectionConfig);
        using SqliteConnection connection = Open();
        using SqliteCommand command = connection.CreateCommand();
        command.CommandText = """
            SELECT * FROM files
            WHERE volume_serial = $vol AND file_id = $fid AND size = $size AND last_write = $lw AND usn = $usn
              AND detection_config = $cfg;
            """;
        command.Parameters.AddWithValue("$cfg", detectionConfig);
        command.Parameters.AddWithValue("$vol", volumeSerial);
        command.Parameters.AddWithValue("$fid", fileId);
        command.Parameters.AddWithValue("$size", size);
        command.Parameters.AddWithValue("$lw", lastWriteUtcTicks);
        command.Parameters.AddWithValue("$usn", usn);
        using SqliteDataReader reader = command.ExecuteReader();
        return reader.Read() ? TryReadFile(reader) : null;
    }

    /// <summary>Returns the entry for a file ID whether or not it is still fresh (dlpctl file).</summary>
    /// <param name="volumeSerial">Volume serial.</param>
    /// <param name="fileId">File ID.</param>
    /// <returns>The entry, or null when the file was never recorded.</returns>
    public CachedFile? TryGetByFileId(long volumeSerial, byte[] fileId)
    {
        ArgumentNullException.ThrowIfNull(fileId);
        using SqliteConnection connection = Open();
        using SqliteCommand command = connection.CreateCommand();
        command.CommandText = "SELECT * FROM files WHERE volume_serial = $vol AND file_id = $fid;";
        command.Parameters.AddWithValue("$vol", volumeSerial);
        command.Parameters.AddWithValue("$fid", fileId);
        using SqliteDataReader reader = command.ExecuteReader();
        return reader.Read() ? TryReadFile(reader) : null;
    }

    /// <summary>Returns every cached file with the given SHA-256 (flag matching and inventory).</summary>
    /// <param name="sha256">Lower-case hex hash.</param>
    /// <returns>Matching entries.</returns>
    public IReadOnlyList<CachedFile> FindByHash(string sha256)
    {
        ArgumentException.ThrowIfNullOrEmpty(sha256);
        using SqliteConnection connection = Open();
        using SqliteCommand command = connection.CreateCommand();
        command.CommandText = "SELECT * FROM files WHERE sha256 = $sha;";
        command.Parameters.AddWithValue("$sha", sha256);
        using SqliteDataReader reader = command.ExecuteReader();
        var result = new List<CachedFile>();
        while (reader.Read())
        {
            if (TryReadFile(reader) is { } file)
            {
                result.Add(file);
            }
        }

        return result;
    }

    /// <summary>Stores an administrator flag received from the server (labels can only be raised).</summary>
    /// <param name="sha256">Raw SHA-256 of the flagged file.</param>
    /// <param name="label">Flag label.</param>
    /// <param name="now">Receipt time.</param>
    public void SetFlag(string sha256, Label label, DateTimeOffset now)
    {
        ArgumentException.ThrowIfNullOrEmpty(sha256);
        using SqliteConnection connection = Open();
        using SqliteCommand command = connection.CreateCommand();
        command.CommandText = """
            INSERT INTO flags (sha256, label, received_at) VALUES ($sha, $label, $at)
            ON CONFLICT (sha256) DO UPDATE SET label = MAX(label, excluded.label), received_at = excluded.received_at;
            """;
        command.Parameters.AddWithValue("$sha", sha256);
        command.Parameters.AddWithValue("$label", (int)label);
        command.Parameters.AddWithValue("$at", now.ToUnixTimeSeconds());
        command.ExecuteNonQuery();
    }

    /// <summary>Returns the flag label for a hash, if any.</summary>
    /// <param name="sha256">Lower-case hex hash.</param>
    /// <returns>The flag label or null.</returns>
    public Label? GetFlag(string sha256)
    {
        ArgumentException.ThrowIfNullOrEmpty(sha256);
        using SqliteConnection connection = Open();
        using SqliteCommand command = connection.CreateCommand();
        command.CommandText = "SELECT label FROM flags WHERE sha256 = $sha;";
        command.Parameters.AddWithValue("$sha", sha256);
        object? value = command.ExecuteScalar();
        return value is long l ? (Label)l : null;
    }

    /// <summary>Appends a telemetry record to the outbox (drained by ServerLink in A6).</summary>
    /// <param name="kind">Record kind (finding, event, tamper).</param>
    /// <param name="payload">Serialised record (counts and hashes only).</param>
    /// <param name="now">Creation time.</param>
    /// <returns>Outbox row id.</returns>
    public long Enqueue(string kind, byte[] payload, DateTimeOffset now)
    {
        ArgumentException.ThrowIfNullOrEmpty(kind);
        ArgumentNullException.ThrowIfNull(payload);
        using SqliteConnection connection = Open();
        using SqliteCommand command = connection.CreateCommand();
        command.CommandText = "INSERT INTO outbox (kind, payload, created_at) VALUES ($kind, $payload, $at) RETURNING id;";
        command.Parameters.AddWithValue("$kind", kind);
        command.Parameters.AddWithValue("$payload", payload);
        command.Parameters.AddWithValue("$at", now.ToUnixTimeSeconds());
        return (long)command.ExecuteScalar()!;
    }

    /// <summary>Returns the oldest outbox records without removing them (A6 drains and deletes after acknowledgement).</summary>
    /// <param name="max">Maximum number of records.</param>
    /// <returns>Records, oldest first.</returns>
    public IReadOnlyList<OutboxRecord> PeekOutbox(int max)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(max, 1);
        using SqliteConnection connection = Open();
        using SqliteCommand command = connection.CreateCommand();
        command.CommandText = "SELECT id, kind, payload, created_at, attempts FROM outbox ORDER BY id LIMIT $max;";
        command.Parameters.AddWithValue("$max", max);
        using SqliteDataReader reader = command.ExecuteReader();
        var result = new List<OutboxRecord>();
        while (reader.Read())
        {
            result.Add(new OutboxRecord(reader.GetInt64(0), reader.GetString(1), (byte[])reader.GetValue(2),
                reader.GetInt64(3), reader.GetInt32(4)));
        }

        return result;
    }

    /// <summary>Number of file entries.</summary>
    /// <returns>Row count.</returns>
    public long CountFiles()
    {
        using SqliteConnection connection = Open();
        return Scalar<long>(connection, "SELECT COUNT(*) FROM files;");
    }

    /// <summary>Number of queued outbox records.</summary>
    /// <returns>Row count.</returns>
    public long CountOutbox()
    {
        using SqliteConnection connection = Open();
        return Scalar<long>(connection, "SELECT COUNT(*) FROM outbox;");
    }

    /// <summary>Reads a value from the state table.</summary>
    /// <param name="key">State key.</param>
    /// <returns>The value or null.</returns>
    public string? GetState(string key)
    {
        ArgumentException.ThrowIfNullOrEmpty(key);
        using SqliteConnection connection = Open();
        using SqliteCommand command = connection.CreateCommand();
        command.CommandText = "SELECT value FROM state WHERE key = $key;";
        command.Parameters.AddWithValue("$key", key);
        return command.ExecuteScalar() as string;
    }

    /// <summary>Writes a value to the state table.</summary>
    /// <param name="key">State key.</param>
    /// <param name="value">Value.</param>
    public void SetState(string key, string value)
    {
        ArgumentException.ThrowIfNullOrEmpty(key);
        ArgumentNullException.ThrowIfNull(value);
        using SqliteConnection connection = Open();
        using SqliteCommand command = connection.CreateCommand();
        command.CommandText = "INSERT INTO state (key, value) VALUES ($key, $value) ON CONFLICT (key) DO UPDATE SET value = excluded.value;";
        command.Parameters.AddWithValue("$key", key);
        command.Parameters.AddWithValue("$value", value);
        command.ExecuteNonQuery();
    }

    /// <summary>Deletes file entries not seen since <paramref name="cutoff"/> (90-day pruning).</summary>
    /// <param name="cutoff">Entries with last_seen before this instant are removed.</param>
    /// <returns>Number of rows deleted.</returns>
    public int PruneFiles(DateTimeOffset cutoff)
    {
        using SqliteConnection connection = Open();
        using SqliteCommand command = connection.CreateCommand();
        command.CommandText = "DELETE FROM files WHERE last_seen < $cutoff;";
        command.Parameters.AddWithValue("$cutoff", cutoff.ToUnixTimeSeconds());
        return command.ExecuteNonQuery();
    }

    /// <summary>Opens a connection with per-connection safety pragmas.</summary>
    /// <returns>An open connection owned by the caller.</returns>
    private SqliteConnection Open()
    {
        var connection = new SqliteConnection(_connectionString);
        connection.Open();
        Execute(connection, "PRAGMA secure_delete = ON; PRAGMA foreign_keys = ON; PRAGMA busy_timeout = 5000;");
        return connection;
    }

    /// <summary>
    /// Maps a row of <c>files</c> to a <see cref="CachedFile"/>. A row whose path or name no
    /// longer decrypts (column key regenerated, or tampered row) is treated as a cache miss, so the
    /// file is rescanned and the row rewritten under the current key.
    /// </summary>
    /// <param name="r">Reader positioned on a row.</param>
    /// <returns>The entry, or null when it cannot be decrypted.</returns>
    private CachedFile? TryReadFile(SqliteDataReader r)
    {
        try
        {
            return ReadFile(r);
        }
        catch (CryptographicException)
        {
            return null;
        }
    }

    /// <summary>Maps a row of <c>files</c> to a <see cref="CachedFile"/>, decrypting path and name.</summary>
    /// <param name="r">Reader positioned on a row.</param>
    /// <returns>The entry.</returns>
    private CachedFile ReadFile(SqliteDataReader r) => new()
    {
        VolumeSerial = r.GetInt64(r.GetOrdinal("volume_serial")),
        FileId = (byte[])r["file_id"],
        Size = r.GetInt64(r.GetOrdinal("size")),
        LastWriteUtcTicks = r.GetInt64(r.GetOrdinal("last_write")),
        Usn = r.GetInt64(r.GetOrdinal("usn")),
        Sha256 = r.GetString(r.GetOrdinal("sha256")),
        Label = (Label)r.GetInt32(r.GetOrdinal("label")),
        State = (ScanState)r.GetInt32(r.GetOrdinal("state")),
        FileType = (FileKind)r.GetInt32(r.GetOrdinal("file_type")),
        Reasons = JsonSerializer.Deserialize<string[]>(r.GetString(r.GetOrdinal("reasons"))) ?? [],
        Path = _protector.Unprotect(PathColumn, (byte[])r["path_enc"]),
        Name = _protector.Unprotect(NameColumn, (byte[])r["name_enc"]),
        FirstSeen = r.GetInt64(r.GetOrdinal("first_seen")),
        LastSeen = r.GetInt64(r.GetOrdinal("last_seen")),
        DetectionConfig = r.GetString(r.GetOrdinal("detection_config")),
    };

    /// <summary>Executes a constant SQL statement (never built from data).</summary>
    /// <param name="connection">Open connection.</param>
    /// <param name="sql">Constant SQL text.</param>
    /// <param name="tx">Optional transaction.</param>
    [SuppressMessage("Security", "CA2100:Review SQL queries for security vulnerabilities",
        Justification = "Private helper; every caller passes a string literal or constant from this class. Data is always bound as parameters.")]
    private static void Execute(SqliteConnection connection, string sql, SqliteTransaction? tx = null)
    {
        using SqliteCommand command = connection.CreateCommand();
        command.CommandText = sql;
        command.Transaction = tx;
        command.ExecuteNonQuery();
    }

    /// <summary>Executes a constant scalar query.</summary>
    /// <typeparam name="T">Result type.</typeparam>
    /// <param name="connection">Open connection.</param>
    /// <param name="sql">Constant SQL text.</param>
    /// <returns>The scalar value.</returns>
    [SuppressMessage("Security", "CA2100:Review SQL queries for security vulnerabilities",
        Justification = "Private helper; every caller passes a string literal from this class.")]
    private static T Scalar<T>(SqliteConnection connection, string sql)
    {
        using SqliteCommand command = connection.CreateCommand();
        command.CommandText = sql;
        return (T)Convert.ChangeType(command.ExecuteScalar()!, typeof(T), CultureInfo.InvariantCulture);
    }
}
