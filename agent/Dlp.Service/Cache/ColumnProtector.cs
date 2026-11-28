// Dlp.Service / Cache/ColumnProtector.cs
// Purpose: encryption of the path and file-name columns of the label cache (REV7.2 4.3: "Path and
// file-name columns are encrypted with a key protected by DPAPI"). A random 256-bit key is created
// on first start, protected with DPAPI and stored in %ProgramData%\Dlp\keys\column.key.
// Values are sealed with AES-256-GCM: version(1) || nonce(12) || ciphertext || tag(16). The column
// name is bound as associated data so a ciphertext cannot be moved into another column unnoticed.
// Security decision (validation item 5): DPAPI CurrentUser scope is used while the service runs as
// SYSTEM, so only SYSTEM can unprotect the key. Machine scope, as literally specified, would let
// any local process that obtains the blob decrypt it.

using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Text;
using Dlp.Service.Infrastructure;

namespace Dlp.Service.Cache;

/// <summary>Encrypts and decrypts sensitive cache columns.</summary>
public interface IColumnProtector
{
    /// <summary>Encrypts <paramref name="plaintext"/> for <paramref name="column"/>.</summary>
    /// <param name="column">Column name (bound as associated data).</param>
    /// <param name="plaintext">Value to protect.</param>
    /// <returns>Sealed blob.</returns>
    byte[] Protect(string column, string plaintext);

    /// <summary>Decrypts a blob produced by <see cref="Protect"/> for the same column.</summary>
    /// <param name="column">Column name.</param>
    /// <param name="blob">Sealed blob.</param>
    /// <returns>The plaintext.</returns>
    /// <exception cref="CryptographicException">If the blob was tampered with or belongs to another column.</exception>
    string Unprotect(string column, byte[] blob);
}

/// <summary>AES-GCM column protector with a DPAPI-protected key.</summary>
[SupportedOSPlatform("windows")]
public sealed class ColumnProtector : IColumnProtector, IDisposable
{
    private const byte FormatVersion = 1;
    private const int KeySize = 32;
    private const int NonceSize = 12;
    private const int TagSize = 16;

    /// <summary>Fixed DPAPI entropy: separates this blob from any other DPAPI use under SYSTEM.</summary>
    private static readonly byte[] DpapiEntropy = "Dlp.LabelCache.ColumnKey.v1"u8.ToArray();

    private readonly AesGcm _aes;

    /// <summary>Creates a protector from a raw key (used by tests and by <see cref="LoadOrCreate"/>).</summary>
    /// <param name="key">32-byte key; the caller should clear its copy.</param>
    public ColumnProtector(ReadOnlySpan<byte> key)
    {
        if (key.Length != KeySize)
        {
            throw new ArgumentException("Column key must be 32 bytes.", nameof(key));
        }

        _aes = new AesGcm(key, TagSize);
    }

    /// <summary>
    /// True when the stored key could not be unprotected (corrupt, wrong length, or created under
    /// another account) and a new key replaced it. Rows sealed with the old key then read as cache
    /// misses and are rewritten on the next scan; the old blob is kept as column.key.unreadable.
    /// </summary>
    public bool KeyRegenerated { get; private init; }

    /// <summary>
    /// Loads the DPAPI-protected key from <paramref name="keyPath"/>, or creates and stores a new
    /// random key if the file does not exist or cannot be unprotected.
    /// </summary>
    /// <param name="keyPath">Path of column.key.</param>
    /// <returns>A protector using that key.</returns>
    public static ColumnProtector LoadOrCreate(string keyPath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(keyPath);
        byte[]? key = null;
        bool regenerated = false;
        if (File.Exists(keyPath))
        {
            try
            {
                key = ProtectedData.Unprotect(File.ReadAllBytes(keyPath), DpapiEntropy, DataProtectionScope.CurrentUser);
                if (key.Length != KeySize)
                {
                    CryptographicOperations.ZeroMemory(key);
                    key = null;
                }
            }
            catch (CryptographicException)
            {
                key = null;
            }

            if (key is null)
            {
                File.Move(keyPath, keyPath + ".unreadable", overwrite: true);
                regenerated = true;
            }
        }

        if (key is null)
        {
            key = RandomNumberGenerator.GetBytes(KeySize);
            byte[] blob = ProtectedData.Protect(key, DpapiEntropy, DataProtectionScope.CurrentUser);
            AtomicFile.WriteAllBytes(keyPath, blob);
        }

        try
        {
            return new ColumnProtector(key) { KeyRegenerated = regenerated };
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }
    }

    /// <inheritdoc />
    public byte[] Protect(string column, string plaintext)
    {
        ArgumentException.ThrowIfNullOrEmpty(column);
        ArgumentNullException.ThrowIfNull(plaintext);

        byte[] data = Encoding.UTF8.GetBytes(plaintext);
        byte[] blob = new byte[1 + NonceSize + data.Length + TagSize];
        blob[0] = FormatVersion;
        Span<byte> nonce = blob.AsSpan(1, NonceSize);
        RandomNumberGenerator.Fill(nonce);
        _aes.Encrypt(nonce, data, blob.AsSpan(1 + NonceSize, data.Length),
            blob.AsSpan(1 + NonceSize + data.Length, TagSize), Encoding.UTF8.GetBytes(column));
        CryptographicOperations.ZeroMemory(data);
        return blob;
    }

    /// <inheritdoc />
    public string Unprotect(string column, byte[] blob)
    {
        ArgumentException.ThrowIfNullOrEmpty(column);
        ArgumentNullException.ThrowIfNull(blob);
        if (blob.Length < 1 + NonceSize + TagSize || blob[0] != FormatVersion)
        {
            throw new CryptographicException("Unsupported column blob.");
        }

        int length = blob.Length - 1 - NonceSize - TagSize;
        byte[] data = new byte[length];
        try
        {
            _aes.Decrypt(blob.AsSpan(1, NonceSize), blob.AsSpan(1 + NonceSize, length),
                blob.AsSpan(1 + NonceSize + length, TagSize), data, Encoding.UTF8.GetBytes(column));
            return Encoding.UTF8.GetString(data);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(data);
        }
    }

    /// <inheritdoc />
    public void Dispose() => _aes.Dispose();
}
