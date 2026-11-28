// Dlp.Service / Scanning/ScanFile.cs
// Purpose: opens a file for scanning and reads its cache key from the same handle that the bytes
// are read from (REV7.2 4.3: volume serial, NTFS file ID, size, last-write time, USN), so the key
// and the hashed content cannot belong to two different files.
// Security: the service runs as LocalSystem, so the path is treated as untrusted input:
// - only plain drive-letter paths are accepted (no \\?\, \\.\ device paths, UNC shares or
//   alternate data streams), so a request cannot make the scanner read a raw volume;
// - the file is first opened without following reparse points; symbolic links and junctions
//   (name-surrogate tags) are refused, which stops a user from pointing the SYSTEM scanner at a
//   file only SYSTEM can read; other reparse files (cloud, dedup) are reopened normally and the
//   file ID is compared so the target cannot be swapped in between;
// - files whose data is not local (offline, recall on open or data access) are skipped without
//   reading, so scanning never hydrates cloud placeholders or recalls archived files;
// - the file is shared for read, write and delete, so scanning never blocks the user.

using System.Runtime.InteropServices;
using Dlp.Service.Scanning.Native;
using Microsoft.Win32.SafeHandles;

namespace Dlp.Service.Scanning;

/// <summary>Cache key of one version of a file (REV7.2 4.3).</summary>
/// <param name="VolumeSerial">Volume serial number.</param>
/// <param name="FileId">File ID (16 bytes from FILE_ID_INFO, or 8 bytes on file systems without it).</param>
/// <param name="Size">Size in bytes.</param>
/// <param name="LastWriteUtcTicks">Last-write time in UTC ticks.</param>
/// <param name="Usn">USN of the last change (0 when the volume has no change journal).</param>
public sealed record FileIdentity(long VolumeSerial, byte[] FileId, long Size, long LastWriteUtcTicks, long Usn)
{
    /// <summary>True when <paramref name="other"/> describes the same file in the same version.</summary>
    /// <param name="other">Identity read later.</param>
    /// <returns>True when unchanged.</returns>
    public bool IsSameVersion(FileIdentity other)
    {
        ArgumentNullException.ThrowIfNull(other);
        return VolumeSerial == other.VolumeSerial && FileId.AsSpan().SequenceEqual(other.FileId)
            && Size == other.Size && LastWriteUtcTicks == other.LastWriteUtcTicks && Usn == other.Usn;
    }
}

/// <summary>Why a file was not opened.</summary>
public enum OpenStatus
{
    /// <summary>Opened.</summary>
    Opened,

    /// <summary>Not a plain local drive-letter path.</summary>
    RejectedPath,

    /// <summary>The file no longer exists.</summary>
    NotFound,

    /// <summary>Access denied (includes directories, which need backup semantics).</summary>
    AccessDenied,

    /// <summary>Opened exclusively by another process.</summary>
    Busy,

    /// <summary>A directory.</summary>
    Directory,

    /// <summary>A symbolic link or junction, or the target changed while opening.</summary>
    Link,

    /// <summary>The data is not local (cloud placeholder, offline file).</summary>
    NotLocal,

    /// <summary>Other I/O error.</summary>
    IoError,
}

/// <summary>An open file and its identity at open time.</summary>
public sealed class ScanFile : IDisposable
{
    private const int ErrorFileNotFound = 2;
    private const int ErrorPathNotFound = 3;
    private const int ErrorAccessDenied = 5;
    private const int ErrorSharingViolation = 32;
    private const uint NotLocalAttributes = FileNative.AttributeOffline | FileNative.AttributeRecallOnOpen
        | FileNative.AttributeRecallOnDataAccess;

    private ScanFile(SafeFileHandle handle, FileIdentity identity)
    {
        Handle = handle;
        Identity = identity;
    }

    /// <summary>Read handle.</summary>
    public SafeFileHandle Handle { get; }

    /// <summary>Identity when opened.</summary>
    public FileIdentity Identity { get; }

    /// <summary>Opens <paramref name="path"/> for scanning.</summary>
    /// <param name="path">Absolute path.</param>
    /// <param name="file">The open file when the status is <see cref="OpenStatus.Opened"/>.</param>
    /// <returns>Status.</returns>
    public static OpenStatus TryOpen(string path, out ScanFile? file)
    {
        file = null;
        if (!IsPlainLocalPath(path))
        {
            return OpenStatus.RejectedPath;
        }

        SafeFileHandle handle = FileNative.CreateFile(ExtendedPath(path), FileNative.GenericRead, FileNative.FileShareAll, 0,
            FileNative.OpenExisting, FileNative.FlagOpenReparsePoint | FileNative.FlagSequentialScan, 0);
        if (handle.IsInvalid)
        {
            int error = Marshal.GetLastPInvokeError();
            handle.Dispose();
            return MapError(error);
        }

        try
        {
            OpenStatus status = Inspect(path, ref handle);
            if (status != OpenStatus.Opened)
            {
                return status;
            }

            FileIdentity? identity = ReadIdentity(handle);
            if (identity is null)
            {
                return OpenStatus.IoError;
            }

            file = new ScanFile(handle, identity);
            return OpenStatus.Opened;
        }
        finally
        {
            if (file is null)
            {
                handle.Dispose();
            }
        }
    }

    /// <summary>
    /// Marks reads through this handle as very-low-priority I/O (initial scans run in background
    /// mode, REV7.2 4.3). Best effort: file systems without priority hints ignore it.
    /// </summary>
    public unsafe void UseBackgroundIo()
    {
        int hint = FileNative.IoPriorityHintVeryLow;
        _ = FileNative.SetFileInformationByHandle(Handle, FileNative.FileIoPriorityHintInfoClass, &hint, sizeof(int));
    }

    /// <summary>Reads the identity again (to detect a change during the read).</summary>
    /// <returns>Current identity, or null on error.</returns>
    public FileIdentity? ReadCurrentIdentity() => ReadIdentity(Handle);

    /// <inheritdoc />
    public void Dispose() => Handle.Dispose();

    /// <summary>
    /// Accepts only "X:\..." paths: no device or extended prefixes, no UNC, no alternate data
    /// streams and no relative segments left after normalisation.
    /// </summary>
    /// <param name="path">Candidate path.</param>
    /// <returns>True when acceptable.</returns>
    internal static bool IsPlainLocalPath(string path)
    {
        if (string.IsNullOrEmpty(path) || path.Length < 4 || path.Length > short.MaxValue
            || !char.IsAsciiLetter(path[0]) || path[1] != ':' || path[2] != '\\'
            || path.IndexOf(':', 2) >= 0 || path.Contains('\0', StringComparison.Ordinal))
        {
            return false;
        }

        return string.Equals(Path.GetFullPath(path), path, StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>
    /// Adds the <c>\\?\</c> prefix so paths longer than MAX_PATH open without the machine-wide
    /// LongPathsEnabled setting. Only called after <see cref="IsPlainLocalPath"/>, which guarantees
    /// the path is already fully normalised, so skipping Win32 normalisation changes nothing.
    /// </summary>
    /// <param name="path">Validated drive-letter path.</param>
    /// <returns>Extended-length path.</returns>
    private static string ExtendedPath(string path) => @"\\?\" + path;

    /// <summary>
    /// Applies the directory, reparse and not-local rules. For a non-surrogate reparse point the
    /// handle is replaced by a normal open of the same file ID.
    /// </summary>
    /// <param name="path">Path.</param>
    /// <param name="handle">Handle opened without following reparse points.</param>
    /// <returns>Status.</returns>
    private static unsafe OpenStatus Inspect(string path, ref SafeFileHandle handle)
    {
        FileAttributeTagInfo tag;
        if (!FileNative.GetFileInformationByHandleEx(handle, FileNative.FileAttributeTagInfoClass, &tag, (uint)sizeof(FileAttributeTagInfo)))
        {
            // FAT32 and exFAT (most USB media) do not implement FileAttributeTagInfo. They have no
            // reparse points either; a reparse attribute without a readable tag counts as a link.
            if (!FileNative.GetFileInformationByHandle(handle, out ByHandleFileInformation basic))
            {
                return OpenStatus.IoError;
            }

            tag = new FileAttributeTagInfo { FileAttributes = basic.FileAttributes, ReparseTag = FileNative.ReparseTagNameSurrogate };
        }

        if ((tag.FileAttributes & FileNative.AttributeDirectory) != 0)
        {
            return OpenStatus.Directory;
        }

        bool reparse = (tag.FileAttributes & FileNative.AttributeReparsePoint) != 0;
        if (reparse && (tag.ReparseTag & FileNative.ReparseTagNameSurrogate) != 0)
        {
            return OpenStatus.Link;
        }

        if ((tag.FileAttributes & NotLocalAttributes) != 0)
        {
            return OpenStatus.NotLocal;
        }

        if (!reparse)
        {
            return OpenStatus.Opened;
        }

        // Cloud and dedup files must be read through their filter, i.e. without OPEN_REPARSE_POINT.
        SafeFileHandle followed = FileNative.CreateFile(ExtendedPath(path), FileNative.GenericRead, FileNative.FileShareAll, 0,
            FileNative.OpenExisting, FileNative.FlagSequentialScan, 0);
        if (followed.IsInvalid)
        {
            int error = Marshal.GetLastPInvokeError();
            followed.Dispose();
            return MapError(error);
        }

        FileIdentity? before = ReadIdentity(handle);
        FileIdentity? after = ReadIdentity(followed);
        if (before is null || after is null || before.VolumeSerial != after.VolumeSerial
            || !before.FileId.AsSpan().SequenceEqual(after.FileId))
        {
            followed.Dispose();
            return OpenStatus.Link;
        }

        handle.Dispose();
        handle = followed;
        return OpenStatus.Opened;
    }

    /// <summary>Reads volume serial, file ID, size, last-write time and USN from a handle.</summary>
    /// <param name="handle">Open handle.</param>
    /// <returns>Identity, or null on error.</returns>
    private static unsafe FileIdentity? ReadIdentity(SafeFileHandle handle)
    {
        if (!FileNative.GetFileInformationByHandle(handle, out ByHandleFileInformation info))
        {
            return null;
        }

        long size = ((long)info.FileSizeHigh << 32) | info.FileSizeLow;
        long lastWrite = DateTime.FromFileTimeUtc(info.LastWriteTime).Ticks;

        long volume;
        byte[] fileId;
        FileIdInfo idInfo;
        if (FileNative.GetFileInformationByHandleEx(handle, FileNative.FileIdInfoClass, &idInfo, (uint)sizeof(FileIdInfo)))
        {
            volume = unchecked((long)idInfo.VolumeSerialNumber);
            fileId = new ReadOnlySpan<byte>(idInfo.FileId, 16).ToArray();
        }
        else
        {
            volume = info.VolumeSerialNumber;
            fileId = BitConverter.GetBytes(((ulong)info.FileIndexHigh << 32) | info.FileIndexLow);
        }

        return new FileIdentity(volume, fileId, size, lastWrite, ReadUsn(handle));
    }

    /// <summary>Returns the file's USN, or 0 when the volume has no change journal (FAT, exFAT).</summary>
    /// <param name="handle">Open handle.</param>
    /// <returns>USN.</returns>
    private static unsafe long ReadUsn(SafeFileHandle handle)
    {
        const int bufferSize = 1024;
        byte* buffer = stackalloc byte[bufferSize];
        if (!FileNative.DeviceIoControl(handle, FileNative.FsctlReadFileUsnData, null, 0, buffer, bufferSize, out uint returned, 0))
        {
            return 0;
        }

        // USN_RECORD_V2: RecordLength(4) Major(2) Minor(2) FileRef(8) ParentRef(8) Usn(8) -> offset 24.
        // USN_RECORD_V3: 128-bit references -> Usn at offset 40.
        var record = new ReadOnlySpan<byte>(buffer, (int)Math.Min(returned, bufferSize));
        if (record.Length < 8)
        {
            return 0;
        }

        int offset = BitConverter.ToUInt16(record[4..]) switch
        {
            2 => 24,
            3 => 40,
            _ => -1,
        };
        return offset >= 0 && record.Length >= offset + 8 ? BitConverter.ToInt64(record[offset..]) : 0;
    }

    /// <summary>Maps a CreateFile error.</summary>
    /// <param name="error">Win32 error.</param>
    /// <returns>Status.</returns>
    private static OpenStatus MapError(int error) => error switch
    {
        ErrorFileNotFound or ErrorPathNotFound => OpenStatus.NotFound,
        ErrorAccessDenied => OpenStatus.AccessDenied,
        ErrorSharingViolation => OpenStatus.Busy,
        _ => OpenStatus.IoError,
    };
}
