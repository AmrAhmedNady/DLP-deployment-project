// Dlp.Service / Monitoring/UsnVolume.cs
// Purpose: one NTFS/ReFS volume's change journal (REV7.2 4.3, IMPL A5): query the journal, read
// records from a saved USN, and resolve a file reference to its current path with OpenFileById.
// Security: opening "\\.\X:" and reading the journal needs administrator rights (the service is
// LocalSystem). Resolved paths are passed through ScanFile.IsPlainLocalPath by the scheduler, and
// the resolution handle is opened with no data access (attributes only) and without following
// reparse points.

using Dlp.Service.Monitoring.Native;
using Microsoft.Win32.SafeHandles;

namespace Dlp.Service.Monitoring;

/// <summary>Journal position.</summary>
/// <param name="JournalId">Journal instance (changes when the journal is deleted and recreated).</param>
/// <param name="FirstUsn">Oldest USN still in the journal.</param>
/// <param name="NextUsn">USN the next record will get.</param>
public readonly record struct UsnJournalState(ulong JournalId, long FirstUsn, long NextUsn);

/// <summary>Change journal of one volume.</summary>
public sealed class UsnVolume : IDisposable
{
    private const int ReadBufferBytes = 64 * 1024;

    private readonly SafeFileHandle _volume;
    private readonly SafeFileHandle _root;

    private UsnVolume(char letter, SafeFileHandle volume, SafeFileHandle root)
    {
        Letter = letter;
        _volume = volume;
        _root = root;
    }

    /// <summary>Drive letter.</summary>
    public char Letter { get; }

    /// <summary>Opens the volume; null when it cannot be opened (not elevated, no such volume).</summary>
    /// <param name="letter">Drive letter.</param>
    /// <returns>The volume or null.</returns>
    public static UsnVolume? TryOpen(char letter)
    {
        if (!char.IsAsciiLetter(letter))
        {
            return null;
        }

        letter = char.ToUpperInvariant(letter);
        SafeFileHandle volume = UsnNative.CreateFile($@"\\.\{letter}:", UsnNative.GenericRead, UsnNative.ShareAll, 0, UsnNative.OpenExisting, 0, 0);
        if (volume.IsInvalid)
        {
            volume.Dispose();
            return null;
        }

        SafeFileHandle? root = OpenRootHint(letter);
        if (root is null)
        {
            volume.Dispose();
            return null;
        }

        return new UsnVolume(letter, volume, root);
    }

    /// <summary>
    /// Opens the root directory as the volume hint OpenFileById needs (any handle on the volume
    /// serves; attributes access only, no administrator rights required).
    /// </summary>
    /// <param name="letter">Drive letter.</param>
    /// <returns>Handle or null.</returns>
    internal static SafeFileHandle? OpenRootHint(char letter)
    {
        SafeFileHandle root = UsnNative.CreateFile($@"{letter}:\", UsnNative.FileReadAttributes, UsnNative.ShareAll, 0,
            UsnNative.OpenExisting, UsnNative.FlagBackupSemantics, 0);
        if (root.IsInvalid)
        {
            root.Dispose();
            return null;
        }

        return root;
    }

    /// <summary>Queries the journal; null when it is not active (the caller falls back to a rescan).</summary>
    /// <param name="notActive">True when the volume supports a journal but none exists (deleted).</param>
    /// <returns>State or null.</returns>
    public unsafe UsnJournalState? Query(out bool notActive)
    {
        UsnJournalData data;
        if (!UsnNative.DeviceIoControl(_volume, UsnNative.FsctlQueryUsnJournal, null, 0, &data, (uint)sizeof(UsnJournalData), out _, 0))
        {
            notActive = System.Runtime.InteropServices.Marshal.GetLastPInvokeError() == UsnNative.ErrorJournalNotActive;
            return null;
        }

        notActive = false;
        return new UsnJournalState(data.UsnJournalId, data.FirstUsn, data.NextUsn);
    }

    /// <summary>
    /// Creates the change journal with Windows' default sizes after it was deleted (for example
    /// with "fsutil usn deletejournal"), so monitoring resumes instead of stopping for good.
    /// </summary>
    /// <returns>True when the journal now exists.</returns>
    public unsafe bool TryCreateJournal()
    {
        using SafeFileHandle volume = UsnNative.CreateFile($@"\\.\{Letter}:", UsnNative.GenericRead | UsnNative.GenericWrite,
            UsnNative.ShareAll, 0, UsnNative.OpenExisting, 0, 0);
        if (volume.IsInvalid)
        {
            return false;
        }

        var data = new CreateUsnJournalData
        {
            MaximumSize = UsnNative.DefaultJournalMaximumSize,
            AllocationDelta = UsnNative.DefaultJournalAllocationDelta,
        };
        return UsnNative.DeviceIoControl(volume, UsnNative.FsctlCreateUsnJournal, &data, (uint)sizeof(CreateUsnJournalData), null, 0, out _, 0);
    }

    /// <summary>Reads records from <paramref name="startUsn"/> without waiting.</summary>
    /// <param name="journalId">Journal instance the position belongs to.</param>
    /// <param name="startUsn">First USN to read.</param>
    /// <param name="records">Records read.</param>
    /// <param name="nextUsn">Position to continue from.</param>
    /// <returns>False when the position is no longer valid (journal reset or wrapped) or the buffer was malformed.</returns>
    public unsafe bool TryRead(ulong journalId, long startUsn, out List<UsnRecord> records, out long nextUsn)
    {
        var request = new ReadUsnJournalData
        {
            StartUsn = startUsn,
            ReasonMask = UsnReasons.Monitored,
            UsnJournalId = journalId,
            MinMajorVersion = 2,
            MaxMajorVersion = 3,
        };

        byte[] buffer = new byte[ReadBufferBytes];
        fixed (byte* output = buffer)
        {
            if (!UsnNative.DeviceIoControl(_volume, UsnNative.FsctlReadUsnJournal, &request, (uint)sizeof(ReadUsnJournalData),
                output, (uint)buffer.Length, out uint returned, 0))
            {
                records = [];
                nextUsn = startUsn;
                return false;
            }

            return UsnRecordParser.TryParse(buffer.AsSpan(0, (int)Math.Min(returned, (uint)buffer.Length)), out nextUsn, out records);
        }
    }

    /// <summary>Resolves a file reference to its current "X:\..." path; null when gone or not resolvable.</summary>
    /// <param name="fileId">8- or 16-byte file reference from the record.</param>
    /// <returns>Path or null.</returns>
    public string? ResolvePath(byte[] fileId) => ResolvePath(_root, fileId);

    /// <summary>Resolves a file reference on the volume of <paramref name="hint"/>.</summary>
    /// <param name="hint">Any handle on the volume.</param>
    /// <param name="fileId">8- or 16-byte file reference.</param>
    /// <returns>Path or null.</returns>
    internal static unsafe string? ResolvePath(SafeFileHandle hint, byte[] fileId)
    {
        ArgumentNullException.ThrowIfNull(hint);
        ArgumentNullException.ThrowIfNull(fileId);
        if (fileId.Length is not (8 or 16))
        {
            return null;
        }

        var descriptor = new FileIdDescriptor
        {
            Size = (uint)sizeof(FileIdDescriptor),
            Type = fileId.Length == 8 ? UsnNative.FileIdTypeLegacy : UsnNative.FileIdTypeExtended,
        };
        fileId.CopyTo(new Span<byte>(descriptor.FileId, 16));

        using SafeFileHandle file = UsnNative.OpenFileById(hint, &descriptor, UsnNative.FileReadAttributes, UsnNative.ShareAll, 0,
            UsnNative.FlagBackupSemantics | UsnNative.FlagOpenReparsePoint);
        if (file.IsInvalid)
        {
            return null;
        }

        const int maxPath = short.MaxValue;
        char[] buffer = new char[1024];
        while (true)
        {
            uint length;
            fixed (char* p = buffer)
            {
                length = UsnNative.GetFinalPathNameByHandle(file, p, (uint)buffer.Length, UsnNative.FinalPathDos);
            }

            if (length == 0)
            {
                return null;
            }

            if (length < buffer.Length)
            {
                return StripExtendedPrefix(new string(buffer, 0, (int)length));
            }

            if (length > maxPath)
            {
                return null;
            }

            buffer = new char[length + 1];
        }
    }

    /// <inheritdoc />
    public void Dispose()
    {
        _root.Dispose();
        _volume.Dispose();
    }

    /// <summary>"\\?\C:\x" becomes "C:\x"; anything else (UNC, volume GUID paths) is rejected.</summary>
    /// <param name="path">Final path.</param>
    /// <returns>Plain path or null.</returns>
    internal static string? StripExtendedPrefix(string path)
    {
        const string prefix = @"\\?\";
        if (path.StartsWith(prefix, StringComparison.Ordinal) && path.Length > prefix.Length + 2
            && char.IsAsciiLetter(path[prefix.Length]) && path[prefix.Length + 1] == ':')
        {
            return path[prefix.Length..];
        }

        return null;
    }
}
