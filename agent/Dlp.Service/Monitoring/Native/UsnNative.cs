// Dlp.Service / Monitoring/Native/UsnNative.cs
// Purpose: Win32 declarations for the NTFS/ReFS change journal (FSCTL_QUERY_USN_JOURNAL,
// FSCTL_READ_USN_JOURNAL), path resolution by file ID (OpenFileById, GetFinalPathNameByHandleW)
// and background thread priority. Hand-written LibraryImport only (REV7.2 section 18); the
// assembly-wide DefaultDllImportSearchPaths(System32) in SandboxNative applies here too.

using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace Dlp.Service.Monitoring.Native;

/// <summary>USN_JOURNAL_DATA_V0.</summary>
[StructLayout(LayoutKind.Sequential)]
internal struct UsnJournalData
{
    public ulong UsnJournalId;
    public long FirstUsn;
    public long NextUsn;
    public long LowestValidUsn;
    public long MaxUsn;
    public ulong MaximumSize;
    public ulong AllocationDelta;
}

/// <summary>READ_USN_JOURNAL_DATA_V1 (asks for v2 or v3 records; v3 carries 128-bit IDs on ReFS).</summary>
[StructLayout(LayoutKind.Sequential)]
internal struct ReadUsnJournalData
{
    public long StartUsn;
    public uint ReasonMask;
    public uint ReturnOnlyOnClose;
    public ulong Timeout;
    public ulong BytesToWaitFor;
    public ulong UsnJournalId;
    public ushort MinMajorVersion;
    public ushort MaxMajorVersion;
}

/// <summary>FILE_ID_DESCRIPTOR with the 128-bit variant of the union.</summary>
[StructLayout(LayoutKind.Sequential)]
internal unsafe struct FileIdDescriptor
{
    public uint Size;
    public uint Type;
    public fixed byte FileId[16];
}

/// <summary>CREATE_USN_JOURNAL_DATA.</summary>
[StructLayout(LayoutKind.Sequential)]
internal struct CreateUsnJournalData
{
    public ulong MaximumSize;
    public ulong AllocationDelta;
}

/// <summary>Constants and imports.</summary>
internal static partial class UsnNative
{
    public const uint FsctlQueryUsnJournal = 0x0009_00F4;
    public const uint FsctlReadUsnJournal = 0x0009_00BB;
    public const uint FsctlCreateUsnJournal = 0x0009_00E7;

    /// <summary>Windows' own defaults for a system volume journal (32 MB, 8 MB growth).</summary>
    public const ulong DefaultJournalMaximumSize = 32UL * 1024 * 1024;
    public const ulong DefaultJournalAllocationDelta = 8UL * 1024 * 1024;
    public const uint GenericWrite = 0x4000_0000;

    public const int ErrorJournalNotActive = 1179;
    public const int ErrorJournalDeleteInProgress = 1178;
    public const int ErrorJournalEntryDeleted = 1181;

    public const uint FileIdTypeLegacy = 0;
    public const uint FileIdTypeExtended = 2;

    public const uint FlagBackupSemantics = 0x0200_0000;
    public const uint FlagOpenReparsePoint = 0x0020_0000;
    public const uint FileReadAttributes = 0x0080;
    public const uint ShareAll = 0x1 | 0x2 | 0x4;
    public const uint GenericRead = 0x8000_0000;
    public const uint OpenExisting = 3;

    /// <summary>FILE_NAME_NORMALIZED | VOLUME_NAME_DOS.</summary>
    public const uint FinalPathDos = 0;

    public const int ThreadModeBackgroundBegin = 0x0001_0000;
    public const int ThreadModeBackgroundEnd = 0x0002_0000;

    [LibraryImport("kernel32.dll", EntryPoint = "CreateFileW", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
    public static partial SafeFileHandle CreateFile(
        string fileName, uint desiredAccess, uint shareMode, nint securityAttributes,
        uint creationDisposition, uint flagsAndAttributes, nint templateFile);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static unsafe partial bool DeviceIoControl(
        SafeFileHandle device, uint ioControlCode, void* inBuffer, uint inSize,
        void* outBuffer, uint outSize, out uint bytesReturned, nint overlapped);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    public static unsafe partial SafeFileHandle OpenFileById(
        SafeFileHandle volumeHint, FileIdDescriptor* fileId, uint desiredAccess, uint shareMode,
        nint securityAttributes, uint flagsAndAttributes);

    [LibraryImport("kernel32.dll", EntryPoint = "GetFinalPathNameByHandleW", SetLastError = true)]
    public static unsafe partial uint GetFinalPathNameByHandle(SafeFileHandle file, char* path, uint length, uint flags);

    [LibraryImport("kernel32.dll")]
    public static partial nint GetCurrentThread();

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static partial bool SetThreadPriority(nint thread, int priority);
}
