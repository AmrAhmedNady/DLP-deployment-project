// Dlp.Service / Scanning/Native/FileNative.cs
// Purpose: Win32 declarations used to open a file for scanning and read its cache key (REV7.2
// 4.3: volume serial, NTFS file ID, size, last-write time, USN). Hand-written LibraryImport only
// (REV7.2 section 18); the assembly-wide DefaultDllImportSearchPaths(System32) in SandboxNative
// applies here too.

using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace Dlp.Service.Scanning.Native;

/// <summary>BY_HANDLE_FILE_INFORMATION (FILETIME is two DWORDs, so the layout is 4-byte packed).</summary>
[StructLayout(LayoutKind.Sequential, Pack = 4)]
internal struct ByHandleFileInformation
{
    public uint FileAttributes;
    public long CreationTime;
    public long LastAccessTime;
    public long LastWriteTime;
    public uint VolumeSerialNumber;
    public uint FileSizeHigh;
    public uint FileSizeLow;
    public uint NumberOfLinks;
    public uint FileIndexHigh;
    public uint FileIndexLow;
}

/// <summary>FILE_ID_INFO (64-bit volume serial and 128-bit file ID; NTFS and ReFS).</summary>
[StructLayout(LayoutKind.Sequential)]
internal unsafe struct FileIdInfo
{
    public ulong VolumeSerialNumber;
    public fixed byte FileId[16];
}

/// <summary>FILE_ATTRIBUTE_TAG_INFO.</summary>
[StructLayout(LayoutKind.Sequential)]
internal struct FileAttributeTagInfo
{
    public uint FileAttributes;
    public uint ReparseTag;
}

/// <summary>Constants and imports.</summary>
internal static partial class FileNative
{
    public const uint GenericRead = 0x8000_0000;
    public const uint FileShareAll = 0x1 | 0x2 | 0x4; // read, write, delete: never block the user
    public const uint OpenExisting = 3;
    public const uint FlagOpenReparsePoint = 0x0020_0000;
    public const uint FlagSequentialScan = 0x0800_0000;

    public const uint AttributeDirectory = 0x0000_0010;
    public const uint AttributeReparsePoint = 0x0000_0400;
    public const uint AttributeOffline = 0x0000_1000;
    public const uint AttributeRecallOnOpen = 0x0004_0000;
    public const uint AttributeRecallOnDataAccess = 0x0040_0000;

    /// <summary>Bit 29 of a reparse tag: the tag names another object (symbolic link, junction).</summary>
    public const uint ReparseTagNameSurrogate = 0x2000_0000;

    public const int FileAttributeTagInfoClass = 9;
    public const int FileIoPriorityHintInfoClass = 12;
    public const int FileIdInfoClass = 18;

    /// <summary>PRIORITY_HINT IoPriorityHintVeryLow (background I/O for this handle only).</summary>
    public const int IoPriorityHintVeryLow = 0;

    /// <summary>FSCTL_READ_FILE_USN_DATA.</summary>
    public const uint FsctlReadFileUsnData = 0x0009_00EB;

    [LibraryImport("kernel32.dll", EntryPoint = "CreateFileW", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
    public static partial SafeFileHandle CreateFile(
        string fileName, uint desiredAccess, uint shareMode, nint securityAttributes,
        uint creationDisposition, uint flagsAndAttributes, nint templateFile);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static partial bool GetFileInformationByHandle(SafeFileHandle file, out ByHandleFileInformation information);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static unsafe partial bool GetFileInformationByHandleEx(SafeFileHandle file, int infoClass, void* info, uint size);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static unsafe partial bool SetFileInformationByHandle(SafeFileHandle file, int infoClass, void* info, uint size);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static unsafe partial bool DeviceIoControl(
        SafeFileHandle device, uint ioControlCode, void* inBuffer, uint inSize,
        void* outBuffer, uint outSize, out uint bytesReturned, nint overlapped);
}
