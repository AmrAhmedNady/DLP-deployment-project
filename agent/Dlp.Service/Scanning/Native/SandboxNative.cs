// Dlp.Service / Scanning/Native/SandboxNative.cs
// Purpose: Win32 declarations used by WorkerSandbox: Job objects, process creation with an
// extended attribute list (AppContainer, inherited-handle allow list, child-process and mitigation
// policies), AppContainer profiles and the worker's private window station and desktop. Hand-written LibraryImport declarations only (REV7.2 section
// 18 allows no extra interop packages). Structure layouts follow the Windows SDK headers for x64
// and ARM64; nint/nuint fields keep them pointer-size correct.

using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

// Every native library of the service is a Windows system DLL: never search the application or
// current directory (DLL planting).
[assembly: DefaultDllImportSearchPaths(DllImportSearchPath.System32)]

namespace Dlp.Service.Scanning.Native;

/// <summary>Owned Job object handle.</summary>
internal sealed class SafeJobHandle : SafeHandleZeroOrMinusOneIsInvalid
{
    /// <summary>Creates an empty handle (used by the marshaller).</summary>
    public SafeJobHandle()
        : base(ownsHandle: true)
    {
    }

    /// <inheritdoc />
    protected override bool ReleaseHandle() => SandboxNative.CloseHandle(handle);
}

[StructLayout(LayoutKind.Sequential)]
internal struct JobObjectBasicLimitInformation
{
    public long PerProcessUserTimeLimit;
    public long PerJobUserTimeLimit;
    public uint LimitFlags;
    public nuint MinimumWorkingSetSize;
    public nuint MaximumWorkingSetSize;
    public uint ActiveProcessLimit;
    public nuint Affinity;
    public uint PriorityClass;
    public uint SchedulingClass;
}

[StructLayout(LayoutKind.Sequential)]
internal struct IoCounters
{
    public ulong ReadOperationCount;
    public ulong WriteOperationCount;
    public ulong OtherOperationCount;
    public ulong ReadTransferCount;
    public ulong WriteTransferCount;
    public ulong OtherTransferCount;
}

[StructLayout(LayoutKind.Sequential)]
internal struct JobObjectExtendedLimitInformation
{
    public JobObjectBasicLimitInformation BasicLimitInformation;
    public IoCounters IoInfo;
    public nuint ProcessMemoryLimit;
    public nuint JobMemoryLimit;
    public nuint PeakProcessMemoryUsed;
    public nuint PeakJobMemoryUsed;
}

[StructLayout(LayoutKind.Sequential)]
internal struct JobObjectCpuRateControlInformation
{
    public uint ControlFlags;
    public uint CpuRate;
}

[StructLayout(LayoutKind.Sequential)]
internal struct JobObjectBasicUiRestrictions
{
    public uint UiRestrictionsClass;
}

[StructLayout(LayoutKind.Sequential)]
internal struct StartupInfoW
{
    public int Cb;
    public nint Reserved;
    public nint Desktop;
    public nint Title;
    public int X;
    public int Y;
    public int XSize;
    public int YSize;
    public int XCountChars;
    public int YCountChars;
    public int FillAttribute;
    public int Flags;
    public short ShowWindow;
    public short Reserved2Size;
    public nint Reserved2;
    public nint StdInput;
    public nint StdOutput;
    public nint StdError;
}

[StructLayout(LayoutKind.Sequential)]
internal struct StartupInfoExW
{
    public StartupInfoW StartupInfo;
    public nint AttributeList;
}

[StructLayout(LayoutKind.Sequential)]
internal struct ProcessInformation
{
    public nint Process;
    public nint Thread;
    public int ProcessId;
    public int ThreadId;
}

[StructLayout(LayoutKind.Sequential)]
internal struct SecurityAttributes
{
    public int Length;
    public nint SecurityDescriptor;
    public int InheritHandle;
}

[StructLayout(LayoutKind.Sequential)]
internal struct SecurityCapabilities
{
    public nint AppContainerSid;
    public nint Capabilities;
    public uint CapabilityCount;
    public uint Reserved;
}

/// <summary>Win32 entry points and constants.</summary>
internal static partial class SandboxNative
{
    public const int JobObjectBasicUiRestrictionsClass = 4;
    public const int JobObjectExtendedLimitInformationClass = 9;
    public const int JobObjectCpuRateControlInformationClass = 15;

    public const uint JobObjectLimitProcessTime = 0x0000_0002;
    public const uint JobObjectLimitActiveProcess = 0x0000_0008;
    public const uint JobObjectLimitProcessMemory = 0x0000_0100;
    public const uint JobObjectLimitDieOnUnhandledException = 0x0000_0400;
    public const uint JobObjectLimitKillOnJobClose = 0x0000_2000;

    public const uint JobObjectCpuRateControlEnable = 0x1;
    public const uint JobObjectCpuRateControlHardCap = 0x4;

    /// <summary>Every JOB_OBJECT_UILIMIT_* flag (handles, clipboard, system parameters, display, atoms, desktop, exit).</summary>
    public const uint JobObjectUiLimitAll = 0xFF;

    public const uint CreateSuspended = 0x0000_0004;
    public const uint CreateUnicodeEnvironment = 0x0000_0400;
    public const uint ExtendedStartupInfoPresent = 0x0008_0000;
    /// <summary>
    /// No console. A console client spawns conhost.exe, which the one-process job limit and the
    /// child-process policy both refuse (the worker then dies with STATUS_DLL_INIT_FAILED).
    /// </summary>
    public const uint DetachedProcess = 0x0000_0008;
    public const uint BelowNormalPriorityClass = 0x0000_4000;

    public const int StartfUseStdHandles = 0x0000_0100;

    public static readonly nint ProcThreadAttributeHandleList = 0x0002_0002;
    public static readonly nint ProcThreadAttributeMitigationPolicy = 0x0002_0007;
    public static readonly nint ProcThreadAttributeSecurityCapabilities = 0x0002_0009;
    public static readonly nint ProcThreadAttributeChildProcessPolicy = 0x0002_000E;

    /// <summary>PROCESS_CREATION_CHILD_PROCESS_RESTRICTED.</summary>
    public const uint ChildProcessRestricted = 0x1;

    /// <summary>
    /// Mitigations safe for a console .NET process: heap terminate on corruption, no legacy
    /// extension points (AppInit DLLs etc.), no fonts outside the system directory, no images from
    /// remote shares, no images with a low mandatory label.
    /// </summary>
    public const ulong WorkerMitigations =
        (1UL << 12)   // HEAP_TERMINATE_ALWAYS_ON
        | (1UL << 32) // EXTENSION_POINT_DISABLE_ALWAYS_ON
        | (1UL << 48) // FONT_DISABLE_ALWAYS_ON
        | (1UL << 52) // IMAGE_LOAD_NO_REMOTE_ALWAYS_ON
        | (1UL << 56); // IMAGE_LOAD_NO_LOW_LABEL_ALWAYS_ON

    public const uint WaitObject0 = 0;
    public const int HResultAlreadyExists = unchecked((int)0x800700B7);

    /// <summary>READ_CONTROL | WRITE_DAC | WINSTA_CREATEDESKTOP.</summary>
    public const uint WindowStationGrantAndCreate = 0x0002_0000 | 0x0004_0000 | 0x8;

    /// <summary>
    /// Window station rights Windows itself grants ALL APPLICATION PACKAGES on WinSta0
    /// (READ_CONTROL, enumerate, read attributes/clipboard, global atoms, read screen); without
    /// at least these, user32 initialisation in an AppContainer fails with 0xC0000142.
    /// </summary>
    public const uint WindowStationAppContainerAccess = 0x0002_0327;

    public const uint GenericAll = 0x1000_0000;
    public const uint SddlRevision1 = 1;
    public const int UoiName = 2;
    public const int SeWindowObject = 7;
    public const uint DaclSecurityInformation = 0x4;

    [LibraryImport("kernel32.dll", EntryPoint = "CreateJobObjectW", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
    public static partial SafeJobHandle CreateJobObject(nint jobAttributes, string? name);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static unsafe partial bool SetInformationJobObject(SafeJobHandle job, int infoClass, void* info, uint length);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static unsafe partial bool QueryInformationJobObject(SafeJobHandle job, int infoClass, void* info, uint length, out uint returned);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static partial bool AssignProcessToJobObject(SafeJobHandle job, SafeProcessHandle process);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static partial bool TerminateJobObject(SafeJobHandle job, uint exitCode);

    [LibraryImport("kernel32.dll", EntryPoint = "CreateProcessW", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static unsafe partial bool CreateProcess(
        string? applicationName,
        char* commandLine,
        nint processAttributes,
        nint threadAttributes,
        [MarshalAs(UnmanagedType.Bool)] bool inheritHandles,
        uint creationFlags,
        char* environment,
        string? currentDirectory,
        StartupInfoExW* startupInfo,
        ProcessInformation* processInformation);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static partial bool InitializeProcThreadAttributeList(nint attributeList, int attributeCount, int flags, ref nint size);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static unsafe partial bool UpdateProcThreadAttribute(
        nint attributeList, uint flags, nint attribute, void* value, nint size, nint previousValue, nint returnSize);

    [LibraryImport("kernel32.dll")]
    public static partial void DeleteProcThreadAttributeList(nint attributeList);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    public static partial uint ResumeThread(nint thread);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static partial bool GetExitCodeProcess(SafeProcessHandle process, out uint exitCode);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static partial bool TerminateProcess(SafeProcessHandle process, uint exitCode);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static partial bool CloseHandle(nint handle);

    [LibraryImport("userenv.dll", StringMarshalling = StringMarshalling.Utf16)]
    public static partial int CreateAppContainerProfile(
        string appContainerName, string displayName, string description, nint capabilities, uint capabilityCount, out nint sid);

    [LibraryImport("userenv.dll", StringMarshalling = StringMarshalling.Utf16)]
    public static partial int DeriveAppContainerSidFromAppContainerName(string appContainerName, out nint sid);

    [LibraryImport("advapi32.dll")]
    public static partial nint FreeSid(nint sid);

    [LibraryImport("advapi32.dll", EntryPoint = "ConvertStringSecurityDescriptorToSecurityDescriptorW", SetLastError = true,
        StringMarshalling = StringMarshalling.Utf16)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static partial bool ConvertStringSecurityDescriptor(string sddl, uint revision, out nint securityDescriptor, nint size);

    [LibraryImport("kernel32.dll")]
    public static partial nint LocalFree(nint memory);

    [LibraryImport("user32.dll", SetLastError = true)]
    public static partial nint GetProcessWindowStation();

    [LibraryImport("user32.dll", EntryPoint = "OpenWindowStationW", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
    public static partial nint OpenWindowStation(string name, [MarshalAs(UnmanagedType.Bool)] bool inherit, uint desiredAccess);

    [LibraryImport("user32.dll", EntryPoint = "GetUserObjectInformationW", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static unsafe partial bool GetUserObjectInformation(nint userObject, int index, void* info, uint length, out uint needed);

    [LibraryImport("advapi32.dll")]
    public static partial uint GetSecurityInfo(nint handle, int objectType, uint securityInfo, nint owner, nint group,
        out nint dacl, nint sacl, out nint securityDescriptor);

    [LibraryImport("advapi32.dll")]
    public static partial uint SetSecurityInfo(nint handle, int objectType, uint securityInfo, nint owner, nint group,
        nint dacl, nint sacl);

    [LibraryImport("advapi32.dll")]
    public static partial uint GetSecurityDescriptorLength(nint securityDescriptor);

    [LibraryImport("user32.dll", EntryPoint = "CreateDesktopW", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
    public static unsafe partial nint CreateDesktop(string name, nint device, nint deviceMode, uint flags, uint desiredAccess,
        SecurityAttributes* attributes);

    [LibraryImport("user32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static partial bool CloseDesktop(nint desktop);

    [LibraryImport("user32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static partial bool CloseWindowStation(nint station);
}
