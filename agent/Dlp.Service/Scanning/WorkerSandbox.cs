// Dlp.Service / Scanning/WorkerSandbox.cs
// Purpose: runs one Dlp.Worker process per file inside the sandbox required by IMPL-DLP-01 2.1.1
// (build step A4): a Job object (process memory 256 MB, one active process, CPU hard cap of one
// core, CPU time 60 s, UI restrictions, kill on close, die on unhandled exception) and an
// AppContainer token (docs/architecture-validation.md item 7: no network capability, no access to
// user profiles or %ProgramData%\Dlp, low integrity). The process is created suspended, assigned to
// the job, then resumed, so no worker code runs outside the job. A wall-clock timer kills the job.
// Security: only the two pipe handles are inheritable (PROC_THREAD_ATTRIBUTE_HANDLE_LIST), child
// process creation is forbidden, image-load mitigations are on, the environment block is minimal,
// the worker runs on a private desktop (no other windows reachable), and the result frame is
// size-bounded. The caller validates the result content.

using System.ComponentModel;
using System.Globalization;
using System.IO.Pipes;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using Dlp.Contracts;
using Dlp.Contracts.Worker;
using Dlp.Service.Scanning.Native;
using Microsoft.Win32.SafeHandles;

namespace Dlp.Service.Scanning;

/// <summary>How a worker run ended.</summary>
public enum WorkerOutcomeKind
{
    /// <summary>The worker returned a result frame and exited with code 0.</summary>
    Completed,

    /// <summary>Wall-clock limit reached; the job was terminated.</summary>
    Timeout,

    /// <summary>Memory limit reached.</summary>
    ResourceLimit,

    /// <summary>Crash, protocol error or launch failure (retryable).</summary>
    Failed,
}

/// <summary>Result of one worker run.</summary>
/// <param name="Kind">Outcome class.</param>
/// <param name="Result">Result frame when <see cref="WorkerOutcomeKind.Completed"/>.</param>
/// <param name="Detail">Short diagnostic (exit code or error type), never file content.</param>
public sealed record WorkerOutcome(WorkerOutcomeKind Kind, WorkerResult? Result, string Detail);

/// <summary>Writes exactly <c>WorkerJob.ContentLength</c> file bytes to the worker's stdin.</summary>
/// <param name="destination">Worker stdin.</param>
/// <param name="cancellationToken">Cancellation (fires on the per-file timeout too).</param>
/// <returns>A task completing when every byte is written.</returns>
public delegate Task WorkerContentWriter(Stream destination, CancellationToken cancellationToken);

/// <summary>Runs the parser worker on one file.</summary>
public interface IWorkerSandbox
{
    /// <summary>Runs one job, streaming the content so the service never buffers whole files.</summary>
    /// <param name="job">Job header (ContentLength set).</param>
    /// <param name="writeContent">Writes the file bytes after the header.</param>
    /// <param name="background">
    /// True for initial-scan files: the worker runs at below-normal priority so the inventory
    /// yields to the user (REV7.2 4.3 "background mode"). Not idle priority, which could starve
    /// the worker into its wall-clock timeout on a busy machine.
    /// </param>
    /// <param name="cancellationToken">Service stopping token.</param>
    /// <returns>The outcome; never throws for worker misbehaviour.</returns>
    Task<WorkerOutcome> RunAsync(WorkerJob job, WorkerContentWriter writeContent, bool background, CancellationToken cancellationToken);
}

/// <summary>Convenience overloads for in-memory content (tests and small payloads).</summary>
public static class WorkerSandboxExtensions
{
    /// <summary>Runs one job whose content is already in memory.</summary>
    /// <param name="sandbox">Sandbox.</param>
    /// <param name="job">Job header (ContentLength set).</param>
    /// <param name="content">File bytes.</param>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <returns>The outcome.</returns>
    public static Task<WorkerOutcome> RunAsync(
        this IWorkerSandbox sandbox, WorkerJob job, ReadOnlyMemory<byte> content, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(sandbox);
        return sandbox.RunAsync(job, (stream, ct) => stream.WriteAsync(content, ct).AsTask(), background: false, cancellationToken);
    }
}

/// <summary>Sandbox limits and the worker location.</summary>
public sealed class WorkerSandboxOptions
{
    /// <summary>AppContainer profile name.</summary>
    public const string AppContainerName = "Dlp.Worker";

    /// <summary>Path of Dlp.Worker.exe (framework-dependent apphost).</summary>
    public required string WorkerPath { get; init; }

    /// <summary>Per-process committed memory limit (IMPL 2.1.1: 256 MB).</summary>
    public long MemoryLimitBytes { get; init; } = 256L * 1024 * 1024;

    /// <summary>Wall-clock and CPU-time limit per file.</summary>
    public TimeSpan Timeout { get; init; } = TimeSpan.FromSeconds(60);
}

/// <summary>Job object + AppContainer worker launcher.</summary>
[SupportedOSPlatform("windows")]
public sealed class WorkerSandbox : IWorkerSandbox, IDisposable
{
    private const uint KilledExitCode = 0xDEAD;

    /// <summary>Exit status Windows uses when the job's per-process CPU-time limit ends the process (ERROR_NOT_ENOUGH_QUOTA).</summary>
    private const uint CpuTimeLimitExitCode = 0x718;

    private static readonly Lock WindowStationGate = new();
    private static readonly SecurityIdentifier AllApplicationPackages = new("S-1-15-2-1");

    private readonly WorkerSandboxOptions _options;
    private readonly nint _containerSid;
    private readonly string _environment;
    private readonly nint _desktop;
    private readonly string _desktopPath;
    private bool _disposed;

    /// <summary>Creates (or opens) the AppContainer profile and the workers' private desktop.</summary>
    /// <param name="options">Limits and worker path.</param>
    /// <exception cref="Win32Exception">If the profile or the desktop cannot be created.</exception>
    public WorkerSandbox(WorkerSandboxOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        _options = options;
        _containerSid = OpenContainerSid();
        ContainerSid = new SecurityIdentifier(_containerSid);
        _environment = BuildEnvironment(options.MemoryLimitBytes);
        try
        {
            _desktopPath = CreateWorkerDesktop(ContainerSid, out _desktop);
        }
        catch
        {
            SandboxNative.FreeSid(_containerSid);
            throw;
        }
    }

    /// <summary>SID of the worker AppContainer (the installer grants it read access to the binaries).</summary>
    public SecurityIdentifier ContainerSid { get; }

    /// <inheritdoc />
    public async Task<WorkerOutcome> RunAsync(WorkerJob job, WorkerContentWriter writeContent, bool background, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(job);
        ArgumentNullException.ThrowIfNull(writeContent);
        ObjectDisposedException.ThrowIf(_disposed, this);

        using SafeJobHandle jobHandle = CreateJob();
        using var stdin = new AnonymousPipeServerStream(PipeDirection.Out, HandleInheritability.Inheritable);
        using var stdout = new AnonymousPipeServerStream(PipeDirection.In, HandleInheritability.Inheritable);

        SafeProcessHandle process;
        try
        {
            process = Launch(jobHandle, stdin.ClientSafePipeHandle, stdout.ClientSafePipeHandle, background);
        }
        catch (Win32Exception ex)
        {
            return new WorkerOutcome(WorkerOutcomeKind.Failed, null,
                "launch:" + ex.Message + ":" + ex.NativeErrorCode.ToString(CultureInfo.InvariantCulture));
        }
        finally
        {
            stdin.DisposeLocalCopyOfClientHandle();
            stdout.DisposeLocalCopyOfClientHandle();
        }

        using (process)
        {
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            timeout.CancelAfter(_options.Timeout);
            using CancellationTokenRegistration kill = timeout.Token.Register(
                static state => SandboxNative.TerminateJobObject((SafeJobHandle)state!, KilledExitCode), jobHandle);

            WorkerResult? result = null;
            string detail = "ok";
            Task write = WriteJobAsync(stdin, job, writeContent, timeout.Token);
            try
            {
                result = await WorkerFraming.ReadResultAsync(stdout, timeout.Token).ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is IOException or InvalidDataException or OperationCanceledException)
            {
                detail = ex.GetType().Name;
            }

            try
            {
                // A worker that stops reading early (bad job, crash) breaks the pipe; that is
                // already reflected in the exit code.
                await write.ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is IOException or OperationCanceledException)
            {
                detail = result is null ? detail : ex.GetType().Name;
            }

            await WaitForExitAsync(process, _options.Timeout + TimeSpan.FromSeconds(30)).ConfigureAwait(false);
            if (cancellationToken.IsCancellationRequested)
            {
                throw new OperationCanceledException(cancellationToken);
            }

            uint exitCode = SandboxNative.GetExitCodeProcess(process, out uint code) ? code : uint.MaxValue;
            return Classify(exitCode, result, detail, PeakMemory(jobHandle), timeout.IsCancellationRequested);
        }
    }

    /// <inheritdoc />
    public void Dispose()
    {
        if (!_disposed)
        {
            SandboxNative.CloseDesktop(_desktop);
            SandboxNative.FreeSid(_containerSid);
            _disposed = true;
        }
    }

    /// <summary>Maps exit code, result and accounting to an outcome.</summary>
    /// <param name="exitCode">Process exit code.</param>
    /// <param name="result">Result frame, if one was read.</param>
    /// <param name="detail">I/O detail.</param>
    /// <param name="peakMemory">Peak committed memory of the process.</param>
    /// <param name="timedOut">True when the wall-clock timer fired.</param>
    /// <returns>Outcome.</returns>
    private WorkerOutcome Classify(uint exitCode, WorkerResult? result, string detail, ulong peakMemory, bool timedOut)
    {
        string exit = "exit:0x" + exitCode.ToString("X", CultureInfo.InvariantCulture);
        if ((timedOut && exitCode == KilledExitCode) || exitCode == CpuTimeLimitExitCode)
        {
            return new WorkerOutcome(WorkerOutcomeKind.Timeout, null, exit);
        }

        if (exitCode == WorkerFraming.ExitOk && result is not null)
        {
            return new WorkerOutcome(WorkerOutcomeKind.Completed, result, exit);
        }

        // Exit 3 is the worker's own OutOfMemoryException handler; a commit failure outside the GC
        // (or the job killing the process) shows up as a peak at the limit.
        if (exitCode == WorkerFraming.ExitResourceLimit || peakMemory >= (ulong)(_options.MemoryLimitBytes * 95 / 100))
        {
            return new WorkerOutcome(WorkerOutcomeKind.ResourceLimit, null, exit);
        }

        return new WorkerOutcome(WorkerOutcomeKind.Failed, null, exit + " " + detail);
    }

    /// <summary>Writes the job and closes stdin so the worker sees end of input.</summary>
    /// <param name="stdin">Pipe to the worker.</param>
    /// <param name="job">Header.</param>
    /// <param name="writeContent">Streams the bytes.</param>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <returns>A task.</returns>
    private static async Task WriteJobAsync(Stream stdin, WorkerJob job, WorkerContentWriter writeContent, CancellationToken cancellationToken)
    {
        try
        {
            await WorkerFraming.WriteJobHeaderAsync(stdin, job, cancellationToken).ConfigureAwait(false);
            await writeContent(stdin, cancellationToken).ConfigureAwait(false);
            await stdin.FlushAsync(cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            await stdin.DisposeAsync().ConfigureAwait(false);
        }
    }

    /// <summary>Creates a job object with every limit applied.</summary>
    /// <returns>Job handle.</returns>
    private unsafe SafeJobHandle CreateJob()
    {
        SafeJobHandle job = SandboxNative.CreateJobObject(0, null);
        if (job.IsInvalid)
        {
            throw new Win32Exception(Marshal.GetLastPInvokeError());
        }

        try
        {
            var limits = new JobObjectExtendedLimitInformation();
            limits.BasicLimitInformation.LimitFlags = SandboxNative.JobObjectLimitProcessMemory
                | SandboxNative.JobObjectLimitActiveProcess
                | SandboxNative.JobObjectLimitKillOnJobClose
                | SandboxNative.JobObjectLimitDieOnUnhandledException
                | SandboxNative.JobObjectLimitProcessTime;
            limits.BasicLimitInformation.ActiveProcessLimit = 1;
            limits.BasicLimitInformation.PerProcessUserTimeLimit = _options.Timeout.Ticks;
            limits.ProcessMemoryLimit = (nuint)_options.MemoryLimitBytes;
            Check(SandboxNative.SetInformationJobObject(job, SandboxNative.JobObjectExtendedLimitInformationClass,
                &limits, (uint)sizeof(JobObjectExtendedLimitInformation)));

            var cpu = new JobObjectCpuRateControlInformation
            {
                ControlFlags = SandboxNative.JobObjectCpuRateControlEnable | SandboxNative.JobObjectCpuRateControlHardCap,
                CpuRate = (uint)Math.Clamp(10_000 / Environment.ProcessorCount, 1, 10_000),
            };
            Check(SandboxNative.SetInformationJobObject(job, SandboxNative.JobObjectCpuRateControlInformationClass,
                &cpu, (uint)sizeof(JobObjectCpuRateControlInformation)));

            var ui = new JobObjectBasicUiRestrictions { UiRestrictionsClass = SandboxNative.JobObjectUiLimitAll };
            Check(SandboxNative.SetInformationJobObject(job, SandboxNative.JobObjectBasicUiRestrictionsClass,
                &ui, (uint)sizeof(JobObjectBasicUiRestrictions)));
            return job;
        }
        catch
        {
            job.Dispose();
            throw;
        }
    }

    /// <summary>Creates the worker suspended in the AppContainer, assigns it to the job and resumes it.</summary>
    /// <param name="job">Job.</param>
    /// <param name="childStdin">Read end of the stdin pipe.</param>
    /// <param name="childStdout">Write end of the stdout pipe.</param>
    /// <param name="background">Below-normal priority class.</param>
    /// <returns>Process handle.</returns>
    private unsafe SafeProcessHandle Launch(SafeJobHandle job, SafePipeHandle childStdin, SafePipeHandle childStdout, bool background)
    {
        nint size = 0;
        SandboxNative.InitializeProcThreadAttributeList(0, 4, 0, ref size);
        nint attributes = Marshal.AllocHGlobal(size);
        bool initialised = false;
        bool refStdin = false;
        bool refStdout = false;
        try
        {
            childStdin.DangerousAddRef(ref refStdin);
            childStdout.DangerousAddRef(ref refStdout);
            Check(SandboxNative.InitializeProcThreadAttributeList(attributes, 4, 0, ref size));
            initialised = true;

            nint* handles = stackalloc nint[2];
            handles[0] = childStdin.DangerousGetHandle();
            handles[1] = childStdout.DangerousGetHandle();
            var capabilities = new SecurityCapabilities { AppContainerSid = _containerSid };
            uint childPolicy = SandboxNative.ChildProcessRestricted;
            ulong mitigations = SandboxNative.WorkerMitigations;

            Check(SandboxNative.UpdateProcThreadAttribute(attributes, 0, SandboxNative.ProcThreadAttributeHandleList,
                handles, 2 * sizeof(nint), 0, 0));
            Check(SandboxNative.UpdateProcThreadAttribute(attributes, 0, SandboxNative.ProcThreadAttributeSecurityCapabilities,
                &capabilities, sizeof(SecurityCapabilities), 0, 0));
            Check(SandboxNative.UpdateProcThreadAttribute(attributes, 0, SandboxNative.ProcThreadAttributeChildProcessPolicy,
                &childPolicy, sizeof(uint), 0, 0));
            Check(SandboxNative.UpdateProcThreadAttribute(attributes, 0, SandboxNative.ProcThreadAttributeMitigationPolicy,
                &mitigations, sizeof(ulong), 0, 0));

            var startup = new StartupInfoExW
            {
                StartupInfo = new StartupInfoW
                {
                    Cb = sizeof(StartupInfoExW),
                    Flags = SandboxNative.StartfUseStdHandles,
                    StdInput = handles[0],
                    StdOutput = handles[1],
                },
                AttributeList = attributes,
            };

            // CreateProcessW may write into lpCommandLine, so it gets its own mutable buffer; the
            // explicit application name stops any search-path interpretation of the command line.
            char[] commandLine = ("\"" + _options.WorkerPath + "\"\0").ToCharArray();
            var info = new ProcessInformation();
            fixed (char* cmd = commandLine)
            fixed (char* env = _environment)
            fixed (char* desktop = _desktopPath + "\0")
            {
                startup.StartupInfo.Desktop = (nint)desktop;
                Check(SandboxNative.CreateProcess(_options.WorkerPath, cmd, 0, 0, inheritHandles: true,
                    SandboxNative.CreateSuspended | SandboxNative.DetachedProcess | SandboxNative.ExtendedStartupInfoPresent
                        | SandboxNative.CreateUnicodeEnvironment | (background ? SandboxNative.BelowNormalPriorityClass : 0),
                    env, Path.GetDirectoryName(_options.WorkerPath), &startup, &info));
            }

            var process = new SafeProcessHandle(info.Process, ownsHandle: true);
            try
            {
                if (!SandboxNative.AssignProcessToJobObject(job, process))
                {
                    int error = Marshal.GetLastPInvokeError();
                    SandboxNative.TerminateProcess(process, KilledExitCode);
                    throw new Win32Exception(error);
                }

                if (SandboxNative.ResumeThread(info.Thread) == uint.MaxValue)
                {
                    throw new Win32Exception(Marshal.GetLastPInvokeError());
                }

                return process;
            }
            catch
            {
                process.Dispose();
                throw;
            }
            finally
            {
                SandboxNative.CloseHandle(info.Thread);
            }
        }
        finally
        {
            if (initialised)
            {
                SandboxNative.DeleteProcThreadAttributeList(attributes);
            }

            Marshal.FreeHGlobal(attributes);
            if (refStdin)
            {
                childStdin.DangerousRelease();
            }

            if (refStdout)
            {
                childStdout.DangerousRelease();
            }
        }
    }

    /// <summary>
    /// Waits for the process to exit. The wall-clock timer kills the job, so the wait normally ends
    /// within the timeout; the extra bound protects the scheduler if termination itself fails.
    /// </summary>
    /// <param name="process">Process handle.</param>
    /// <param name="bound">Maximum wait.</param>
    /// <returns>A task.</returns>
    private static async Task WaitForExitAsync(SafeProcessHandle process, TimeSpan bound)
    {
        using var handle = new ProcessWaitHandle(process);
        var exited = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        RegisteredWaitHandle registration = ThreadPool.RegisterWaitForSingleObject(
            handle, static (state, _) => ((TaskCompletionSource)state!).TrySetResult(), exited, Timeout.Infinite, executeOnlyOnce: true);
        try
        {
            await Task.WhenAny(exited.Task, Task.Delay(bound)).ConfigureAwait(false);
        }
        finally
        {
            registration.Unregister(null);
        }
    }

    /// <summary>Returns the peak committed memory of the job's process.</summary>
    /// <param name="job">Job.</param>
    /// <returns>Bytes, or 0 if unavailable.</returns>
    private static unsafe ulong PeakMemory(SafeJobHandle job)
    {
        var info = new JobObjectExtendedLimitInformation();
        return SandboxNative.QueryInformationJobObject(job, SandboxNative.JobObjectExtendedLimitInformationClass,
            &info, (uint)sizeof(JobObjectExtendedLimitInformation), out _)
            ? info.PeakProcessMemoryUsed
            : 0;
    }

    /// <summary>Creates the AppContainer profile, or derives its SID when it already exists.</summary>
    /// <returns>SID pointer owned by this instance (freed with FreeSid).</returns>
    private static nint OpenContainerSid()
    {
        int hr = SandboxNative.CreateAppContainerProfile(WorkerSandboxOptions.AppContainerName, "DLP parser worker",
            "Sandbox for the DLP document parser", 0, 0, out nint sid);
        if (hr == SandboxNative.HResultAlreadyExists)
        {
            hr = SandboxNative.DeriveAppContainerSidFromAppContainerName(WorkerSandboxOptions.AppContainerName, out sid);
        }

        return hr >= 0 ? sid : throw new Win32Exception(hr);
    }

    /// <summary>
    /// Creates a private desktop for the workers on this process's window station. A worker
    /// otherwise lands on the service's session-0 desktop, which an AppContainer token cannot
    /// open, and user32 initialisation fails (STATUS_DLL_INIT_FAILED, 0xC0000142). The private
    /// desktop also keeps a compromised worker away from every other window. Desktop access: the
    /// creating account (SYSTEM in production) full control, the AppContainer read/write/execute,
    /// labelled Low integrity so the worker can use it. Named window stations cannot be created
    /// outside SYSTEM, so the station is shared and only gets the read access Windows itself
    /// grants AppContainers on WinSta0 (see <see cref="GrantStationAccess"/>).
    /// </summary>
    /// <param name="container">AppContainer SID.</param>
    /// <param name="desktop">Desktop handle (kept open for the sandbox's lifetime).</param>
    /// <returns>"station\desktop" for STARTUPINFO.lpDesktop.</returns>
    private static unsafe string CreateWorkerDesktop(SecurityIdentifier container, out nint desktop)
    {
        string stationName = ObjectName(SandboxNative.GetProcessWindowStation());
        nint station = SandboxNative.OpenWindowStation(stationName, inherit: false, SandboxNative.WindowStationGrantAndCreate);
        Check(station != 0, "OpenWindowStation");
        try
        {
            lock (WindowStationGate)
            {
                GrantStationAccess(station, container);
            }

            using WindowsIdentity self = WindowsIdentity.GetCurrent();
            string sddl = $"D:P(A;;GA;;;{self.User!.Value})(A;;GRGWGX;;;{container.Value})S:(ML;;NW;;;LW)";
            string desktopName = "DlpWorker-" + Convert.ToHexString(System.Security.Cryptography.RandomNumberGenerator.GetBytes(8));
            Check(SandboxNative.ConvertStringSecurityDescriptor(sddl, SandboxNative.SddlRevision1, out nint descriptor, 0));
            try
            {
                // CreateDesktop always creates on the calling process's window station.
                var attributes = new SecurityAttributes { Length = sizeof(SecurityAttributes), SecurityDescriptor = descriptor };
                desktop = SandboxNative.CreateDesktop(desktopName, 0, 0, 0, SandboxNative.GenericAll, &attributes);
                Check(desktop != 0, "CreateDesktop");
            }
            finally
            {
                SandboxNative.LocalFree(descriptor);
            }

            return stationName + "\\" + desktopName;
        }
        finally
        {
            SandboxNative.CloseWindowStation(station);
        }
    }

    /// <summary>
    /// Adds an allow ACE for the AppContainer to the window station unless it or ALL APPLICATION
    /// PACKAGES (as on WinSta0) is already granted
    /// <see cref="SandboxNative.WindowStationAppContainerAccess"/>. The ACE lives as long as the
    /// window station (until reboot) and admits only this AppContainer.
    /// </summary>
    /// <param name="station">Station opened with READ_CONTROL and WRITE_DAC.</param>
    /// <param name="container">AppContainer SID.</param>
    private static unsafe void GrantStationAccess(nint station, SecurityIdentifier container)
    {
        const int access = unchecked((int)SandboxNative.WindowStationAppContainerAccess);
        CheckStatus(SandboxNative.GetSecurityInfo(station, SandboxNative.SeWindowObject, SandboxNative.DaclSecurityInformation,
            0, 0, out _, 0, out nint descriptor), "GetSecurityInfo");
        RawAcl acl;
        try
        {
            byte[] bytes = new byte[SandboxNative.GetSecurityDescriptorLength(descriptor)];
            Marshal.Copy(descriptor, bytes, 0, bytes.Length);
            acl = new RawSecurityDescriptor(bytes, 0).DiscretionaryAcl ?? new RawAcl(RawAcl.AclRevision, 1);
        }
        finally
        {
            SandboxNative.LocalFree(descriptor);
        }

        foreach (GenericAce ace in acl)
        {
            if (ace is CommonAce { AceQualifier: AceQualifier.AccessAllowed, IsInherited: false } allow
                && (allow.AceFlags & AceFlags.InheritOnly) == 0
                && (allow.SecurityIdentifier == container || allow.SecurityIdentifier == AllApplicationPackages)
                && (allow.AccessMask & access) == access)
            {
                return;
            }
        }

        acl.InsertAce(acl.Count, new CommonAce(AceFlags.None, AceQualifier.AccessAllowed, access, container, false, null));
        byte[] binary = new byte[acl.BinaryLength];
        acl.GetBinaryForm(binary, 0);
        fixed (byte* newAcl = binary)
        {
            CheckStatus(SandboxNative.SetSecurityInfo(station, SandboxNative.SeWindowObject, SandboxNative.DaclSecurityInformation,
                0, 0, (nint)newAcl, 0), "SetSecurityInfo");
        }
    }

    /// <summary>Name of a window station or desktop.</summary>
    /// <param name="userObject">Handle.</param>
    /// <returns>Object name.</returns>
    private static unsafe string ObjectName(nint userObject)
    {
        char* buffer = stackalloc char[256];
        Check(SandboxNative.GetUserObjectInformation(userObject, SandboxNative.UoiName, buffer, 256 * sizeof(char), out _));
        return new string(buffer);
    }

    /// <summary>Throws when a Win32 call that returns its error code failed.</summary>
    /// <param name="status">Returned error code.</param>
    /// <param name="call">Call name.</param>
    private static void CheckStatus(uint status, string call)
    {
        if (status != 0)
        {
            int error = (int)status;
            throw new Win32Exception(error, string.Create(CultureInfo.InvariantCulture,
                $"{call} failed: {new Win32Exception(error).Message} ({error})"));
        }
    }

    /// <summary>
    /// Builds the worker environment block: only what the .NET host needs, plus a GC heap limit
    /// below the job limit so allocation failures surface as OutOfMemoryException. Variables are
    /// sorted case-insensitively, as CreateProcess requires of a caller-supplied block.
    /// </summary>
    /// <param name="memoryLimit">Job memory limit.</param>
    /// <returns>Double-NUL-terminated block.</returns>
    internal static string BuildEnvironment(long memoryLimit)
    {
        string dotnetRoot = Path.GetFullPath(Path.Combine(RuntimeEnvironment.GetRuntimeDirectory(), "..", "..", ".."));
        long heapLimit = memoryLimit * 3 / 4;
        string temp = Path.GetTempPath().TrimEnd(Path.DirectorySeparatorChar);

        // CreateProcess redirects LOCALAPPDATA, TEMP and TMP to the container's private folder and
        // fails with ERROR_ENVVAR_NOT_FOUND when the block lacks them.
        var variables = new SortedDictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            ["LOCALAPPDATA"] = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            ["TEMP"] = temp,
            ["TMP"] = temp,
            ["SystemRoot"] = Environment.GetFolderPath(Environment.SpecialFolder.Windows),
            ["DOTNET_ROOT"] = dotnetRoot,
            ["DOTNET_EnableDiagnostics"] = "0",
            ["DOTNET_gcServer"] = "0",
            ["DOTNET_GCHeapHardLimit"] = "0x" + heapLimit.ToString("X", CultureInfo.InvariantCulture),
        };

        var block = new StringBuilder();
        foreach ((string name, string value) in variables)
        {
            block.Append(name).Append('=').Append(value).Append('\0');
        }

        block.Append('\0');
        return block.ToString();
    }

    /// <summary>Throws the last Win32 error, tagged with the failing call, when <paramref name="ok"/> is false.</summary>
    /// <param name="ok">API result.</param>
    /// <param name="call">Call expression (filled in by the compiler).</param>
    private static void Check(bool ok, [CallerArgumentExpression(nameof(ok))] string call = "")
    {
        if (!ok)
        {
            int error = Marshal.GetLastPInvokeError();
            int end = call.IndexOf('(', StringComparison.Ordinal);
            string name = end > 0 ? call[..end] : call;
            throw new Win32Exception(error, string.Create(CultureInfo.InvariantCulture,
                $"{name} failed: {new Win32Exception(error).Message} ({error})"));
        }
    }

    /// <summary>Wait handle over a process handle (not owned).</summary>
    private sealed class ProcessWaitHandle : WaitHandle
    {
        public ProcessWaitHandle(SafeProcessHandle process)
        {
            SafeWaitHandle = new SafeWaitHandle(process.DangerousGetHandle(), ownsHandle: false);
        }
    }
}
