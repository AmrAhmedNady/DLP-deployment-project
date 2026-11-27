// dlpctl / Program.cs
// Purpose: local administrator diagnostics tool (IMPL-DLP-01 2.1.1). Connects to the service's
// admin pipe: status (A3), rescan (A5) and file (cache lookup for one file). Commands planned for later steps: versions, poll,
// test-toast, policies, diag, export-logs. There is no remote equivalent (REV7.2 6.5.4).
// Security: must run from an elevated prompt (the pipe DACL admits only Administrators and
// SYSTEM); the client requests Identification-level impersonation only, so the service can
// identify but never act as the caller; responses are size-bounded.

using System.Globalization;
using System.IO.Pipes;
using System.Security.Principal;
using Dlp.Contracts;
using Dlp.Contracts.Admin;

return await DlpCtl.RunAsync(args).ConfigureAwait(false);

/// <summary>Command dispatcher.</summary>
internal static class DlpCtl
{
    private static readonly TimeSpan ConnectTimeout = TimeSpan.FromSeconds(5);

    /// <summary>Parses the command line and runs the command.</summary>
    /// <param name="args">Command-line arguments.</param>
    /// <returns>Process exit code (0 success, 1 failure, 2 usage error).</returns>
    public static async Task<int> RunAsync(string[] args)
    {
        string command = args.Length > 0 ? args[0].ToLowerInvariant() : "help";
        switch (command)
        {
            case "status":
                return await StatusAsync().ConfigureAwait(false);
            case "rescan":
                return await RescanAsync().ConfigureAwait(false);
            case "file" when args.Length == 2:
                return await FileAsync(Path.GetFullPath(args[1])).ConfigureAwait(false);
            case "file":
                Console.Error.WriteLine("Usage: dlpctl file <path>");
                return 2;
            case "help" or "-h" or "--help" or "/?":
                PrintUsage();
                return 0;
            default:
                Console.Error.WriteLine($"Unknown command '{command}'.");
                PrintUsage();
                return 2;
        }
    }

    /// <summary>Requests and prints the service status.</summary>
    /// <returns>Exit code.</returns>
    private static async Task<int> StatusAsync()
    {
        try
        {
            AdminResponse response = await SendAsync(new AdminRequest { Status = new StatusRequest() }).ConfigureAwait(false);
            if (response.BodyCase == AdminResponse.BodyOneofCase.Error)
            {
                Console.Error.WriteLine($"Service error: {response.Error.Code} {response.Error.Message}");
                return 1;
            }

            StatusResponse s = response.Status;
            var culture = CultureInfo.InvariantCulture;
            Console.WriteLine(string.Create(culture, $"agent version : {s.AgentVersion}"));
            Console.WriteLine(string.Create(culture, $"service start : {s.ServiceStarted}"));
            Console.WriteLine(string.Create(culture, $"trust         : v{s.TrustVersion} ({s.TrustSource}), expires {s.TrustExpires}{(s.TrustExpired ? " [EXPIRED]" : string.Empty)}"));
            Console.WriteLine(s.PolicyVersion > 0
                ? string.Create(culture, $"policy        : v{s.PolicyVersion}, mode {s.PolicyMode}, signed by {s.PolicySignedBy}")
                : "policy        : none");
            Console.WriteLine(string.Create(culture, $"label cache   : {s.CacheFiles} files, outbox {s.CacheOutbox}"));
            Console.WriteLine(string.Create(culture, $"scanner       : {s.ScanQueueDepth} queued, {s.ScanScanned} scanned, {s.ScanCached} cached, {s.ScanWorkerFailures} worker failures"));
            Console.WriteLine(string.Create(culture, $"initial scan  : {(s.InitialScanActive.Length > 0 ? "walking " + s.InitialScanActive : "idle")}, {s.InitialScanPending} pending, {s.InitialScanQueued} files queued"));
            Console.WriteLine($"monitoring    : journal [{string.Join(", ", s.JournalVolumes)}], removable [{string.Join(", ", s.RemovableVolumes)}]");
            foreach (string warning in s.Warnings)
            {
                Console.WriteLine($"warning       : {warning}");
            }

            return 0;
        }
        catch (Exception ex) when (ex is TimeoutException or UnauthorizedAccessException or IOException)
        {
            return ReportPipeError(ex);
        }
    }

    /// <summary>Asks the service to walk every fixed volume again.</summary>
    /// <returns>Exit code.</returns>
    private static async Task<int> RescanAsync()
    {
        try
        {
            AdminResponse response = await SendAsync(new AdminRequest { Rescan = new RescanRequest() }).ConfigureAwait(false);
            if (response.BodyCase != AdminResponse.BodyOneofCase.Rescan)
            {
                Console.Error.WriteLine(response.BodyCase == AdminResponse.BodyOneofCase.Error
                    ? $"Service error: {response.Error.Code} {response.Error.Message}"
                    : "Unexpected response.");
                return 1;
            }

            Console.WriteLine($"rescan queued : {string.Join(", ", response.Rescan.Roots)}");
            return 0;
        }
        catch (Exception ex) when (ex is TimeoutException or UnauthorizedAccessException or IOException)
        {
            return ReportPipeError(ex);
        }
    }

    /// <summary>Shows what the label cache holds for one file.</summary>
    /// <param name="path">Absolute path.</param>
    /// <returns>Exit code.</returns>
    private static async Task<int> FileAsync(string path)
    {
        try
        {
            AdminResponse response = await SendAsync(new AdminRequest { File = new FileRequest { Path = path } }).ConfigureAwait(false);
            if (response.BodyCase != AdminResponse.BodyOneofCase.File)
            {
                Console.Error.WriteLine(response.BodyCase == AdminResponse.BodyOneofCase.Error
                    ? $"Service error: {response.Error.Code} {response.Error.Message}"
                    : "Unexpected response.");
                return 1;
            }

            FileResponse f = response.File;
            Console.WriteLine($"file          : {path}");
            Console.WriteLine($"open          : {f.OpenStatus}");
            Console.WriteLine($"cache entry   : {f.Entry}");
            if (f.Entry != "none")
            {
                Console.WriteLine($"label         : {f.Label}");
                Console.WriteLine($"state         : {f.State}");
                Console.WriteLine($"type          : {f.FileType}");
            }

            return 0;
        }
        catch (Exception ex) when (ex is TimeoutException or UnauthorizedAccessException or IOException)
        {
            return ReportPipeError(ex);
        }
    }

    /// <summary>Prints a pipe failure.</summary>
    /// <param name="ex">Exception.</param>
    /// <returns>Exit code 1.</returns>
    private static int ReportPipeError(Exception ex)
    {
        switch (ex)
        {
            case TimeoutException:
                Console.Error.WriteLine("Service not reachable (is DlpService running?).");
                break;
            case UnauthorizedAccessException:
                Console.Error.WriteLine("Access denied: run dlpctl from an elevated administrator prompt.");
                break;
            default:
                Console.Error.WriteLine($"Pipe error: {ex.Message}");
                break;
        }

        return 1;
    }

    /// <summary>Sends one request over the admin pipe and returns the response.</summary>
    /// <param name="request">Request message.</param>
    /// <returns>Response message.</returns>
    private static async Task<AdminResponse> SendAsync(AdminRequest request)
    {
        using var cts = new CancellationTokenSource(ConnectTimeout * 2);
        await using var pipe = new NamedPipeClientStream(".", PipeNames.Admin, PipeDirection.InOut,
            PipeOptions.Asynchronous, TokenImpersonationLevel.Identification);
        await pipe.ConnectAsync(ConnectTimeout, cts.Token).ConfigureAwait(false);
        pipe.ReadMode = PipeTransmissionMode.Message;

        await PipeMessageIO.WriteAsync(pipe, request, cts.Token).ConfigureAwait(false);
        return await PipeMessageIO.ReadAsync(pipe, AdminResponse.Parser, PipeMessageIO.DefaultMaxMessageBytes, cts.Token)
                   .ConfigureAwait(false)
               ?? throw new IOException("Service closed the pipe without answering.");
    }

    /// <summary>Prints command help.</summary>
    private static void PrintUsage()
    {
        Console.WriteLine("dlpctl - local DLP agent diagnostics (run elevated)");
        Console.WriteLine();
        Console.WriteLine("  dlpctl status    trust and policy versions, cache, scanner and monitoring state, warnings");
        Console.WriteLine("  dlpctl rescan    walk every fixed volume again (already scanned files come from the cache)");
        Console.WriteLine("  dlpctl file <path>  cached label of one file and whether it matches the current version");
        Console.WriteLine();
        Console.WriteLine("Planned: versions, poll, test-toast, policies, diag, export-logs.");
    }
}
