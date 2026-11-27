// Dlp.Service / Hosting/AdminPipeServer.cs
// Purpose: local diagnostics endpoint for dlpctl (IMPL 2.1.1 "dlpctl: status, versions, ..."). A
// message-mode named pipe under ProtectedPrefix\Administrators carries AdminRequest/AdminResponse
// protobuf messages (contracts/admin_pipe.proto): read-only status (A3), rescan (A5), which
// only adds scanning work, and the read-only per-file cache lookup (FileLookup).
// Security: the pipe DACL allows SYSTEM and BUILTIN\Administrators only (a non-elevated
// administrator token has Administrators as deny-only and cannot open it) and explicitly denies
// NETWORK so the pipe is unreachable over SMB. One client at a time, requests are size-bounded and
// time-limited, and no request can change policy or trust (REV7.2 6.5.4: no relaxing commands).

using System.Globalization;
using System.IO.Pipes;
using System.Security.AccessControl;
using System.Security.Principal;
using Dlp.Contracts;
using Dlp.Contracts.Admin;
using Dlp.Service.Cache;
using Dlp.Service.Infrastructure;
using Dlp.Service.Monitoring;
using Dlp.Service.Policy;
using Dlp.Service.Scanning;
using Dlp.Service.Trust;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace Dlp.Service.Hosting;

/// <summary>Serves dlpctl requests on the admin pipe.</summary>
public sealed partial class AdminPipeServer : BackgroundService
{
    private const int MaxRequestBytes = 4096;
    private static readonly TimeSpan RequestTimeout = TimeSpan.FromSeconds(5);
    private static readonly TimeSpan MinBackoff = TimeSpan.FromSeconds(1);
    private static readonly TimeSpan MaxBackoff = TimeSpan.FromSeconds(60);

    private readonly AgentState _state;
    private readonly TrustStore _trust;
    private readonly PolicyStore _policy;
    private readonly LabelCache _cache;
    private readonly ScanScheduler _scanner;
    private readonly InitialScanner _initial;
    private readonly FileMonitor _monitor;
    private readonly RemovableMediaWatcher _removable;
    private readonly TimeProvider _time;
    private readonly ILogger<AdminPipeServer> _logger;

    /// <summary>Creates the admin pipe server.</summary>
    /// <param name="state">Readiness state.</param>
    /// <param name="trust">Trust store.</param>
    /// <param name="policy">Policy store.</param>
    /// <param name="cache">Label cache.</param>
    /// <param name="scanner">Scan scheduler (queue depth and counters).</param>
    /// <param name="initial">Initial scanner (progress, rescan).</param>
    /// <param name="monitor">Change-journal monitor.</param>
    /// <param name="removable">Removable-media watcher.</param>
    /// <param name="time">Clock.</param>
    /// <param name="logger">Logger.</param>
    public AdminPipeServer(AgentState state, TrustStore trust, PolicyStore policy, LabelCache cache,
        ScanScheduler scanner, InitialScanner initial, FileMonitor monitor, RemovableMediaWatcher removable,
        TimeProvider time, ILogger<AdminPipeServer> logger)
    {
        _state = state;
        _trust = trust;
        _policy = policy;
        _cache = cache;
        _scanner = scanner;
        _initial = initial;
        _monitor = monitor;
        _removable = removable;
        _time = time;
        _logger = logger;
    }

    /// <inheritdoc />
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        await _state.Ready.WaitAsync(stoppingToken).ConfigureAwait(false);
        TimeSpan backoff = MinBackoff;
        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                await using NamedPipeServerStream pipe = CreatePipe();
                await pipe.WaitForConnectionAsync(stoppingToken).ConfigureAwait(false);
                await HandleAsync(pipe, stoppingToken).ConfigureAwait(false);
                backoff = MinBackoff;
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                break;
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException
                                           or OperationCanceledException or Google.Protobuf.InvalidProtocolBufferException)
            {
                // A persistent failure (for example creating the ProtectedPrefix pipe without
                // administrator rights in a console run) must not flood the logs.
                LogError(_logger, ex.GetType().Name, (int)backoff.TotalSeconds);
                await Task.Delay(backoff, _time, stoppingToken).ConfigureAwait(false);
                backoff = TimeSpan.FromTicks(Math.Min(backoff.Ticks * 2, MaxBackoff.Ticks));
            }
        }
    }

    /// <summary>Creates one pipe instance with the restrictive DACL.</summary>
    /// <returns>A server stream waiting for a client.</returns>
    private static NamedPipeServerStream CreatePipe()
    {
        var security = new PipeSecurity();
        security.AddAccessRule(new PipeAccessRule(
            new SecurityIdentifier(WellKnownSidType.NetworkSid, null), PipeAccessRights.FullControl, AccessControlType.Deny));
        security.AddAccessRule(new PipeAccessRule(
            new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null), PipeAccessRights.FullControl, AccessControlType.Allow));
        security.AddAccessRule(new PipeAccessRule(
            new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null), PipeAccessRights.ReadWrite, AccessControlType.Allow));

        return NamedPipeServerStreamAcl.Create(
            PipeNames.Admin, PipeDirection.InOut, maxNumberOfServerInstances: 1, PipeTransmissionMode.Message,
            PipeOptions.Asynchronous, inBufferSize: MaxRequestBytes, outBufferSize: 64 * 1024, security);
    }

    /// <summary>Reads one request, answers it and closes the connection.</summary>
    /// <param name="pipe">Connected pipe.</param>
    /// <param name="stoppingToken">Host stopping token.</param>
    /// <returns>A task completing when the response is sent.</returns>
    private async Task HandleAsync(NamedPipeServerStream pipe, CancellationToken stoppingToken)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(stoppingToken);
        timeout.CancelAfter(RequestTimeout);

        AdminRequest? request = await PipeMessageIO.ReadAsync(pipe, AdminRequest.Parser, MaxRequestBytes, timeout.Token)
            .ConfigureAwait(false);
        if (request is null)
        {
            return;
        }

        AdminResponse response = request.BodyCase switch
        {
            AdminRequest.BodyOneofCase.Status => new AdminResponse { Status = BuildStatus() },
            AdminRequest.BodyOneofCase.Rescan => new AdminResponse { Rescan = new RescanResponse { Roots = { _initial.RequestFullRescan() } } },
            AdminRequest.BodyOneofCase.File => new AdminResponse { File = FileLookup.Describe(_cache, request.File.Path) },
            _ => new AdminResponse { Error = new ErrorResponse { Code = "unsupported", Message = "Unsupported request." } },
        };
        LogRequest(_logger, request.BodyCase.ToString());
        await PipeMessageIO.WriteAsync(pipe, response, timeout.Token).ConfigureAwait(false);
    }

    /// <summary>Builds the status snapshot shown by <c>dlpctl status</c>.</summary>
    /// <returns>Status message.</returns>
    internal StatusResponse BuildStatus()
    {
        DateTimeOffset now = _time.GetUtcNow();
        Dlp.Trust.TrustManifest manifest = _trust.Current;
        InstalledPolicy? policy = _policy.Current;

        var status = new StatusResponse
        {
            AgentVersion = typeof(AdminPipeServer).Assembly.GetName().Version?.ToString() ?? "unknown",
            TrustVersion = manifest.Version,
            TrustExpires = manifest.Expires.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", CultureInfo.InvariantCulture),
            TrustExpired = manifest.IsExpired(now),
            TrustSource = _trust.Source == TrustSource.Embedded ? "embedded" : "persisted",
            PolicyVersion = policy?.Header.Version ?? 0,
            PolicyMode = policy?.Bundle.Mode.ToString().ToLowerInvariant() ?? "none",
            PolicySignedBy = policy?.Header.SignedBy ?? string.Empty,
            CacheFiles = _cache.CountFiles(),
            CacheOutbox = _cache.CountOutbox(),
            ServiceStarted = _state.StartedAt.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", CultureInfo.InvariantCulture),
            ScanQueueDepth = _scanner.QueueDepth,
            ScanScanned = _scanner.Statistics.Scanned,
            ScanCached = _scanner.Statistics.Cached,
            ScanWorkerFailures = _scanner.Statistics.WorkerFailures,
            InitialScanActive = _initial.ActiveRoot ?? string.Empty,
            InitialScanPending = _initial.PendingRoots,
            InitialScanQueued = _initial.Enumerated,
            JournalVolumes = { _monitor.MonitoredRoots },
            RemovableVolumes = { _removable.WatchedRoots },
        };

        if (status.TrustExpired)
        {
            status.Warnings.Add("Trusted manifest expired: new bundles are frozen until a newer manifest is accepted.");
        }

        if (policy is null)
        {
            status.Warnings.Add(_policy.CommittedVersion > 0
                ? "Installed policy failed verification; built-in Monitor baseline applies."
                : "No policy bundle installed; built-in Monitor baseline applies.");
        }
        else if (_policy.SignerNotInCurrentManifest)
        {
            status.Warnings.Add(string.Create(CultureInfo.InvariantCulture,
                $"Policy v{policy.Header.Version} is signed by '{policy.Header.SignedBy}', which the current trust manifest no longer lists (revoked or rotated key)."));
        }

        status.Warnings.Add("Server link not implemented yet (build step A6): no enrolment, telemetry or polling.");
        return status;
    }

    [LoggerMessage(EventId = EventIds.AdminPipe, Level = LogLevel.Information, Message = "admin pipe request: {Request}")]
    private static partial void LogRequest(ILogger logger, string request);

    [LoggerMessage(EventId = EventIds.AdminPipeError, Level = LogLevel.Warning,
        Message = "admin pipe error ({ErrorType}); retrying in {RetrySeconds} s")]
    private static partial void LogError(ILogger logger, string errorType, int retrySeconds);
}
