// Dlp.Service / Program.cs
// Purpose: entry point of the DLP Windows service (runs as LocalSystem in session 0, delayed
// automatic start, recovery restarts on failure; IMPL-DLP-01 2.1.1). Wires configuration, logging
// (Event Log source "Dlp" plus rolling files) and the A3 modules: TrustStore, PolicyStore,
// LabelCache, the admin pipe, the maintenance loop and (A4) the ScanScheduler with its sandboxed
// parser worker, and (A5) the FileMonitor, InitialScanner and RemovableMediaWatcher. Later build
// steps add Dlp.Connector, OsPolicyWriter, HelperSupervisor and ServerLink here.
// Security: the service makes no network connections in A3; data paths are fixed to
// %ProgramData%\Dlp outside the Development environment.

using System.Runtime.Versioning;
using Dlp.Service.Cache;
using Dlp.Service.Hosting;
using Dlp.Service.Infrastructure;
using Dlp.Service.Monitoring;
using Dlp.Service.Policy;
using Dlp.Service.Scanning;
using Dlp.Service.Trust;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.EventLog;
using Microsoft.Extensions.Options;

[assembly: SupportedOSPlatform("windows")]

HostApplicationBuilder builder = Host.CreateApplicationBuilder(new HostApplicationBuilderSettings
{
    Args = args,
    ContentRootPath = AppContext.BaseDirectory,
});

builder.Services.AddWindowsService(options => options.ServiceName = "DlpService");
builder.Services.Configure<AgentOptions>(builder.Configuration.GetSection(AgentOptions.SectionName));

var agentOptions = new AgentOptions();
builder.Configuration.GetSection(AgentOptions.SectionName).Bind(agentOptions);
var paths = new AgentPaths(Options.Create(agentOptions), builder.Environment);

// Directories and ACLs must exist before the container constructs LabelCache and ColumnProtector.
// A failure here is fatal: the runtime records the unhandled exception in the Application log and
// service recovery restarts the process.
DataDirectoryStatus directoryStatus = SecureDirectories.Prepare(paths);

builder.Logging.ClearProviders();
builder.Logging.AddEventLog(new EventLogSettings { SourceName = "Dlp", LogName = "Application" });
builder.Logging.AddProvider(new RollingFileLoggerProvider(paths.LogsDirectory));
if (builder.Environment.IsDevelopment())
{
    builder.Logging.AddConsole();
}

builder.Services.AddSingleton(TimeProvider.System);
builder.Services.AddSingleton(paths);
builder.Services.AddSingleton(directoryStatus);
builder.Services.AddSingleton<AgentState>();
builder.Services.AddSingleton<IColumnProtector>(sp =>
    ColumnProtector.LoadOrCreate(Path.Combine(sp.GetRequiredService<AgentPaths>().KeysDirectory, "column.key")));
builder.Services.AddSingleton(sp => new LabelCache(
    sp.GetRequiredService<AgentPaths>().CacheDatabase, sp.GetRequiredService<IColumnProtector>()));
builder.Services.AddSingleton<TrustStore>();
builder.Services.AddSingleton<PolicyStore>();
builder.Services.AddSingleton(sp => new WorkerSandboxOptions
{
    WorkerPath = Path.Combine(sp.GetRequiredService<AgentPaths>().BinaryRoot, "Dlp.Worker.exe"),
});
builder.Services.AddSingleton<IWorkerSandbox, WorkerSandbox>();
builder.Services.AddSingleton(new ScanQueue());
builder.Services.AddSingleton(new ScanSchedulerOptions());
builder.Services.AddSingleton<ScanScheduler>();
builder.Services.AddSingleton(sp => new ScanExclusions(sp.GetRequiredService<AgentPaths>()));
builder.Services.AddSingleton<IVolumeCatalog, SystemVolumeCatalog>();
#if DEBUG
IList<string>? walkLimits = agentOptions.VerificationScanRoots;
#else
IList<string>? walkLimits = null;
#endif
builder.Services.AddSingleton<IScanScope>(sp => new SystemScanScope(
    agentOptions.SharedFolders, sp.GetRequiredService<ILogger<SystemScanScope>>()));
builder.Services.AddSingleton(sp => new InitialScanner(
    sp.GetRequiredService<ScanQueue>(), sp.GetRequiredService<ScanExclusions>(), sp.GetRequiredService<IVolumeCatalog>(),
    sp.GetRequiredService<LabelCache>(), sp.GetRequiredService<AgentState>(), sp.GetRequiredService<ILogger<InitialScanner>>(),
    walkLimits, sp.GetRequiredService<IScanScope>()));
builder.Services.AddSingleton<FileMonitor>();
builder.Services.AddSingleton<RemovableMediaWatcher>();

// Registration order matters: AgentStartup must complete before the background services run.
// The singletons above double as hosted services so the admin pipe reads the same instances.
builder.Services.AddHostedService<AgentStartup>();
builder.Services.AddHostedService<MaintenanceService>();
builder.Services.AddHostedService(sp => sp.GetRequiredService<ScanScheduler>());
builder.Services.AddHostedService(sp => sp.GetRequiredService<InitialScanner>());
builder.Services.AddHostedService(sp => sp.GetRequiredService<FileMonitor>());
builder.Services.AddHostedService(sp => sp.GetRequiredService<RemovableMediaWatcher>());
builder.Services.AddHostedService<AdminPipeServer>();

using IHost host = builder.Build();
await host.RunAsync().ConfigureAwait(false);
return Environment.ExitCode;
