// Dlp.Service / Infrastructure/EventIds.cs
// Purpose: stable Event Log event identifiers for source "Dlp" (IMPL-DLP-01 2.3 step 4 and section 7
// troubleshooting refer to these messages). Administrators and the SIEM may filter on the numbers,
// so existing values must never be renumbered.

namespace Dlp.Service.Infrastructure;

/// <summary>Event identifiers written by the service.</summary>
public static class EventIds
{
    /// <summary>Service started.</summary>
    public const int ServiceStarted = 1000;

    /// <summary>Service stopping.</summary>
    public const int ServiceStopping = 1001;

    /// <summary>Not running as LocalSystem (development only).</summary>
    public const int NotRunningAsSystem = 1002;

    /// <summary>Fatal startup failure.</summary>
    public const int StartupFailed = 1003;

    /// <summary>Trust manifest accepted (embedded or persisted).</summary>
    public const int TrustAccepted = 1100;

    /// <summary>Trust manifest rejected.</summary>
    public const int TrustRejected = 1101;

    /// <summary>Persisted manifest chain truncated at the last valid version.</summary>
    public const int TrustChainTruncated = 1102;

    /// <summary>Trusted manifest or a delegated key is expired: bundles frozen.</summary>
    public const int TrustExpired = 1103;

    /// <summary>Policy bundle accepted and installed.</summary>
    public const int PolicyAccepted = 1200;

    /// <summary>Policy bundle rejected (signature, version, structure).</summary>
    public const int PolicyRejected = 1201;

    /// <summary>Installed policy failed re-verification at start (tampering or rollback).</summary>
    public const int PolicyTampered = 1202;

    /// <summary>No policy installed yet.</summary>
    public const int PolicyMissing = 1203;

    /// <summary>Enforced bundle is signed by a key the current manifest no longer lists (revoked or rotated out).</summary>
    public const int PolicySignerNotCurrent = 1204;

    /// <summary>A policy inbox file or bundle installation could not be read or written; retried later.</summary>
    public const int PolicyIoFailed = 1205;

    /// <summary>Label cache opened.</summary>
    public const int CacheOpened = 1300;

    /// <summary>Label cache pruned.</summary>
    public const int CachePruned = 1301;

    /// <summary>A maintenance cycle failed and will be retried.</summary>
    public const int MaintenanceFailed = 1302;

    /// <summary>The cache column key could not be unprotected and was regenerated.</summary>
    public const int CacheKeyRegenerated = 1303;

    /// <summary>Admin pipe request handled or refused.</summary>
    public const int AdminPipe = 1400;

    /// <summary>Admin pipe error.</summary>
    public const int AdminPipeError = 1401;

    /// <summary>A scan request was not read (gone, link, directory, not local); debug level.</summary>
    public const int ScanSkipped = 1500;

    /// <summary>The parser worker failed, timed out, hit a limit or returned an invalid result.</summary>
    public const int ScanWorkerFailed = 1501;

    /// <summary>A scan failed unexpectedly (I/O, cache); the loop continues.</summary>
    public const int ScanFailed = 1502;

    /// <summary>Initial scan of a volume started.</summary>
    public const int InitialScanStarted = 1600;

    /// <summary>Initial scan of a volume completed.</summary>
    public const int InitialScanCompleted = 1601;

    /// <summary>Initial scan failed; it is retried on the next request.</summary>
    public const int InitialScanFailed = 1602;

    /// <summary>Debug verification build: initial scans of fixed volumes are limited to configured directories.</summary>
    public const int InitialScanLimited = 1603;

    /// <summary>A configured shared folder is not an absolute local directory and is ignored.</summary>
    public const int InitialScanFolderIgnored = 1604;

    /// <summary>A fixed volume's change journal cannot be opened.</summary>
    public const int MonitorVolumeUnavailable = 1610;

    /// <summary>A fixed volume has no change journal (FAT, exFAT).</summary>
    public const int MonitorNoJournal = 1611;

    /// <summary>Changes were lost (journal reset, wrap or overflow); a rescan was requested.</summary>
    public const int MonitorJournalReset = 1612;

    /// <summary>A file monitor cycle failed; it is retried at the next interval.</summary>
    public const int MonitorCycleFailed = 1613;

    /// <summary>A deleted change journal was re-created so monitoring resumes.</summary>
    public const int MonitorJournalCreated = 1614;

    /// <summary>Removable volume attached or detached.</summary>
    public const int RemovableVolumeChanged = 1620;

    /// <summary>A removable-volume watcher lost events; a rescan was requested.</summary>
    public const int RemovableWatcherOverflow = 1621;

    /// <summary>A removable volume could not be watched (removed during attach, access denied); retried.</summary>
    public const int RemovableWatcherFailed = 1622;
}
