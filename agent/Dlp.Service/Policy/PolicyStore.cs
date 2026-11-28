// Dlp.Service / Policy/PolicyStore.cs
// Purpose: the installed policy bundle (IMPL 2.1.2 "PolicyStore"; build step A3 loads it from local
// files). At start the installed bundle is re-verified against the trust chain; new bundles are
// taken from the local inbox (%ProgramData%\Dlp\inbox, replaced by the server poll in A6), fully
// verified (signature by a delegated key in the current manifest, key and manifest not expired,
// version strictly greater, structure valid) and only then installed.
// Installation is atomic: v{N}.json and v{N}.sig are written first and the state row
// "policy.installed_version" is the commit point, so a crash never leaves a mixed bundle.
// Security: a bundle whose bytes no longer verify, or whose version is lower than the committed
// version (on-disk rollback), is refused and reported as tampering; the inbox is never trusted.
// While no verified bundle is enforced, Effective is the built-in Monitor baseline. A bundle signed
// by a key that the current manifest no longer lists keeps being enforced (REV7.2 6.5.1 rule 4:
// the last accepted policy stays in force) but raises a Critical event, a tamper outbox record and
// a dlpctl warning, because key removal is how a compromised policy key is revoked.

using System.Buffers;
using System.Globalization;
using System.Text.Json;
using Dlp.Service.Cache;
using Dlp.Service.Infrastructure;
using Dlp.Service.Trust;
using Dlp.Trust;
using Microsoft.Extensions.Logging;

namespace Dlp.Service.Policy;

/// <summary>A verified and parsed bundle that is currently enforced.</summary>
/// <param name="Header">Version and signer from the verified bytes.</param>
/// <param name="Bundle">Parsed bundle.</param>
public sealed record InstalledPolicy(VerifiedDocument Header, PolicyBundle Bundle);

/// <summary>Loads, verifies and installs policy bundles.</summary>
public sealed partial class PolicyStore
{
    /// <summary>State key holding the committed bundle version.</summary>
    internal const string InstalledVersionKey = "policy.installed_version";

    /// <summary>Outbox record kind for tamper and integrity alerts.</summary>
    internal const string TamperRecordKind = "tamper";

    private readonly AgentPaths _paths;
    private readonly TrustStore _trust;
    private readonly LabelCache _cache;
    private readonly TimeProvider _time;
    private readonly ILogger<PolicyStore> _logger;
    private readonly Lock _gate = new();
    private InstalledPolicy? _current;
    private bool _signerNotCurrent;

    /// <summary>Creates the store; call <see cref="Load"/> after the trust store and cache are ready.</summary>
    /// <param name="paths">Agent paths.</param>
    /// <param name="trust">Trust store.</param>
    /// <param name="cache">Label cache (state table).</param>
    /// <param name="time">Clock.</param>
    /// <param name="logger">Logger.</param>
    public PolicyStore(AgentPaths paths, TrustStore trust, LabelCache cache, TimeProvider time, ILogger<PolicyStore> logger)
    {
        _paths = paths;
        _trust = trust;
        _cache = cache;
        _time = time;
        _logger = logger;
    }

    /// <summary>The enforced bundle, or null when none is installed or the installed one failed verification.</summary>
    public InstalledPolicy? Current
    {
        get
        {
            lock (_gate)
            {
                return _current;
            }
        }
    }

    /// <summary>The bundle to evaluate against: the installed one, or the built-in Monitor baseline.</summary>
    public PolicyBundle Effective => Current?.Bundle ?? PolicyBundle.Baseline;

    /// <summary>True when the enforced bundle's signer is absent from the current trust manifest.</summary>
    public bool SignerNotInCurrentManifest
    {
        get
        {
            lock (_gate)
            {
                return _signerNotCurrent;
            }
        }
    }

    /// <summary>Highest committed version (also when the installed files were found tampered).</summary>
    public long CommittedVersion => long.TryParse(_cache.GetState(InstalledVersionKey), NumberStyles.None,
        CultureInfo.InvariantCulture, out long v) ? v : 0;

    /// <summary>Loads the installed bundle, then processes the inbox once.</summary>
    public void Load()
    {
        long committed = CommittedVersion;
        if (committed == 0)
        {
            LogMissing(_logger);
        }
        else
        {
            LoadInstalled(committed);
        }

        ProcessInbox();
    }

    /// <summary>
    /// Verifies and installs a bundle waiting in the inbox, if any. Files that were read are
    /// deleted whether or not they were accepted; files that cannot be read yet (still being
    /// written, locked) are left for the next cycle. Never throws for inbox content.
    /// </summary>
    /// <returns>True if a new bundle was installed.</returns>
    public bool ProcessInbox()
    {
        string json = Path.Combine(_paths.PolicyInboxDirectory, "policy.json");
        string sig = Path.Combine(_paths.PolicyInboxDirectory, "policy.sig");
        if (!File.Exists(json) || !File.Exists(sig))
        {
            return false;
        }

        byte[] document;
        byte[] signature;
        try
        {
            document = ReadBounded(json);
            signature = ReadBounded(sig);
        }
        catch (TrustVerificationException ex)
        {
            LogRejected(_logger, ex.Failure, ex.Message);
            DeleteInbox(json, sig);
            return false;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            LogIoFailed(_logger, "inbox read", ex.GetType().Name);
            return false;
        }

        try
        {
            return TryInstall(document, signature);
        }
        finally
        {
            DeleteInbox(json, sig);
        }
    }

    /// <summary>
    /// Fully verifies <paramref name="document"/> and installs it as the new bundle.
    /// Used by the inbox now and by ServerLink in A6.
    /// </summary>
    /// <param name="document">policy.json bytes.</param>
    /// <param name="signature">policy.sig bytes.</param>
    /// <returns>True when installed; false when rejected (reason logged).</returns>
    public bool TryInstall(byte[] document, byte[] signature)
    {
        ArgumentNullException.ThrowIfNull(document);
        ArgumentNullException.ThrowIfNull(signature);

        lock (_gate)
        {
            long installed = Math.Max(CommittedVersion, _current?.Header.Version ?? 0);
            VerifiedDocument header;
            PolicyBundle bundle;
            try
            {
                header = DelegatedVerifier.Verify(DelegatedKind.PolicyBundle, _trust.Current, document, signature,
                    installed, _time.GetUtcNow());
                bundle = PolicyBundle.Parse(header.Bytes);
            }
            catch (TrustVerificationException ex)
            {
                LogRejected(_logger, ex.Failure, ex.Message);
                return false;
            }

            try
            {
                Directory.CreateDirectory(_paths.PolicyDirectory);
                AtomicFile.WriteAllBytes(VersionPath(header.Version, "sig"), signature);
                AtomicFile.WriteAllBytes(VersionPath(header.Version, "json"), document);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                LogIoFailed(_logger, "bundle write", ex.GetType().Name);
                return false;
            }

            _cache.SetState(InstalledVersionKey, header.Version.ToString(CultureInfo.InvariantCulture));
            _current = new InstalledPolicy(header, bundle);
            _signerNotCurrent = false;
            DeleteOlderVersions(header.Version);
            LogAccepted(_logger, header.Version, bundle.Mode, header.SignedBy);
            return true;
        }
    }

    /// <summary>Re-verifies the committed bundle files against the trust chain.</summary>
    /// <param name="committed">Committed version from the state table.</param>
    private void LoadInstalled(long committed)
    {
        try
        {
            byte[] document = ReadBounded(VersionPath(committed, "json"));
            byte[] signature = ReadBounded(VersionPath(committed, "sig"));
            VerifiedDocument header = DelegatedVerifier.VerifyInstalled(DelegatedKind.PolicyBundle, _trust.Chain, document, signature);
            if (header.Version != committed)
            {
                throw new TrustVerificationException(TrustFailure.Downgrade, "Installed bundle version differs from the committed version.");
            }

            PolicyBundle bundle = PolicyBundle.Parse(header.Bytes);
            lock (_gate)
            {
                _current = new InstalledPolicy(header, bundle);
            }

            LogAccepted(_logger, header.Version, bundle.Mode, header.SignedBy);
            CheckSignerCurrent();
        }
        catch (Exception ex) when (ex is TrustVerificationException or IOException)
        {
            string failure = ex is TrustVerificationException tv ? tv.Failure.ToString() : "missing";
            LogTampered(_logger, committed, failure);
            RecordTamper("policy_reverification_failed", committed, failure);
        }
    }

    /// <summary>
    /// Checks that the enforced bundle's signer is still listed in the current manifest. Runs at
    /// start and must be called again whenever a newer manifest is accepted (ServerLink, A6).
    /// </summary>
    public void CheckSignerCurrent()
    {
        InstalledPolicy? installed;
        bool listed;
        lock (_gate)
        {
            installed = _current;
            if (installed is null)
            {
                _signerNotCurrent = false;
                return;
            }

            listed = _trust.Current.PolicySigningKeys.Any(
                k => string.Equals(k.Id, installed.Header.SignedBy, StringComparison.Ordinal));
            bool raised = !listed && !_signerNotCurrent;
            _signerNotCurrent = !listed;
            if (!raised)
            {
                return;
            }
        }

        LogSignerNotCurrent(_logger, installed.Header.Version, installed.Header.SignedBy, _trust.Current.Version);
        RecordTamper("policy_signer_not_current", installed.Header.Version, installed.Header.SignedBy);
    }

    /// <summary>Queues a tamper alert for the server (identifiers and versions only, no content).</summary>
    /// <param name="type">Alert type.</param>
    /// <param name="policyVersion">Affected bundle version.</param>
    /// <param name="detail">Failure code or signer id.</param>
    private void RecordTamper(string type, long policyVersion, string detail)
    {
        var buffer = new ArrayBufferWriter<byte>();
        using (var writer = new Utf8JsonWriter(buffer))
        {
            writer.WriteStartObject();
            writer.WriteString("type", type);
            writer.WriteNumber("policy_version", policyVersion);
            writer.WriteString("detail", detail);
            writer.WriteEndObject();
        }

        _cache.Enqueue(TamperRecordKind, buffer.WrittenSpan.ToArray(), _time.GetUtcNow());
    }

    /// <summary>Removes installed bundle files older than <paramref name="keep"/>.</summary>
    /// <param name="keep">Version to keep.</param>
    private void DeleteOlderVersions(long keep)
    {
        try
        {
            foreach (string file in Directory.EnumerateFiles(_paths.PolicyDirectory, "v*.*"))
            {
                string stem = Path.GetFileNameWithoutExtension(file);
                if (long.TryParse(stem.AsSpan(1), NumberStyles.None, CultureInfo.InvariantCulture, out long v) && v < keep)
                {
                    File.Delete(file);
                }
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            LogIoFailed(_logger, "old bundle cleanup", ex.GetType().Name);
        }
    }

    /// <summary>Deletes the inbox pair; a failure is logged and retried on the next cycle.</summary>
    /// <param name="json">Inbox policy.json.</param>
    /// <param name="sig">Inbox policy.sig.</param>
    private void DeleteInbox(string json, string sig)
    {
        try
        {
            File.Delete(json);
            File.Delete(sig);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            LogIoFailed(_logger, "inbox delete", ex.GetType().Name);
        }
    }

    /// <summary>Returns the path of an installed bundle file.</summary>
    /// <param name="version">Bundle version.</param>
    /// <param name="extension">"json" or "sig".</param>
    /// <returns>Absolute path.</returns>
    private string VersionPath(long version, string extension) =>
        Path.Combine(_paths.PolicyDirectory, string.Create(CultureInfo.InvariantCulture, $"v{version}.{extension}"));

    /// <summary>Reads a policy file, refusing anything above the bundle size limit.</summary>
    /// <param name="path">File path.</param>
    /// <returns>File bytes.</returns>
    private static byte[] ReadBounded(string path)
    {
        var info = new FileInfo(path);
        if (!info.Exists)
        {
            throw new FileNotFoundException("Policy file not found.", path);
        }

        if (info.Length > DelegatedVerifier.MaxDocumentBytes)
        {
            throw new TrustVerificationException(TrustFailure.TooLarge, "Policy file exceeds the size limit.");
        }

        return File.ReadAllBytes(path);
    }

    [LoggerMessage(EventId = EventIds.PolicyAccepted, Level = LogLevel.Information,
        Message = "policy v{Version} accepted (mode {Mode}, signed by {SignedBy})")]
    private static partial void LogAccepted(ILogger logger, long version, PolicyMode mode, string signedBy);

    [LoggerMessage(EventId = EventIds.PolicyRejected, Level = LogLevel.Error,
        Message = "policy bundle rejected: {Failure} - {Detail}")]
    private static partial void LogRejected(ILogger logger, TrustFailure failure, string detail);

    [LoggerMessage(EventId = EventIds.PolicyTampered, Level = LogLevel.Critical,
        Message = "installed policy v{Version} failed re-verification ({Failure}); built-in Monitor baseline applies until a valid bundle is received")]
    private static partial void LogTampered(ILogger logger, long version, string failure);

    [LoggerMessage(EventId = EventIds.PolicySignerNotCurrent, Level = LogLevel.Critical,
        Message = "enforced policy v{Version} is signed by '{SignedBy}', which trust manifest v{TrustVersion} no longer lists; still enforced until a newer bundle arrives")]
    private static partial void LogSignerNotCurrent(ILogger logger, long version, string signedBy, long trustVersion);

    [LoggerMessage(EventId = EventIds.PolicyIoFailed, Level = LogLevel.Warning,
        Message = "policy {Operation} failed ({Error}); retried on the next cycle")]
    private static partial void LogIoFailed(ILogger logger, string operation, string error);

    [LoggerMessage(EventId = EventIds.PolicyMissing, Level = LogLevel.Warning,
        Message = "no policy bundle installed yet")]
    private static partial void LogMissing(ILogger logger);
}
