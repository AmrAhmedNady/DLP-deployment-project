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

using System.Globalization;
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

    private readonly AgentPaths _paths;
    private readonly TrustStore _trust;
    private readonly LabelCache _cache;
    private readonly TimeProvider _time;
    private readonly ILogger<PolicyStore> _logger;
    private readonly Lock _gate = new();
    private InstalledPolicy? _current;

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
    /// Verifies and installs a bundle waiting in the inbox, if any. The inbox files are deleted
    /// afterwards whether or not they were accepted.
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

        try
        {
            return TryInstall(ReadBounded(json), ReadBounded(sig));
        }
        finally
        {
            File.Delete(json);
            File.Delete(sig);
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

            Directory.CreateDirectory(_paths.PolicyDirectory);
            AtomicFile.WriteAllBytes(VersionPath(header.Version, "sig"), signature);
            AtomicFile.WriteAllBytes(VersionPath(header.Version, "json"), document);
            _cache.SetState(InstalledVersionKey, header.Version.ToString(CultureInfo.InvariantCulture));
            _current = new InstalledPolicy(header, bundle);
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
        }
        catch (Exception ex) when (ex is TrustVerificationException or IOException)
        {
            LogTampered(_logger, committed, ex is TrustVerificationException tv ? tv.Failure.ToString() : "missing");
        }
    }

    /// <summary>Removes installed bundle files older than <paramref name="keep"/>.</summary>
    /// <param name="keep">Version to keep.</param>
    private void DeleteOlderVersions(long keep)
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
        Message = "installed policy v{Version} failed re-verification ({Failure}); no bundle is enforced until a valid one is received")]
    private static partial void LogTampered(ILogger logger, long version, string failure);

    [LoggerMessage(EventId = EventIds.PolicyMissing, Level = LogLevel.Warning,
        Message = "no policy bundle installed yet")]
    private static partial void LogMissing(ILogger logger);
}
