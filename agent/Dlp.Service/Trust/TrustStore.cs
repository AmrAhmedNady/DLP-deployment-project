// Dlp.Service / Trust/TrustStore.cs
// Purpose: the service's trust state (IMPL 2.1.2 "TrustStore", REV7.2 6.5.1). At start it
// bootstraps from the embedded roots.json, trust.json and trust.sig shipped with the installer,
// then replays manifests persisted by earlier chain walks (v{N}.json / v{N}.sig), keeping the
// newest valid one. Newly walked manifests (ServerLink, A6) are accepted through AcceptNext and
// persisted atomically before the next is requested.
// Security: nothing is trusted before the embedded manifest verifies against the embedded roots;
// a corrupt or forged persisted file truncates the chain at the last valid version instead of
// being skipped over; the store never moves backwards.

using System.Globalization;
using Dlp.Service.Infrastructure;
using Dlp.Trust;
using Microsoft.Extensions.Logging;

namespace Dlp.Service.Trust;

/// <summary>Where the current manifest came from.</summary>
public enum TrustSource
{
    /// <summary>The manifest embedded in the installer.</summary>
    Embedded,

    /// <summary>A manifest accepted later and persisted under %ProgramData%.</summary>
    Persisted,
}

/// <summary>Holds the verified manifest chain.</summary>
public sealed partial class TrustStore
{
    private readonly AgentPaths _paths;
    private readonly TimeProvider _time;
    private readonly ILogger<TrustStore> _logger;
    private readonly Lock _gate = new();
    private TrustChain? _chain;

    /// <summary>Creates the store; call <see cref="Load"/> at startup.</summary>
    /// <param name="paths">Agent paths.</param>
    /// <param name="time">Clock.</param>
    /// <param name="logger">Logger.</param>
    public TrustStore(AgentPaths paths, TimeProvider time, ILogger<TrustStore> logger)
    {
        _paths = paths;
        _time = time;
        _logger = logger;
    }

    /// <summary>Currently trusted manifest.</summary>
    /// <exception cref="InvalidOperationException">Before <see cref="Load"/> succeeded.</exception>
    public TrustManifest Current
    {
        get
        {
            lock (_gate)
            {
                return (_chain ?? throw new InvalidOperationException("Trust store not loaded.")).Current;
            }
        }
    }

    /// <summary>Every manifest accepted since bootstrap (used to re-verify the installed policy).</summary>
    public IReadOnlyList<TrustManifest> Chain
    {
        get
        {
            lock (_gate)
            {
                return (_chain ?? throw new InvalidOperationException("Trust store not loaded.")).Manifests.ToArray();
            }
        }
    }

    /// <summary>Source of the current manifest.</summary>
    public TrustSource Source { get; private set; }

    /// <summary>
    /// Bootstraps from the embedded material and replays the persisted chain.
    /// </summary>
    /// <exception cref="TrustVerificationException">If the embedded manifest does not verify (installer is broken).</exception>
    /// <exception cref="FileNotFoundException">If embedded trust files are missing.</exception>
    public void Load()
    {
        string dir = _paths.EmbeddedTrustDirectory;
        byte[] roots = ReadBounded(Path.Combine(dir, "roots.json"));
        var embedded = new ManifestEnvelope(
            ReadBounded(Path.Combine(dir, "trust.json")),
            ReadBounded(Path.Combine(dir, "trust.sig")));

        TrustChain chain;
        try
        {
            chain = TrustChain.Bootstrap(roots, embedded);
        }
        catch (TrustVerificationException ex)
        {
            LogRejected(_logger, "embedded", ex.Failure, ex.Message);
            throw;
        }

        LogAccepted(_logger, chain.Current.Version, "embedded");
        TrustSource source = TrustSource.Embedded;

        for (long next = chain.Current.Version + 1; ; next++)
        {
            string json = PersistedPath(next, "json");
            string sig = PersistedPath(next, "sig");
            if (!File.Exists(json) || !File.Exists(sig))
            {
                break;
            }

            try
            {
                // Expiry was enforced when this manifest was first accepted; replay must not
                // re-check it, otherwise an offline agent would forget its newest roots.
                chain.AcceptNext(new ManifestEnvelope(ReadBounded(json), ReadBounded(sig)), _time.GetUtcNow(), enforceExpiry: false);
                source = TrustSource.Persisted;
                LogAccepted(_logger, next, "persisted");
            }
            catch (TrustVerificationException ex)
            {
                LogTruncated(_logger, next, ex.Failure);
                break;
            }
        }

        lock (_gate)
        {
            _chain = chain;
            Source = source;
        }

        if (chain.Current.IsExpired(_time.GetUtcNow()))
        {
            LogExpired(_logger, chain.Current.Version);
        }
    }

    /// <summary>
    /// Verifies and accepts the successor manifest (chain walking step) and persists it before
    /// returning, so a crash after this call never loses an accepted version.
    /// </summary>
    /// <param name="envelope">Manifest and signature bytes from the server.</param>
    /// <returns>The accepted manifest.</returns>
    /// <exception cref="TrustVerificationException">If any rule fails; the store is unchanged.</exception>
    public TrustManifest AcceptNext(ManifestEnvelope envelope)
    {
        ArgumentNullException.ThrowIfNull(envelope);
        lock (_gate)
        {
            TrustChain chain = _chain ?? throw new InvalidOperationException("Trust store not loaded.");
            TrustManifest accepted;
            try
            {
                accepted = chain.AcceptNext(envelope, _time.GetUtcNow(), verified =>
                {
                    AtomicFile.WriteAllBytes(PersistedPath(verified.Version, "sig"), envelope.Signature);
                    AtomicFile.WriteAllBytes(PersistedPath(verified.Version, "json"), envelope.Manifest);
                });
            }
            catch (TrustVerificationException ex)
            {
                LogRejected(_logger, "served", ex.Failure, ex.Message);
                throw;
            }

            Source = TrustSource.Persisted;
            LogAccepted(_logger, accepted.Version, "served");
            return accepted;
        }
    }

    /// <summary>Returns the persisted file path for a manifest version.</summary>
    /// <param name="version">Manifest version.</param>
    /// <param name="extension">"json" or "sig".</param>
    /// <returns>Absolute path.</returns>
    private string PersistedPath(long version, string extension) =>
        Path.Combine(_paths.PersistedTrustDirectory, string.Create(CultureInfo.InvariantCulture, $"v{version}.{extension}"));

    /// <summary>Reads a trust file, refusing anything above the manifest size limit.</summary>
    /// <param name="path">File path.</param>
    /// <returns>File bytes.</returns>
    private static byte[] ReadBounded(string path)
    {
        var info = new FileInfo(path);
        if (!info.Exists)
        {
            throw new FileNotFoundException("Trust file not found.", path);
        }

        if (info.Length > ManifestParser.MaxManifestBytes)
        {
            throw new TrustVerificationException(TrustFailure.TooLarge, "Trust file exceeds the size limit.");
        }

        return File.ReadAllBytes(path);
    }

    [LoggerMessage(EventId = EventIds.TrustAccepted, Level = LogLevel.Information,
        Message = "trust manifest v{Version} accepted ({Origin})")]
    private static partial void LogAccepted(ILogger logger, long version, string origin);

    [LoggerMessage(EventId = EventIds.TrustRejected, Level = LogLevel.Error,
        Message = "trust manifest rejected ({Origin}): {Failure} - {Detail}")]
    private static partial void LogRejected(ILogger logger, string origin, TrustFailure failure, string detail);

    [LoggerMessage(EventId = EventIds.TrustChainTruncated, Level = LogLevel.Warning,
        Message = "persisted trust manifest v{Version} failed verification ({Failure}); chain kept at the previous version")]
    private static partial void LogTruncated(ILogger logger, long version, TrustFailure failure);

    [LoggerMessage(EventId = EventIds.TrustExpired, Level = LogLevel.Warning,
        Message = "trusted manifest v{Version} is expired: enforcing the last policy, new bundles frozen until a newer manifest is accepted")]
    private static partial void LogExpired(ILogger logger, long version);
}
