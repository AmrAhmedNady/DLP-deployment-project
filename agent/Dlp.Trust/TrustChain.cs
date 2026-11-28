// Dlp.Trust / TrustChain.cs
// Purpose: the agent's trust state (REV7.2 6.5.1): bootstrap from the manifest embedded in the
// installer, then chain walking one version at a time (GET /v1/trust?after=N returns N+1 only).
// Expiry semantics: an expired trusted manifest freezes bundles and releases but still accepts its
// successor, because root keys do not expire with the manifest. Versions only move forward.

namespace Dlp.Trust;

/// <summary>A manifest and its detached signature as raw bytes.</summary>
/// <param name="Manifest">trust.json bytes.</param>
/// <param name="Signature">trust.sig bytes.</param>
public sealed record ManifestEnvelope(byte[] Manifest, byte[] Signature);

/// <summary>Source of successor manifests (the server, or a test double).</summary>
public interface IManifestSource
{
    /// <summary>Returns manifest version <paramref name="afterVersion"/> + 1, or null if none exists (HTTP 204).</summary>
    /// <param name="afterVersion">Currently trusted version.</param>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <returns>The next envelope or null.</returns>
    Task<ManifestEnvelope?> GetNextAsync(long afterVersion, CancellationToken cancellationToken);
}

/// <summary>Ordered chain of accepted manifests, from the embedded one to the current one.</summary>
public sealed class TrustChain
{
    /// <summary>Upper bound on manifests accepted in one walk (defence against an endless server).</summary>
    public const int MaxStepsPerWalk = 1000;

    private readonly List<TrustManifest> _manifests;

    /// <summary>Creates a chain from an already verified first manifest.</summary>
    /// <param name="first">Bootstrapped manifest.</param>
    private TrustChain(TrustManifest first) => _manifests = [first];

    /// <summary>Currently trusted manifest (the newest accepted).</summary>
    public TrustManifest Current => _manifests[^1];

    /// <summary>Every accepted manifest, oldest first.</summary>
    public IReadOnlyList<TrustManifest> Manifests => _manifests;

    /// <summary>
    /// Bootstraps trust from the installer's embedded files (rule 1). The embedded manifest must
    /// carry a threshold of signatures from the embedded roots. It is accepted even if expired so
    /// that an old installer can still walk the chain to a current manifest (Flow 4).
    /// </summary>
    /// <param name="embeddedRoots">roots.json bytes.</param>
    /// <param name="embedded">Embedded trust.json and trust.sig.</param>
    /// <returns>A chain whose current manifest is the embedded one.</returns>
    /// <exception cref="TrustVerificationException">If the embedded material does not verify.</exception>
    public static TrustChain Bootstrap(ReadOnlyMemory<byte> embeddedRoots, ManifestEnvelope embedded)
    {
        ArgumentNullException.ThrowIfNull(embedded);
        RootSet roots = RootSet.Parse(embeddedRoots);
        ManifestVerifier.VerifyThreshold(roots, embedded.Manifest, embedded.Signature);
        return new TrustChain(ManifestParser.ParseManifest(embedded.Manifest));
    }

    /// <summary>
    /// Accepts the successor manifest (rules 2-4): threshold signatures from the current root set,
    /// version exactly current + 1 and, when <paramref name="enforceExpiry"/> is true, an expiry in
    /// the future. Expiry is not enforced when replaying a chain persisted by this agent, because
    /// it was enforced at original acceptance.
    /// </summary>
    /// <param name="next">Candidate envelope.</param>
    /// <param name="now">Current time.</param>
    /// <param name="enforceExpiry">False only when replaying the locally persisted chain.</param>
    /// <returns>The accepted manifest, which becomes <see cref="Current"/>.</returns>
    /// <exception cref="TrustVerificationException">If any rule fails; the chain is unchanged.</exception>
    public TrustManifest AcceptNext(ManifestEnvelope next, DateTimeOffset now, bool enforceExpiry = true)
    {
        TrustManifest candidate = VerifyNext(next, now, enforceExpiry);
        _manifests.Add(candidate);
        return candidate;
    }

    /// <summary>
    /// Verifies the successor like <see cref="AcceptNext(ManifestEnvelope, DateTimeOffset, bool)"/>,
    /// then calls <paramref name="persist"/> and only appends the manifest once it returns, so the
    /// in-memory chain is never ahead of what is stored on disk.
    /// </summary>
    /// <param name="next">Candidate envelope.</param>
    /// <param name="now">Current time.</param>
    /// <param name="persist">Stores the verified envelope; an exception leaves the chain unchanged.</param>
    /// <returns>The accepted manifest.</returns>
    /// <exception cref="TrustVerificationException">If any rule fails; the chain is unchanged.</exception>
    public TrustManifest AcceptNext(ManifestEnvelope next, DateTimeOffset now, Action<TrustManifest> persist)
    {
        ArgumentNullException.ThrowIfNull(persist);
        TrustManifest candidate = VerifyNext(next, now, enforceExpiry: true);
        persist(candidate);
        _manifests.Add(candidate);
        return candidate;
    }

    /// <summary>Checks rules 2-4 for the successor without changing the chain.</summary>
    /// <param name="next">Candidate envelope.</param>
    /// <param name="now">Current time.</param>
    /// <param name="enforceExpiry">False only when replaying the locally persisted chain.</param>
    /// <returns>The verified manifest.</returns>
    private TrustManifest VerifyNext(ManifestEnvelope next, DateTimeOffset now, bool enforceExpiry)
    {
        ArgumentNullException.ThrowIfNull(next);
        ManifestVerifier.VerifyThreshold(Current.ToRootSet(), next.Manifest, next.Signature);
        TrustManifest candidate = ManifestParser.ParseManifest(next.Manifest);

        if (candidate.Version != Current.Version + 1)
        {
            throw new TrustVerificationException(TrustFailure.VersionNotNext,
                $"Manifest version {candidate.Version} is not {Current.Version + 1}.");
        }

        if (enforceExpiry && candidate.IsExpired(now))
        {
            throw new TrustVerificationException(TrustFailure.ManifestExpired, "Manifest is already expired.");
        }

        return candidate;
    }

    /// <summary>
    /// Walks the chain: requests current + 1 until the source reports no newer version, verifying
    /// and accepting each step. <paramref name="onAccepted"/> persists each verified envelope; the
    /// manifest becomes <see cref="Current"/> only after it completes.
    /// </summary>
    /// <param name="source">Manifest source.</param>
    /// <param name="timeProvider">Clock.</param>
    /// <param name="onAccepted">Persistence callback.</param>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <returns>Number of manifests accepted.</returns>
    /// <exception cref="TrustVerificationException">If a served manifest fails verification.</exception>
    public async Task<int> WalkAsync(
        IManifestSource source,
        TimeProvider timeProvider,
        Func<TrustManifest, ManifestEnvelope, Task> onAccepted,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(source);
        ArgumentNullException.ThrowIfNull(timeProvider);
        ArgumentNullException.ThrowIfNull(onAccepted);

        int accepted = 0;
        while (accepted < MaxStepsPerWalk)
        {
            ManifestEnvelope? next = await source.GetNextAsync(Current.Version, cancellationToken).ConfigureAwait(false);
            if (next is null)
            {
                break;
            }

            TrustManifest manifest = VerifyNext(next, timeProvider.GetUtcNow(), enforceExpiry: true);
            await onAccepted(manifest, next).ConfigureAwait(false);
            _manifests.Add(manifest);
            accepted++;
        }

        return accepted;
    }
}
