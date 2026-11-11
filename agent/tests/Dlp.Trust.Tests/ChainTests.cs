// Dlp.Trust.Tests / ChainTests.cs
// Purpose: chain walking and expiry semantics (REV7.2 6.5.1): the walk fetches N+1 until the source
// reports none and persists after each step; an expired trusted manifest freezes new bundles but
// still accepts its successor; an expired embedded manifest still bootstraps; delegated key expiry
// is enforced for new bundles but not when re-verifying the installed one.

namespace Dlp.Trust.Tests;

public class ChainTests
{
    private static readonly DateTimeOffset AfterV1Expiry = new(2028, 6, 1, 0, 0, 0, TimeSpan.Zero);

    /// <summary>Walks v1 -> v3 through the source and persists each step in order.</summary>
    [Fact]
    public async Task Walk_AcceptsEachSuccessor_AndPersistsInOrder()
    {
        TrustChain chain = TrustTestSupport.ChainTo(1);
        var source = new VectorSource();
        var persisted = new List<long>();

        int accepted = await chain.WalkAsync(source, new FixedTimeProvider(TrustTestSupport.VectorNow),
            (manifest, _) =>
            {
                persisted.Add(manifest.Version);
                return Task.CompletedTask;
            },
            CancellationToken.None);

        Assert.Equal(2, accepted);
        Assert.Equal([2L, 3L], persisted);
        Assert.Equal(3, chain.Current.Version);
        Assert.Equal([1L, 2L, 3L], source.Requested);
    }

    /// <summary>A failing step aborts the walk and leaves the chain at the last good version.</summary>
    [Fact]
    public async Task Walk_StopsAtFirstInvalidManifest()
    {
        TrustChain chain = TrustTestSupport.ChainTo(1);
        var source = new VectorSource { Override = TrustTestSupport.Envelope("negative/tampered-v2") };

        await Assert.ThrowsAsync<TrustVerificationException>(() => chain.WalkAsync(source,
            new FixedTimeProvider(TrustTestSupport.VectorNow), (_, _) => Task.CompletedTask, CancellationToken.None));
        Assert.Equal(1, chain.Current.Version);
    }

    /// <summary>The successor of an expired manifest is still accepted (roots do not expire).</summary>
    [Fact]
    public void ExpiredTrustedManifest_StillAcceptsSuccessor()
    {
        TrustChain chain = TrustTestSupport.ChainTo(1);
        Assert.True(chain.Current.IsExpired(AfterV1Expiry));

        TrustManifest next = chain.AcceptNext(
            TrustTestSupport.SignedManifest(TrustTestSupport.ManifestJson(2), "r1", "r2"), AfterV1Expiry);
        Assert.Equal(2, next.Version);
    }

    /// <summary>While the trusted manifest is expired, new bundles are frozen.</summary>
    [Fact]
    public void ExpiredTrustedManifest_FreezesNewBundles()
    {
        TrustManifest v1 = TrustTestSupport.ChainTo(1).Current;
        var ex = Assert.Throws<TrustVerificationException>(() => DelegatedVerifier.Verify(DelegatedKind.PolicyBundle, v1,
            TrustTestSupport.Read("policy/v1/policy.json"), TrustTestSupport.Read("policy/v1/policy.sig"), 0, AfterV1Expiry));
        Assert.Equal(TrustFailure.TrustedManifestExpired, ex.Failure);
    }

    /// <summary>An expired embedded manifest bootstraps so an old installer can walk forward (Flow 4).</summary>
    [Fact]
    public void ExpiredEmbeddedManifest_Bootstraps()
    {
        ManifestEnvelope old = TrustTestSupport.SignedManifest(
            TrustTestSupport.ManifestJson(1, expires: "2020-01-01T00:00:00Z"), "r1", "r3");
        TrustChain chain = TrustChain.Bootstrap(TrustTestSupport.Read("roots.json"), old);
        Assert.True(chain.Current.IsExpired(TrustTestSupport.VectorNow));
    }

    /// <summary>A successor that is already expired is rejected, unless replaying the local chain.</summary>
    [Fact]
    public void AlreadyExpiredSuccessor_IsRejected_ExceptOnReplay()
    {
        ManifestEnvelope stale = TrustTestSupport.SignedManifest(
            TrustTestSupport.ManifestJson(2, expires: "2026-01-01T00:00:00Z"), "r1", "r2");

        var ex = Assert.Throws<TrustVerificationException>(
            () => TrustTestSupport.ChainTo(1).AcceptNext(stale, TrustTestSupport.VectorNow));
        Assert.Equal(TrustFailure.ManifestExpired, ex.Failure);

        TrustChain replay = TrustTestSupport.ChainTo(1);
        replay.AcceptNext(stale, TrustTestSupport.VectorNow, enforceExpiry: false);
        Assert.Equal(2, replay.Current.Version);
    }

    /// <summary>The same manifest cannot be accepted twice (no replay of the current version).</summary>
    [Fact]
    public void SameVersion_IsRejected()
    {
        var ex = Assert.Throws<TrustVerificationException>(
            () => TrustTestSupport.ChainTo(2).AcceptNext(TrustTestSupport.Envelope("v2"), TrustTestSupport.VectorNow));
        Assert.NotEqual(TrustFailure.Malformed, ex.Failure);
    }

    /// <summary>An expired delegated key cannot sign new bundles.</summary>
    [Fact]
    public void ExpiredPolicyKey_IsRejectedForNewBundles()
    {
        TrustManifest v1 = TrustTestSupport.ChainTo(1).Current;
        var afterKeyExpiry = new DateTimeOffset(2027, 7, 1, 0, 0, 0, TimeSpan.Zero);
        var ex = Assert.Throws<TrustVerificationException>(() => DelegatedVerifier.Verify(DelegatedKind.PolicyBundle, v1,
            TrustTestSupport.Read("policy/v1/policy.json"), TrustTestSupport.Read("policy/v1/policy.sig"), 0, afterKeyExpiry));
        Assert.Equal(TrustFailure.SigningKeyExpired, ex.Failure);
    }

    /// <summary>The installed bundle signed by a key from an older manifest still re-verifies against the chain.</summary>
    [Fact]
    public void VerifyInstalled_AcceptsSignerFromEarlierManifest()
    {
        TrustChain chain = TrustTestSupport.ChainTo(2);
        Assert.DoesNotContain(chain.Current.PolicySigningKeys, k => k.Id == "pol-test-1");

        VerifiedDocument doc = DelegatedVerifier.VerifyInstalled(DelegatedKind.PolicyBundle, chain.Manifests,
            TrustTestSupport.Read("policy/v1/policy.json"), TrustTestSupport.Read("policy/v1/policy.sig"));
        Assert.Equal("pol-test-1", doc.SignedBy);
    }

    /// <summary>A policy key cannot sign a release (key lists are separate).</summary>
    [Fact]
    public void PolicyKey_CannotSignRelease()
    {
        TrustManifest v1 = TrustTestSupport.ChainTo(1).Current;
        var ex = Assert.Throws<TrustVerificationException>(() => DelegatedVerifier.Verify(DelegatedKind.Release, v1,
            TrustTestSupport.Read("policy/v1/policy.json"), TrustTestSupport.Read("policy/v1/policy.sig"), 0, TrustTestSupport.VectorNow));
        Assert.Equal(TrustFailure.UnknownSigner, ex.Failure);
    }

    /// <summary>Serves v2 and v3 from the vectors, then reports none.</summary>
    private sealed class VectorSource : IManifestSource
    {
        /// <summary>Versions passed to <see cref="GetNextAsync"/>.</summary>
        public List<long> Requested { get; } = [];

        /// <summary>If set, served instead of v2.</summary>
        public ManifestEnvelope? Override { get; init; }

        /// <inheritdoc />
        public Task<ManifestEnvelope?> GetNextAsync(long afterVersion, CancellationToken cancellationToken)
        {
            Requested.Add(afterVersion);
            ManifestEnvelope? next = afterVersion switch
            {
                1 => Override ?? TrustTestSupport.Envelope("v2"),
                2 => TrustTestSupport.Envelope("v3"),
                _ => null,
            };
            return Task.FromResult(next);
        }
    }
}
