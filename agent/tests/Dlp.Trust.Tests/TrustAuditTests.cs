// Dlp.Trust.Tests / TrustAuditTests.cs
// Purpose: regression tests for the trust findings of the A1-A5 code audit: the signed_by key is
// preferred in multi-signature sidecars, a failed persist leaves the chain unchanged, a non-string
// backup pin is malformed, base64 is canonical, and TLS chains through an intermediate CA verify.

using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace Dlp.Trust.Tests;

public class TrustAuditTests
{
    /// <summary>An extra signature from an expired key listed first does not reject a valid bundle.</summary>
    [Fact]
    public void Bundle_PrefersSignedByKey_OverEarlierSignature()
    {
        TrustManifest manifest = TwoPolicyKeyManifest();
        byte[] bundle = """{"version":5,"signed_by":"pol-test-2"}"""u8.ToArray();
        byte[] sidecar = TrustTestSupport.Sign(bundle, "pol-test-1", "pol-test-2");

        VerifiedDocument doc = DelegatedVerifier.Verify(DelegatedKind.PolicyBundle, manifest, bundle, sidecar, 0, TrustTestSupport.VectorNow);
        Assert.Equal("pol-test-2", doc.SignedBy);
    }

    /// <summary>A bundle whose signed_by key did not sign it still fails as a signer mismatch.</summary>
    [Fact]
    public void Bundle_SignedByWithoutItsSignature_IsMismatch()
    {
        TrustManifest manifest = TwoPolicyKeyManifest();
        byte[] bundle = """{"version":5,"signed_by":"pol-test-2"}"""u8.ToArray();
        var ex = Assert.Throws<TrustVerificationException>(() => DelegatedVerifier.Verify(DelegatedKind.PolicyBundle,
            manifest, bundle, TrustTestSupport.Sign(bundle, "pol-test-1"), 0, TrustTestSupport.VectorNow));
        Assert.Equal(TrustFailure.SignerMismatch, ex.Failure);
    }

    /// <summary>When persisting fails the chain stays at the previous version and can retry.</summary>
    [Fact]
    public void AcceptNext_PersistFailure_LeavesChainUnchanged()
    {
        TrustChain chain = TrustTestSupport.ChainTo(1);
        Assert.Throws<IOException>(() => chain.AcceptNext(TrustTestSupport.Envelope("v2"), TrustTestSupport.VectorNow,
            _ => throw new IOException("disk full")));
        Assert.Equal(1, chain.Current.Version);

        chain.AcceptNext(TrustTestSupport.Envelope("v2"), TrustTestSupport.VectorNow, _ => { });
        Assert.Equal(2, chain.Current.Version);
    }

    /// <summary>A backup pin that is present but not a string is malformed, not silently ignored.</summary>
    [Fact]
    public void NonStringBackupPin_IsMalformed()
    {
        string json = TrustTestSupport.ManifestJson(2).Replace("\"tls_pins\":{", "\"tls_pins\":{\"backup\":5,", StringComparison.Ordinal);
        var ex = Assert.Throws<TrustVerificationException>(() => ManifestParser.ParseManifest(Encoding.UTF8.GetBytes(json)));
        Assert.Equal(TrustFailure.Malformed, ex.Failure);
    }

    /// <summary>Base64 with non-zero unused bits has a second spelling and is refused.</summary>
    [Theory]
    [InlineData("QUJDRB==")]
    [InlineData("QUJDREV=")]
    public void NonCanonicalBase64_IsRejected(string value)
    {
        Assert.Throws<TrustVerificationException>(() => P256.DecodeBase64Strict(value));
        Assert.Equal("ABCD"u8.ToArray(), P256.DecodeBase64Strict("QUJDRA=="));
    }

    /// <summary>A leaf issued by an intermediate under the pinned CA verifies; the intermediate alone is not an anchor.</summary>
    [Fact]
    public void Tls_IntermediateChain_IsAccepted()
    {
        DateTimeOffset now = DateTimeOffset.UtcNow;
        using var rootKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using X509Certificate2 root = CaRequest("CN=DLP Test Root", rootKey, pathLength: 1).CreateSelfSigned(now.AddDays(-1), now.AddYears(5));

        using var midKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using X509Certificate2 midPublic = CaRequest("CN=DLP Test Issuing", midKey, pathLength: 0)
            .Create(root, now.AddDays(-1), now.AddYears(4), RandomNumberGenerator.GetBytes(16));
        using X509Certificate2 mid = midPublic.CopyWithPrivateKey(midKey);

        using var leafKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var leafRequest = new CertificateRequest("CN=dlp.example.test", leafKey, HashAlgorithmName.SHA256);
        var san = new SubjectAlternativeNameBuilder();
        san.AddDnsName("dlp.example.test");
        leafRequest.CertificateExtensions.Add(san.Build());
        leafRequest.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([new Oid("1.3.6.1.5.5.7.3.1")], false));
        using X509Certificate2 leaf = leafRequest.Create(mid, now.AddDays(-1), now.AddYears(1), RandomNumberGenerator.GetBytes(16));

        var rootPin = new TlsPins(TlsPinValidator.ComputePin(root), null);
        Assert.True(TlsPinValidator.Validate(leaf, [midPublic, root], rootPin, "dlp.example.test", now));
        Assert.False(TlsPinValidator.Validate(leaf, [midPublic], rootPin, "dlp.example.test", now));
    }

    /// <summary>Manifest listing an expired pol-test-1 and a valid pol-test-2.</summary>
    /// <returns>Parsed manifest.</returns>
    private static TrustManifest TwoPolicyKeyManifest()
    {
        string json = TrustTestSupport.ManifestJson(2, policyKeyExpires: "2026-01-01T00:00:00Z").Replace(
            "\"policy_signing_keys\":[",
            $$"""
            "policy_signing_keys":[{"id":"pol-test-2","pub":"{{TrustTestSupport.PublicKey("pol-test-2")}}","expires":"2029-01-01T00:00:00Z"},
            """,
            StringComparison.Ordinal);
        return ManifestParser.ParseManifest(Encoding.UTF8.GetBytes(json));
    }

    /// <summary>Certificate request for a CA with the given path length.</summary>
    /// <param name="subject">Subject name.</param>
    /// <param name="key">CA key.</param>
    /// <param name="pathLength">Path length constraint.</param>
    /// <returns>Request.</returns>
    private static CertificateRequest CaRequest(string subject, ECDsa key, int pathLength)
    {
        var request = new CertificateRequest(subject, key, HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, true, pathLength, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
        request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(request.PublicKey, false));
        return request;
    }
}
