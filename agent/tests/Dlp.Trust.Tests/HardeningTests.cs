// Dlp.Trust.Tests / HardeningTests.cs
// Purpose: parser and verifier hardening: one root cannot count twice, thresholds below two are
// refused, duplicate JSON keys and duplicate public keys are refused, base64 and timestamps have a
// single accepted spelling, size limits hold, and TLS pin validation fails closed.

using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace Dlp.Trust.Tests;

public class HardeningTests
{
    private static RootSet Roots => RootSet.Parse(TrustTestSupport.Read("roots.json"));

    /// <summary>Two signatures from the same root count once.</summary>
    [Fact]
    public void RepeatedRootSignature_CountsOnce()
    {
        byte[] manifest = Encoding.UTF8.GetBytes(TrustTestSupport.ManifestJson(2));
        var ex = Assert.Throws<TrustVerificationException>(
            () => ManifestVerifier.VerifyThreshold(Roots, manifest, TrustTestSupport.Sign(manifest, "r1", "r1")));
        Assert.Equal(TrustFailure.ThresholdNotMet, ex.Failure);
    }

    /// <summary>A signature by a key that is not a trusted root does not count.</summary>
    [Fact]
    public void NonRootSignature_DoesNotCount()
    {
        byte[] manifest = Encoding.UTF8.GetBytes(TrustTestSupport.ManifestJson(2));
        var ex = Assert.Throws<TrustVerificationException>(
            () => ManifestVerifier.VerifyThreshold(Roots, manifest, TrustTestSupport.Sign(manifest, "r1", "r4")));
        Assert.Equal(TrustFailure.ThresholdNotMet, ex.Failure);
    }

    /// <summary>A correctly signed manifest cannot lower the threshold to one.</summary>
    [Fact]
    public void ThresholdOne_IsRejected()
    {
        ManifestEnvelope env = TrustTestSupport.SignedManifest(TrustTestSupport.ManifestJson(2, threshold: 1), "r1", "r2");
        var ex = Assert.Throws<TrustVerificationException>(
            () => TrustTestSupport.ChainTo(1).AcceptNext(env, TrustTestSupport.VectorNow));
        Assert.Equal(TrustFailure.Malformed, ex.Failure);
    }

    /// <summary>A threshold larger than the root count is rejected (it would brick the chain).</summary>
    [Fact]
    public void ThresholdAboveRootCount_IsRejected()
    {
        ManifestEnvelope env = TrustTestSupport.SignedManifest(TrustTestSupport.ManifestJson(2, threshold: 4), "r1", "r2");
        Assert.Throws<TrustVerificationException>(() => TrustTestSupport.ChainTo(1).AcceptNext(env, TrustTestSupport.VectorNow));
    }

    /// <summary>Duplicate JSON properties are rejected even under valid signatures.</summary>
    [Fact]
    public void DuplicateProperty_IsRejected()
    {
        string json = TrustTestSupport.ManifestJson(2).Replace("\"version\":2,", "\"version\":2,\"version\":3,", StringComparison.Ordinal);
        ManifestEnvelope env = TrustTestSupport.SignedManifest(json, "r1", "r2");
        var ex = Assert.Throws<TrustVerificationException>(
            () => TrustTestSupport.ChainTo(1).AcceptNext(env, TrustTestSupport.VectorNow));
        Assert.Equal(TrustFailure.Malformed, ex.Failure);
    }

    /// <summary>The same public key listed under two ids cannot fake a threshold.</summary>
    [Fact]
    public void DuplicatePublicKey_IsRejected()
    {
        string r1 = TrustTestSupport.PublicKey("r1");
        byte[] roots = Encoding.UTF8.GetBytes($$"""{"threshold":2,"roots":[{"id":"a","pub":"{{r1}}"},{"id":"b","pub":"{{r1}}"}]}""");
        var ex = Assert.Throws<TrustVerificationException>(() => RootSet.Parse(roots));
        Assert.Equal(TrustFailure.Malformed, ex.Failure);
    }

    /// <summary>Timestamps must be UTC with a literal Z.</summary>
    [Theory]
    [InlineData("2029-01-01T02:00:00+02:00")]
    [InlineData("2029-01-01 00:00:00Z")]
    [InlineData("2029-01-01")]
    public void NonUtcTimestamp_IsRejected(string expires)
    {
        ManifestEnvelope env = TrustTestSupport.SignedManifest(TrustTestSupport.ManifestJson(2, expires: expires), "r1", "r2");
        var ex = Assert.Throws<TrustVerificationException>(
            () => TrustTestSupport.ChainTo(1).AcceptNext(env, TrustTestSupport.VectorNow));
        Assert.Equal(TrustFailure.Malformed, ex.Failure);
    }

    /// <summary>Base64 must be strict.</summary>
    [Theory]
    [InlineData("QUJD\nRA==")]
    [InlineData("QUJDRA")]
    [InlineData("")]
    public void LooseBase64_IsRejected(string value) =>
        Assert.Throws<TrustVerificationException>(() => P256.DecodeBase64Strict(value));

    /// <summary>Signatures of the wrong length never verify and never throw.</summary>
    [Fact]
    public void WrongLengthSignature_IsFalse()
    {
        byte[] spki = Convert.FromBase64String(TrustTestSupport.PublicKey("r1"));
        Assert.False(P256.Verify(spki, "data"u8, new byte[63]));
        Assert.False(P256.Verify(spki, "data"u8, new byte[65]));
    }

    /// <summary>Non-P-256 keys are refused.</summary>
    [Fact]
    public void P384Key_IsRejected()
    {
        using var p384 = ECDsa.Create(ECCurve.NamedCurves.nistP384);
        Assert.Throws<TrustVerificationException>(() => P256.ValidatePublicKey(p384.ExportSubjectPublicKeyInfo()));
    }

    /// <summary>Oversized manifests are refused before any signature work.</summary>
    [Fact]
    public void OversizedManifest_IsRejected()
    {
        byte[] big = new byte[ManifestParser.MaxManifestBytes + 1];
        var ex = Assert.Throws<TrustVerificationException>(
            () => ManifestVerifier.VerifyThreshold(Roots, big, TrustTestSupport.Read("v1/trust.sig")));
        Assert.Equal(TrustFailure.TooLarge, ex.Failure);
    }

    /// <summary>A bundle signed by a valid key but with a non-object root is malformed, not accepted.</summary>
    [Fact]
    public void BundleWithArrayRoot_IsMalformed()
    {
        byte[] bundle = "[1,2,3]"u8.ToArray();
        TrustManifest v1 = TrustTestSupport.ChainTo(1).Current;
        var ex = Assert.Throws<TrustVerificationException>(() => DelegatedVerifier.Verify(DelegatedKind.PolicyBundle, v1,
            bundle, TrustTestSupport.Sign(bundle, "pol-test-1"), 0, TrustTestSupport.VectorNow));
        Assert.Equal(TrustFailure.Malformed, ex.Failure);
    }

    /// <summary>TLS: a leaf issued by the pinned CA for the right host is accepted; backup pin also works.</summary>
    [Fact]
    public void Tls_PinnedChain_IsAccepted()
    {
        using TestPki pki = TestPki.Create("dlp.example.test");
        string pin = TlsPinValidator.ComputePin(pki.Ca);
        DateTimeOffset now = DateTimeOffset.UtcNow;

        Assert.True(TlsPinValidator.Validate(pki.Leaf, [pki.Ca], new TlsPins(pin, null), "dlp.example.test", now));
        Assert.True(TlsPinValidator.Validate(pki.Leaf, [pki.Ca], new TlsPins(OtherPin, pin), "dlp.example.test", now));
    }

    /// <summary>TLS: wrong pin, wrong host, expired leaf, missing CA and foreign issuer all fail.</summary>
    [Fact]
    public void Tls_FailsClosed()
    {
        using TestPki pki = TestPki.Create("dlp.example.test");
        using TestPki other = TestPki.Create("dlp.example.test");
        var pins = new TlsPins(TlsPinValidator.ComputePin(pki.Ca), null);
        DateTimeOffset now = DateTimeOffset.UtcNow;

        Assert.False(TlsPinValidator.Validate(pki.Leaf, [pki.Ca], new TlsPins(OtherPin, null), "dlp.example.test", now));
        Assert.False(TlsPinValidator.Validate(pki.Leaf, [pki.Ca], pins, "evil.example.test", now));
        Assert.False(TlsPinValidator.Validate(pki.Leaf, [pki.Ca], pins, "dlp.example.test", now.AddYears(3)));
        Assert.False(TlsPinValidator.Validate(pki.Leaf, [], pins, "dlp.example.test", now));
        Assert.False(TlsPinValidator.Validate(other.Leaf, [pki.Ca], pins, "dlp.example.test", now));
    }

    private const string OtherPin = "sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";

    /// <summary>Throw-away CA and server certificate generated per test.</summary>
    private sealed class TestPki : IDisposable
    {
        private TestPki(X509Certificate2 ca, X509Certificate2 leaf)
        {
            Ca = ca;
            Leaf = leaf;
        }

        public X509Certificate2 Ca { get; }

        public X509Certificate2 Leaf { get; }

        public static TestPki Create(string host)
        {
            DateTimeOffset now = DateTimeOffset.UtcNow;
            using var caKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            var caRequest = new CertificateRequest("CN=DLP Test CA", caKey, HashAlgorithmName.SHA256);
            caRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
            caRequest.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
            X509Certificate2 ca = caRequest.CreateSelfSigned(now.AddDays(-1), now.AddYears(5));

            using var leafKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            var leafRequest = new CertificateRequest("CN=" + host, leafKey, HashAlgorithmName.SHA256);
            var san = new SubjectAlternativeNameBuilder();
            san.AddDnsName(host);
            leafRequest.CertificateExtensions.Add(san.Build());
            leafRequest.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([new Oid("1.3.6.1.5.5.7.3.1")], false));
            leafRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, false));
            byte[] serial = RandomNumberGenerator.GetBytes(16);
            using X509Certificate2 issued = leafRequest.Create(ca, now.AddDays(-1), now.AddYears(1), serial);
            X509Certificate2 leaf = X509CertificateLoader.LoadCertificate(issued.RawData);
            return new TestPki(ca, leaf);
        }

        public void Dispose()
        {
            Ca.Dispose();
            Leaf.Dispose();
        }
    }
}
