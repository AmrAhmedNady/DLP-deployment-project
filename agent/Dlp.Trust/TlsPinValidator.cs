// Dlp.Trust / TlsPinValidator.cs
// Purpose: server certificate validation against the CA pins in the trusted manifest (REV7.2 3.1,
// 6.5.1 rule 5). The manifest carries only the SHA-256 of each CA's SubjectPublicKeyInfo, so the
// server must present the CA certificate in its chain (docs/contracts/agent-server-crypto.md, C2).
// The validator finds the presented certificate whose SPKI hash equals the current or backup pin,
// uses it as the only trust anchor (CustomRootTrust, the Windows root store is never consulted)
// and builds the chain from the leaf. Used by ServerLink (build step A6).
// Security: fails closed on every error; no revocation lookups because the private CA publishes
// no CRL (revocation of devices and certificates is handled by manifest rotation).

using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace Dlp.Trust;

/// <summary>Validates a server TLS chain against manifest pins.</summary>
public static class TlsPinValidator
{
    private const string PinPrefix = "sha256/";

    /// <summary>
    /// Computes the pin of a certificate: <c>sha256/</c> followed by the base64 SHA-256 of its
    /// DER SubjectPublicKeyInfo. This is the format stored in <c>tls_pins</c>.
    /// </summary>
    /// <param name="certificate">CA certificate.</param>
    /// <returns>Pin string.</returns>
    public static string ComputePin(X509Certificate2 certificate)
    {
        ArgumentNullException.ThrowIfNull(certificate);
        byte[] spki = certificate.PublicKey.ExportSubjectPublicKeyInfo();
        return PinPrefix + Convert.ToBase64String(SHA256.HashData(spki));
    }

    /// <summary>
    /// Returns true when <paramref name="leaf"/> chains to a presented CA certificate whose pin is
    /// the current or backup pin, and the leaf is valid for <paramref name="hostName"/> at
    /// <paramref name="now"/>.
    /// </summary>
    /// <param name="leaf">Server certificate.</param>
    /// <param name="presented">Additional certificates sent by the server (must include the CA).</param>
    /// <param name="pins">Pins from the trusted manifest.</param>
    /// <param name="hostName">Host name the agent connected to (from SERVERURL).</param>
    /// <param name="now">Validation time.</param>
    /// <returns>True only if every check passes.</returns>
    public static bool Validate(
        X509Certificate2 leaf,
        IEnumerable<X509Certificate2> presented,
        TlsPins pins,
        string hostName,
        DateTimeOffset now)
    {
        ArgumentNullException.ThrowIfNull(leaf);
        ArgumentNullException.ThrowIfNull(presented);
        ArgumentNullException.ThrowIfNull(pins);
        if (string.IsNullOrWhiteSpace(hostName) || !leaf.MatchesHostname(hostName))
        {
            return false;
        }

        var certificates = presented.ToList();
        try
        {
            foreach (X509Certificate2 candidate in certificates)
            {
                string pin = ComputePin(candidate);
                bool pinned = string.Equals(pin, pins.Current, StringComparison.Ordinal)
                    || (pins.Backup is not null && string.Equals(pin, pins.Backup, StringComparison.Ordinal));
                if (pinned && ChainsTo(leaf, candidate, certificates, now))
                {
                    return true;
                }
            }
        }
        catch (CryptographicException)
        {
            return false;
        }

        return false;
    }

    /// <summary>
    /// Builds the chain from <paramref name="leaf"/> with <paramref name="anchor"/> as the only
    /// trusted root and requires a fully valid chain ending at that anchor. The other presented
    /// certificates are available as intermediates only; they never act as trust anchors.
    /// </summary>
    /// <param name="leaf">Server certificate.</param>
    /// <param name="anchor">Pinned CA certificate.</param>
    /// <param name="presented">All certificates sent by the server.</param>
    /// <param name="now">Validation time.</param>
    /// <returns>True when the chain is valid and terminates at the anchor.</returns>
    private static bool ChainsTo(
        X509Certificate2 leaf, X509Certificate2 anchor, List<X509Certificate2> presented, DateTimeOffset now)
    {
        using var chain = new X509Chain();
        chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
        chain.ChainPolicy.CustomTrustStore.Add(anchor);
        foreach (X509Certificate2 certificate in presented)
        {
            if (!ReferenceEquals(certificate, anchor))
            {
                chain.ChainPolicy.ExtraStore.Add(certificate);
            }
        }

        chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
        chain.ChainPolicy.VerificationTime = now.UtcDateTime;
        chain.ChainPolicy.DisableCertificateDownloads = true;
        chain.ChainPolicy.ApplicationPolicy.Add(new Oid("1.3.6.1.5.5.7.3.1")); // serverAuth EKU

        if (!chain.Build(leaf))
        {
            return false;
        }

        X509ChainElement root = chain.ChainElements[^1];
        return root.Certificate.RawDataMemory.Span.SequenceEqual(anchor.RawDataMemory.Span);
    }
}
