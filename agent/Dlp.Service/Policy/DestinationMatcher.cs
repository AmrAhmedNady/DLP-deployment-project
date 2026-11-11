// Dlp.Service / Policy/DestinationMatcher.cs
// Purpose: sanctioned-destination matching (REV7.2 5.1: "The agent allows and audits uploads to the
// sanctioned destinations listed in the bundle for the file's label"). A destination matches an
// entry when its host equals the entry or is a subdomain of it.
// Security: hosts are compared after IDN (punycode) normalisation, lower-casing and trailing-dot
// removal, on label boundaries only, so "drive.google.com.evil.example" or "evildrive.google.com"
// never match "drive.google.com". Anything that is not a valid host fails closed (no match).

using System.Globalization;

namespace Dlp.Service.Policy;

/// <summary>Host matching for sanctioned destinations.</summary>
public static class DestinationMatcher
{
    private static readonly IdnMapping Idn = new() { AllowUnassigned = false, UseStd3AsciiRules = true };

    /// <summary>
    /// Normalises a bundle entry (a bare domain such as <c>drive.google.com</c>). Returns null if
    /// the entry is not a valid DNS name.
    /// </summary>
    /// <param name="entry">Domain from the bundle.</param>
    /// <returns>Lower-case ASCII domain, or null.</returns>
    public static string? NormalizeDomainEntry(string entry)
    {
        ArgumentNullException.ThrowIfNull(entry);
        return NormalizeHost(entry);
    }

    /// <summary>
    /// Returns true when <paramref name="destination"/> (a URL or bare host) is one of
    /// <paramref name="sanctionedDomains"/> or a subdomain of one.
    /// </summary>
    /// <param name="destination">Destination URL or host reported by Chrome.</param>
    /// <param name="sanctionedDomains">Normalised domains from the bundle.</param>
    /// <returns>True on a match.</returns>
    public static bool IsSanctioned(string? destination, IReadOnlyList<string> sanctionedDomains)
    {
        ArgumentNullException.ThrowIfNull(sanctionedDomains);
        string? host = ExtractHost(destination);
        if (host is null)
        {
            return false;
        }

        foreach (string domain in sanctionedDomains)
        {
            if (host.Equals(domain, StringComparison.Ordinal)
                || (host.Length > domain.Length
                    && host.EndsWith(domain, StringComparison.Ordinal)
                    && host[host.Length - domain.Length - 1] == '.'))
            {
                return true;
            }
        }

        return false;
    }

    /// <summary>Extracts and normalises the host from a URL or a bare host name.</summary>
    /// <param name="destination">URL or host.</param>
    /// <returns>Normalised host or null.</returns>
    internal static string? ExtractHost(string? destination)
    {
        if (string.IsNullOrWhiteSpace(destination))
        {
            return null;
        }

        if (Uri.TryCreate(destination, UriKind.Absolute, out Uri? uri) && !string.IsNullOrEmpty(uri.Host))
        {
            return uri.Scheme is "https" or "http" ? NormalizeHost(uri.IdnHost) : null;
        }

        return NormalizeHost(destination);
    }

    /// <summary>IDN-normalises, lower-cases and validates a host name.</summary>
    /// <param name="host">Raw host.</param>
    /// <returns>Normalised host or null if invalid.</returns>
    private static string? NormalizeHost(string host)
    {
        string trimmed = host.Trim().TrimEnd('.');
        if (trimmed.Length is 0 or > 253)
        {
            return null;
        }

        try
        {
            string ascii = Idn.GetAscii(trimmed).ToLowerInvariant();
            return Uri.CheckHostName(ascii) == UriHostNameType.Dns ? ascii : null;
        }
        catch (ArgumentException)
        {
            return null;
        }
    }
}
