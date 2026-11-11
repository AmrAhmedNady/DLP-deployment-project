// Dlp.Trust / TrustErrors.cs
// Purpose: typed verification failures. Every rejection carries a machine-readable reason so the
// service can log a precise Event Log entry ("trust manifest rejected: threshold not met") and
// tests can assert the exact rule that fired.

namespace Dlp.Trust;

/// <summary>Reason a manifest, bundle or release was rejected.</summary>
public enum TrustFailure
{
    /// <summary>Bytes are not valid JSON or required fields are missing or invalid.</summary>
    Malformed,

    /// <summary>File exceeds the size limit for its type.</summary>
    TooLarge,

    /// <summary>Fewer than threshold valid signatures from distinct trusted root keys.</summary>
    ThresholdNotMet,

    /// <summary>Manifest version is not exactly current + 1 (chain walking rule).</summary>
    VersionNotNext,

    /// <summary>Bundle or release version is not strictly greater than the installed one.</summary>
    Downgrade,

    /// <summary>Manifest has already expired at acceptance time.</summary>
    ManifestExpired,

    /// <summary>The currently trusted manifest is expired, so new bundles and releases are frozen.</summary>
    TrustedManifestExpired,

    /// <summary>No valid signature from a delegated key listed in the trusted manifest.</summary>
    UnknownSigner,

    /// <summary>The delegated signing key has expired.</summary>
    SigningKeyExpired,

    /// <summary>The <c>signed_by</c> field does not match the key that produced the signature.</summary>
    SignerMismatch,
}

/// <summary>Raised when trust material fails verification.</summary>
public sealed class TrustVerificationException : Exception
{
    /// <summary>Creates the exception.</summary>
    public TrustVerificationException()
        : this(TrustFailure.Malformed, "Trust verification failed.")
    {
    }

    /// <summary>Creates the exception with a message.</summary>
    /// <param name="message">Description.</param>
    public TrustVerificationException(string message)
        : this(TrustFailure.Malformed, message)
    {
    }

    /// <summary>Creates the exception with a message and cause.</summary>
    /// <param name="message">Description.</param>
    /// <param name="innerException">Cause.</param>
    public TrustVerificationException(string message, Exception innerException)
        : base(message, innerException)
    {
        Failure = TrustFailure.Malformed;
    }

    /// <summary>Creates the exception with a typed reason.</summary>
    /// <param name="failure">Rule that failed.</param>
    /// <param name="message">Human-readable detail (must not contain key material).</param>
    public TrustVerificationException(TrustFailure failure, string message)
        : base(message)
    {
        Failure = failure;
    }

    /// <summary>The rule that failed.</summary>
    public TrustFailure Failure { get; }
}
