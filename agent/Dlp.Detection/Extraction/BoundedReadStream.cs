// Dlp.Detection / Extraction/BoundedReadStream.cs
// Purpose: read-only stream wrapper that throws once more than a fixed number of bytes has been
// read. Used around decompressed archive entries because declared sizes in ZIP headers can lie
// (zip bomb defence; REV7.2 4.1 "decompressed-size ceiling 200 MB").

namespace Dlp.Detection.Extraction;

/// <summary>Thrown when a bounded stream exceeds its byte limit.</summary>
public sealed class ExtractionLimitException : Exception
{
    /// <summary>Creates the exception.</summary>
    public ExtractionLimitException()
        : base("Decompression limit exceeded.")
    {
    }

    /// <summary>Creates the exception with a message.</summary>
    /// <param name="message">Description.</param>
    public ExtractionLimitException(string message)
        : base(message)
    {
    }

    /// <summary>Creates the exception with a message and inner exception.</summary>
    /// <param name="message">Description.</param>
    /// <param name="innerException">Cause.</param>
    public ExtractionLimitException(string message, Exception innerException)
        : base(message, innerException)
    {
    }
}

/// <summary>Forward-only stream that enforces a maximum number of bytes read.</summary>
internal sealed class BoundedReadStream : Stream
{
    private readonly Stream _inner;
    private readonly long _limit;
    private long _read;

    /// <summary>Wraps <paramref name="inner"/> with a byte limit.</summary>
    /// <param name="inner">Stream to read from (owned by the caller).</param>
    /// <param name="limit">Maximum bytes that may be read.</param>
    public BoundedReadStream(Stream inner, long limit)
    {
        _inner = inner;
        _limit = limit;
    }

    /// <summary>Bytes read so far.</summary>
    public long BytesRead => _read;

    /// <inheritdoc />
    public override bool CanRead => true;

    /// <inheritdoc />
    public override bool CanSeek => false;

    /// <inheritdoc />
    public override bool CanWrite => false;

    /// <inheritdoc />
    public override long Length => throw new NotSupportedException();

    /// <inheritdoc />
    public override long Position
    {
        get => _read;
        set => throw new NotSupportedException();
    }

    /// <inheritdoc />
    public override int Read(byte[] buffer, int offset, int count) => Read(buffer.AsSpan(offset, count));

    /// <summary>Reads and enforces the limit.</summary>
    /// <param name="buffer">Destination.</param>
    /// <returns>Bytes read.</returns>
    /// <exception cref="ExtractionLimitException">When the limit is exceeded.</exception>
    public override int Read(Span<byte> buffer)
    {
        int n = _inner.Read(buffer);
        _read += n;
        if (_read > _limit)
        {
            throw new ExtractionLimitException();
        }

        return n;
    }

    /// <inheritdoc />
    public override void Flush()
    {
    }

    /// <inheritdoc />
    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

    /// <inheritdoc />
    public override void SetLength(long value) => throw new NotSupportedException();

    /// <inheritdoc />
    public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
}
