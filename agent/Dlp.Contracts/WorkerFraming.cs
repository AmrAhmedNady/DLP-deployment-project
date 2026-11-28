// Dlp.Contracts / WorkerFraming.cs
// Purpose: byte-stream framing for the worker protocol (contracts/worker.proto): a little-endian
// u32 length before each protobuf message, and the raw file bytes after the job header.
// Security: both sides bound every length before allocating; the service reads at most
// MaxResultBytes from a possibly compromised worker, and the worker refuses oversized jobs.

using System.Buffers.Binary;
using Dlp.Contracts.Worker;
using Google.Protobuf;

namespace Dlp.Contracts;

/// <summary>Framing helpers for WorkerJob / WorkerResult over stdin and stdout.</summary>
public static class WorkerFraming
{
    /// <summary>Maximum serialised job header (canary lists can hold up to 10 000 hashes).</summary>
    public const int MaxJobHeaderBytes = 2 * 1024 * 1024;

    /// <summary>Maximum serialised result.</summary>
    public const int MaxResultBytes = 64 * 1024;

    /// <summary>Hard ceiling on file bytes the worker accepts (the service limit must not exceed it).</summary>
    public const long MaxContentBytes = 128L * 1024 * 1024;

    /// <summary>Worker exit code: result written.</summary>
    public const int ExitOk = 0;

    /// <summary>Worker exit code: the job could not be read (protocol error).</summary>
    public const int ExitBadJob = 4;

    /// <summary>Worker exit code: memory limit reached (OutOfMemoryException).</summary>
    public const int ExitResourceLimit = 3;

    /// <summary>Writes the job header and the file content.</summary>
    /// <param name="output">Worker stdin.</param>
    /// <param name="job">Header; <c>ContentLength</c> must equal <paramref name="content"/> length.</param>
    /// <param name="content">Exact file bytes.</param>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <returns>A task completing when everything is written and flushed.</returns>
    public static async Task WriteJobAsync(Stream output, WorkerJob job, ReadOnlyMemory<byte> content, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(output);
        ArgumentNullException.ThrowIfNull(job);
        if (job.ContentLength != content.Length)
        {
            throw new ArgumentException("ContentLength must match the content.", nameof(job));
        }

        await WriteJobHeaderAsync(output, job, cancellationToken).ConfigureAwait(false);
        await output.WriteAsync(content, cancellationToken).ConfigureAwait(false);
        await output.FlushAsync(cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// Writes only the job header; the caller then streams exactly <c>ContentLength</c> bytes, so
    /// large files never have to be held in memory by the sender.
    /// </summary>
    /// <param name="output">Worker stdin.</param>
    /// <param name="job">Header.</param>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <returns>A task completing when the header is written.</returns>
    public static Task WriteJobHeaderAsync(Stream output, WorkerJob job, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(output);
        ArgumentNullException.ThrowIfNull(job);
        if (job.ContentLength < 0 || job.ContentLength > MaxContentBytes)
        {
            throw new ArgumentException("ContentLength is out of range.", nameof(job));
        }

        return WriteMessageAsync(output, job, MaxJobHeaderBytes, cancellationToken);
    }

    /// <summary>Reads the job header and exactly <c>ContentLength</c> content bytes.</summary>
    /// <param name="input">Worker stdin.</param>
    /// <param name="maxContentBytes">Largest content accepted.</param>
    /// <returns>Header and content.</returns>
    /// <exception cref="InvalidDataException">On a bad length or truncated input.</exception>
    public static (WorkerJob Job, byte[] Content) ReadJob(Stream input, long maxContentBytes)
    {
        ArgumentNullException.ThrowIfNull(input);
        WorkerJob job = WorkerJob.Parser.ParseFrom(ReadFrame(input, MaxJobHeaderBytes));
        if (job.ContentLength < 0 || job.ContentLength > maxContentBytes || job.ContentLength > Array.MaxLength)
        {
            throw new InvalidDataException("Job content length out of range.");
        }

        byte[] content = new byte[job.ContentLength];
        input.ReadExactly(content);
        return (job, content);
    }

    /// <summary>Writes one result frame.</summary>
    /// <param name="output">Worker stdout.</param>
    /// <param name="result">Result.</param>
    public static void WriteResult(Stream output, WorkerResult result)
    {
        ArgumentNullException.ThrowIfNull(output);
        ArgumentNullException.ThrowIfNull(result);
        byte[] bytes = result.ToByteArray();
        if (bytes.Length > MaxResultBytes)
        {
            throw new InvalidDataException("Result exceeds the maximum size.");
        }

        Span<byte> prefix = stackalloc byte[sizeof(uint)];
        BinaryPrimitives.WriteUInt32LittleEndian(prefix, (uint)bytes.Length);
        output.Write(prefix);
        output.Write(bytes);
        output.Flush();
    }

    /// <summary>Reads one result frame.</summary>
    /// <param name="input">Worker stdout.</param>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <returns>The parsed result.</returns>
    /// <exception cref="InvalidDataException">On a bad length or truncated output.</exception>
    public static async Task<WorkerResult> ReadResultAsync(Stream input, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(input);
        byte[] prefix = new byte[sizeof(uint)];
        await ReadExactlyAsync(input, prefix, cancellationToken).ConfigureAwait(false);
        uint length = BinaryPrimitives.ReadUInt32LittleEndian(prefix);
        if (length > MaxResultBytes)
        {
            throw new InvalidDataException("Result frame too large.");
        }

        byte[] body = new byte[length];
        await ReadExactlyAsync(input, body, cancellationToken).ConfigureAwait(false);
        try
        {
            return WorkerResult.Parser.ParseFrom(body);
        }
        catch (InvalidProtocolBufferException ex)
        {
            throw new InvalidDataException("Result frame is not a valid WorkerResult.", ex);
        }
    }

    /// <summary>Writes a length-prefixed message.</summary>
    /// <param name="output">Stream.</param>
    /// <param name="message">Message.</param>
    /// <param name="maxBytes">Size limit.</param>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <returns>A task.</returns>
    private static async Task WriteMessageAsync(Stream output, IMessage message, int maxBytes, CancellationToken cancellationToken)
    {
        byte[] bytes = message.ToByteArray();
        if (bytes.Length > maxBytes)
        {
            throw new InvalidDataException("Message exceeds the maximum size.");
        }

        byte[] prefix = new byte[sizeof(uint)];
        BinaryPrimitives.WriteUInt32LittleEndian(prefix, (uint)bytes.Length);
        await output.WriteAsync(prefix, cancellationToken).ConfigureAwait(false);
        await output.WriteAsync(bytes, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Reads a length-prefixed frame synchronously.</summary>
    /// <param name="input">Stream.</param>
    /// <param name="maxBytes">Size limit.</param>
    /// <returns>Frame body.</returns>
    private static byte[] ReadFrame(Stream input, int maxBytes)
    {
        Span<byte> prefix = stackalloc byte[sizeof(uint)];
        try
        {
            input.ReadExactly(prefix);
            uint length = BinaryPrimitives.ReadUInt32LittleEndian(prefix);
            if (length > maxBytes)
            {
                throw new InvalidDataException("Frame too large.");
            }

            byte[] body = new byte[length];
            input.ReadExactly(body);
            return body;
        }
        catch (EndOfStreamException ex)
        {
            throw new InvalidDataException("Truncated frame.", ex);
        }
    }

    /// <summary>Reads exactly <paramref name="buffer"/>.Length bytes.</summary>
    /// <param name="input">Stream.</param>
    /// <param name="buffer">Destination.</param>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <returns>A task.</returns>
    private static async Task ReadExactlyAsync(Stream input, byte[] buffer, CancellationToken cancellationToken)
    {
        try
        {
            await input.ReadExactlyAsync(buffer, cancellationToken).ConfigureAwait(false);
        }
        catch (EndOfStreamException ex)
        {
            throw new InvalidDataException("Truncated frame.", ex);
        }
    }
}
