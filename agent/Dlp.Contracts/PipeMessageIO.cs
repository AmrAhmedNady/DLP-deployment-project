// Dlp.Contracts / PipeMessageIO.cs
// Purpose: reads and writes one protobuf message per message-mode named-pipe message, for the
// helper pipe (IMPL A.2) and the admin pipe (dlpctl).
// Security: every read is bounded (default 1 MiB) so a hostile or buggy peer cannot make the
// SYSTEM service allocate unbounded memory; oversize messages abort the connection.

using System.IO.Pipes;
using Google.Protobuf;

namespace Dlp.Contracts;

/// <summary>Raised when a pipe message is larger than the permitted maximum.</summary>
public sealed class PipeMessageTooLargeException : IOException
{
    /// <summary>Creates the exception.</summary>
    public PipeMessageTooLargeException()
        : base("Pipe message exceeds the maximum size.")
    {
    }

    /// <summary>Creates the exception with a message.</summary>
    /// <param name="message">Description.</param>
    public PipeMessageTooLargeException(string message)
        : base(message)
    {
    }

    /// <summary>Creates the exception with a message and cause.</summary>
    /// <param name="message">Description.</param>
    /// <param name="innerException">Cause.</param>
    public PipeMessageTooLargeException(string message, Exception innerException)
        : base(message, innerException)
    {
    }
}

/// <summary>Message-mode pipe framing helpers.</summary>
public static class PipeMessageIO
{
    /// <summary>Default maximum size of one pipe message.</summary>
    public const int DefaultMaxMessageBytes = 1024 * 1024;

    /// <summary>
    /// Reads one complete pipe message and parses it with <paramref name="parser"/>.
    /// Returns null when the peer closed the pipe before sending anything.
    /// </summary>
    /// <typeparam name="T">Protobuf message type.</typeparam>
    /// <param name="pipe">Connected pipe in message read mode.</param>
    /// <param name="parser">Protobuf parser for <typeparamref name="T"/>.</param>
    /// <param name="maxBytes">Maximum accepted message size.</param>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <returns>The parsed message, or null at end of stream.</returns>
    /// <exception cref="PipeMessageTooLargeException">If the message exceeds <paramref name="maxBytes"/>.</exception>
    public static async Task<T?> ReadAsync<T>(
        PipeStream pipe, MessageParser<T> parser, int maxBytes, CancellationToken cancellationToken)
        where T : class, IMessage<T>
    {
        ArgumentNullException.ThrowIfNull(pipe);
        ArgumentNullException.ThrowIfNull(parser);

        using var buffer = new MemoryStream();
        byte[] chunk = new byte[4096];
        do
        {
            int read = await pipe.ReadAsync(chunk, cancellationToken).ConfigureAwait(false);
            if (read == 0)
            {
                return buffer.Length == 0 ? null : throw new EndOfStreamException("Pipe closed mid-message.");
            }

            if (buffer.Length + read > maxBytes)
            {
                throw new PipeMessageTooLargeException();
            }

            buffer.Write(chunk, 0, read);
        }
        while (!pipe.IsMessageComplete);

        buffer.Position = 0;
        return parser.ParseFrom(buffer);
    }

    /// <summary>Serialises <paramref name="message"/> and writes it as one pipe message.</summary>
    /// <param name="pipe">Connected pipe in message mode.</param>
    /// <param name="message">Message to send.</param>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <returns>A task that completes when the message has been written and flushed.</returns>
    public static async Task WriteAsync(PipeStream pipe, IMessage message, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(pipe);
        ArgumentNullException.ThrowIfNull(message);
        byte[] bytes = message.ToByteArray();
        if (bytes.Length > DefaultMaxMessageBytes)
        {
            throw new PipeMessageTooLargeException();
        }

        await pipe.WriteAsync(bytes, cancellationToken).ConfigureAwait(false);
        await pipe.FlushAsync(cancellationToken).ConfigureAwait(false);
    }
}
