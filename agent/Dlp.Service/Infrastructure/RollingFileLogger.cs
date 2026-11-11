// Dlp.Service / Infrastructure/RollingFileLogger.cs
// Purpose: minimal rolling file logger (IMPL-DLP-01 A3: "Event Log and rolling file logging")
// written in-house so that no logging library outside REV7.2 section 18 is added. One file per
// day, a new file when 10 MB is reached, at most 14 files kept under %ProgramData%\Dlp\logs.
// Security: control characters in messages are escaped so a crafted file name cannot forge log
// lines (log injection); callers must never log content, extracted text or unmasked identifiers.

using System.Globalization;
using System.Text;
using Microsoft.Extensions.Logging;

namespace Dlp.Service.Infrastructure;

/// <summary>Logger provider that writes to rolling files.</summary>
[ProviderAlias("RollingFile")]
public sealed class RollingFileLoggerProvider : ILoggerProvider
{
    private const long MaxFileBytes = 10L * 1024 * 1024;
    private const int MaxFiles = 14;

    private readonly string _directory;
    private readonly Lock _gate = new();
    private StreamWriter? _writer;
    private string? _currentPath;
    private bool _disposed;

    /// <summary>Creates the provider.</summary>
    /// <param name="directory">Log directory (created if missing).</param>
    public RollingFileLoggerProvider(string directory)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(directory);
        _directory = directory;
    }

    /// <inheritdoc />
    public ILogger CreateLogger(string categoryName) => new FileLogger(this, categoryName);

    /// <inheritdoc />
    public void Dispose()
    {
        lock (_gate)
        {
            _disposed = true;
            _writer?.Dispose();
            _writer = null;
        }
    }

    /// <summary>Writes one formatted line, rolling the file when needed. Never throws.</summary>
    /// <param name="line">Complete log line without trailing newline.</param>
    internal void Write(string line)
    {
        lock (_gate)
        {
            if (_disposed)
            {
                return;
            }

            try
            {
                EnsureWriter();
                _writer!.WriteLine(line);
            }
            catch (IOException)
            {
                // Logging must never take the service down; the Event Log still receives entries.
                _writer?.Dispose();
                _writer = null;
            }
            catch (UnauthorizedAccessException)
            {
                _writer?.Dispose();
                _writer = null;
            }
        }
    }

    /// <summary>Opens the file for today, or a new one when the size limit is reached.</summary>
    private void EnsureWriter()
    {
        string day = DateTime.UtcNow.ToString("yyyyMMdd", CultureInfo.InvariantCulture);
        if (_writer is not null && _currentPath is not null
            && Path.GetFileName(_currentPath).Contains(day, StringComparison.Ordinal)
            && _writer.BaseStream.Length < MaxFileBytes)
        {
            return;
        }

        _writer?.Dispose();
        Directory.CreateDirectory(_directory);
        int index = 0;
        string path;
        do
        {
            path = Path.Combine(_directory, string.Create(CultureInfo.InvariantCulture, $"dlp-{day}-{index:D2}.log"));
            index++;
        }
        while (File.Exists(path) && new FileInfo(path).Length >= MaxFileBytes);

        var stream = new FileStream(path, FileMode.Append, FileAccess.Write, FileShare.Read);
        _writer = new StreamWriter(stream, new UTF8Encoding(false)) { AutoFlush = true };
        _currentPath = path;
        PruneOldFiles();
    }

    /// <summary>Deletes the oldest log files beyond <see cref="MaxFiles"/>.</summary>
    private void PruneOldFiles()
    {
        FileInfo[] files = new DirectoryInfo(_directory).GetFiles("dlp-*.log");
        foreach (FileInfo old in files.OrderByDescending(f => f.Name, StringComparer.Ordinal).Skip(MaxFiles))
        {
            try
            {
                old.Delete();
            }
            catch (IOException)
            {
                // A file still open elsewhere is retried at the next roll.
            }
        }
    }

    /// <summary>Escapes CR, LF and other control characters so each entry stays on one line.</summary>
    /// <param name="value">Raw message.</param>
    /// <returns>Sanitised message.</returns>
    internal static string Sanitize(string value)
    {
        var builder = new StringBuilder(value.Length);
        foreach (char c in value)
        {
            if (char.IsControl(c))
            {
                builder.Append(CultureInfo.InvariantCulture, $"\\u{(int)c:X4}");
            }
            else
            {
                builder.Append(c);
            }
        }

        return builder.ToString();
    }

    /// <summary>Logger instance bound to one category.</summary>
    private sealed class FileLogger(RollingFileLoggerProvider provider, string category) : ILogger
    {
        /// <inheritdoc />
        public IDisposable? BeginScope<TState>(TState state)
            where TState : notnull => null;

        /// <inheritdoc />
        public bool IsEnabled(LogLevel logLevel) => logLevel >= LogLevel.Information;

        /// <inheritdoc />
        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception,
            Func<TState, Exception?, string> formatter)
        {
            if (!IsEnabled(logLevel))
            {
                return;
            }

            string message = Sanitize(formatter(state, exception));
            string error = exception is null ? string.Empty : " | " + Sanitize(exception.GetType().FullName ?? "Exception");
            provider.Write(string.Create(CultureInfo.InvariantCulture,
                $"{DateTime.UtcNow:yyyy-MM-ddTHH:mm:ss.fffZ} [{logLevel}] {eventId.Id} {category}: {message}{error}"));
        }
    }
}
