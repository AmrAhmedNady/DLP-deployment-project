// Dlp.Service / Monitoring/UsnRecordParser.cs
// Purpose: parses the output buffer of FSCTL_READ_USN_JOURNAL (an 8-byte next USN followed by
// USN_RECORD_V2 or USN_RECORD_V3 entries) into managed records.
// Security: the buffer comes from the kernel, but a parsing bug here would run as SYSTEM on every
// file change, so every length and offset is checked against the record and the buffer, and
// parsing stops at the first inconsistent record instead of guessing.

using System.Buffers.Binary;
using System.Runtime.InteropServices;

namespace Dlp.Service.Monitoring;

/// <summary>One change-journal record.</summary>
/// <param name="FileId">File reference (8 bytes for v2, 16 bytes for v3).</param>
/// <param name="Usn">USN of this record.</param>
/// <param name="Reason">USN_REASON_* flags.</param>
/// <param name="Attributes">File attributes.</param>
/// <param name="FileName">File name (no directory).</param>
public sealed record UsnRecord(byte[] FileId, long Usn, uint Reason, uint Attributes, string FileName);

/// <summary>USN_REASON_* values used by the monitor.</summary>
public static class UsnReasons
{
    /// <summary>USN_REASON_DATA_OVERWRITE.</summary>
    public const uint DataOverwrite = 0x0000_0001;

    /// <summary>USN_REASON_DATA_EXTEND.</summary>
    public const uint DataExtend = 0x0000_0002;

    /// <summary>USN_REASON_DATA_TRUNCATION.</summary>
    public const uint DataTruncation = 0x0000_0004;

    /// <summary>USN_REASON_FILE_CREATE.</summary>
    public const uint FileCreate = 0x0000_0100;

    /// <summary>USN_REASON_FILE_DELETE.</summary>
    public const uint FileDelete = 0x0000_0200;

    /// <summary>USN_REASON_RENAME_NEW_NAME (also a move into a monitored folder).</summary>
    public const uint RenameNewName = 0x0000_2000;

    /// <summary>USN_REASON_STREAM_CHANGE (alternate data stream added or removed).</summary>
    public const uint StreamChange = 0x0020_0000;

    /// <summary>USN_REASON_CLOSE.</summary>
    public const uint Close = 0x8000_0000;

    /// <summary>Reasons that mean the content, name or location of a file changed.</summary>
    public const uint ContentOrName = DataOverwrite | DataExtend | DataTruncation | FileCreate | RenameNewName | StreamChange;

    /// <summary>Mask passed to FSCTL_READ_USN_JOURNAL.</summary>
    public const uint Monitored = ContentOrName | FileDelete | Close;
}

/// <summary>Bounds-checked USN buffer parser.</summary>
public static class UsnRecordParser
{
    private const int V2HeaderBytes = 60;
    private const int V3HeaderBytes = 76;
    private const int MaxFileNameBytes = 255 * 2;

    /// <summary>Parses one FSCTL_READ_USN_JOURNAL output buffer.</summary>
    /// <param name="buffer">Bytes returned by the call.</param>
    /// <param name="nextUsn">USN to continue from (first 8 bytes).</param>
    /// <param name="records">Parsed records, in order.</param>
    /// <returns>False when the buffer was inconsistent; records up to that point are still returned.</returns>
    public static bool TryParse(ReadOnlySpan<byte> buffer, out long nextUsn, out List<UsnRecord> records)
    {
        records = [];
        nextUsn = 0;
        if (buffer.Length < sizeof(long))
        {
            return false;
        }

        nextUsn = BinaryPrimitives.ReadInt64LittleEndian(buffer);
        int offset = sizeof(long);
        while (offset < buffer.Length)
        {
            ReadOnlySpan<byte> rest = buffer[offset..];
            if (rest.Length < 8)
            {
                return false;
            }

            uint length = BinaryPrimitives.ReadUInt32LittleEndian(rest);
            ushort major = BinaryPrimitives.ReadUInt16LittleEndian(rest[4..]);
            if (length < 8 || length > rest.Length || length % 8 != 0)
            {
                return false;
            }

            UsnRecord? record = major switch
            {
                2 => ParseV2(rest[..(int)length]),
                3 => ParseV3(rest[..(int)length]),
                _ => null,
            };
            if (record is null)
            {
                return false;
            }

            records.Add(record);
            offset += (int)length;
        }

        return true;
    }

    private static UsnRecord? ParseV2(ReadOnlySpan<byte> record)
    {
        if (record.Length < V2HeaderBytes)
        {
            return null;
        }

        string? name = ReadName(record, BinaryPrimitives.ReadUInt16LittleEndian(record[56..]),
            BinaryPrimitives.ReadUInt16LittleEndian(record[58..]), V2HeaderBytes);
        return name is null
            ? null
            : new UsnRecord(record.Slice(8, 8).ToArray(), BinaryPrimitives.ReadInt64LittleEndian(record[24..]),
                BinaryPrimitives.ReadUInt32LittleEndian(record[40..]), BinaryPrimitives.ReadUInt32LittleEndian(record[52..]), name);
    }

    private static UsnRecord? ParseV3(ReadOnlySpan<byte> record)
    {
        if (record.Length < V3HeaderBytes)
        {
            return null;
        }

        string? name = ReadName(record, BinaryPrimitives.ReadUInt16LittleEndian(record[72..]),
            BinaryPrimitives.ReadUInt16LittleEndian(record[74..]), V3HeaderBytes);
        return name is null
            ? null
            : new UsnRecord(record.Slice(8, 16).ToArray(), BinaryPrimitives.ReadInt64LittleEndian(record[40..]),
                BinaryPrimitives.ReadUInt32LittleEndian(record[56..]), BinaryPrimitives.ReadUInt32LittleEndian(record[68..]), name);
    }

    /// <summary>Reads the UTF-16 file name; null when its offset or length is out of bounds.</summary>
    private static string? ReadName(ReadOnlySpan<byte> record, ushort nameLength, ushort nameOffset, int headerBytes)
    {
        if (nameLength == 0 || nameLength % 2 != 0 || nameLength > MaxFileNameBytes
            || nameOffset < headerBytes || nameOffset + nameLength > record.Length)
        {
            return null;
        }

        return new string(MemoryMarshal.Cast<byte, char>(record.Slice(nameOffset, nameLength)));
    }
}
