// Dlp.Detection / Extraction/CfbInspector.cs
// Purpose: minimal read-only inspection of OLE compound files ([MS-CFB]). Password-protected
// DOCX/XLSX/PPTX files are not ZIPs: Office wraps the encrypted package in a compound file with an
// "EncryptedPackage" stream ([MS-OFFCRYPTO] 2.3.4). Such files must be reported Encrypted-archive,
// not classified Internal as an unsupported legacy format.
// Security: only the header, the FAT sectors that cover the directory chain, and the directory
// sectors are read. Every sector number is bounds-checked against the stream length and every loop
// has a fixed upper bound, so a hostile file cannot cause unbounded reads or cycles.

using System.Buffers.Binary;
using System.Text;

namespace Dlp.Detection.Extraction;

/// <summary>Inspects OLE compound files without parsing their streams.</summary>
internal static class CfbInspector
{
    private const int HeaderSize = 512;
    private const int DirectoryEntrySize = 128;
    private const int HeaderDifatEntries = 109;
    private const uint MaxRegularSector = 0xFFFFFFFA;
    private const byte StreamObject = 2;

    /// <summary>Upper bound on directory sectors walked (a real document has a handful).</summary>
    private const int MaxDirectorySectors = 4096;

    /// <summary>Upper bound on DIFAT sectors followed.</summary>
    private const int MaxDifatSectors = 1024;

    private static readonly byte[] EncryptedPackageName = Encoding.Unicode.GetBytes("EncryptedPackage\0");

    /// <summary>
    /// Returns true when the compound file contains an <c>EncryptedPackage</c> stream. Malformed
    /// files return false (they are then reported as an unsupported format). The stream position
    /// is restored to 0.
    /// </summary>
    /// <param name="content">Seekable stream that starts with the CFB signature.</param>
    /// <returns>True for an encrypted Office Open XML document.</returns>
    public static bool IsEncryptedOfficeDocument(Stream content)
    {
        ArgumentNullException.ThrowIfNull(content);
        try
        {
            return ContainsStream(content, EncryptedPackageName);
        }
        catch (EndOfStreamException)
        {
            return false;
        }
        finally
        {
            content.Position = 0;
        }
    }

    /// <summary>Walks the directory chain looking for a stream entry with the given UTF-16LE name.</summary>
    /// <param name="content">Compound file.</param>
    /// <param name="name">UTF-16LE name including the terminating NUL.</param>
    /// <returns>True when found.</returns>
    private static bool ContainsStream(Stream content, byte[] name)
    {
        if (content.Length < HeaderSize)
        {
            return false;
        }

        byte[] header = new byte[HeaderSize];
        content.Position = 0;
        content.ReadExactly(header);

        ushort sectorShift = BinaryPrimitives.ReadUInt16LittleEndian(header.AsSpan(0x1E));
        if (sectorShift is not (9 or 12))
        {
            return false;
        }

        int sectorSize = 1 << sectorShift;
        uint fatSectorCount = BinaryPrimitives.ReadUInt32LittleEndian(header.AsSpan(0x2C));
        uint directorySector = BinaryPrimitives.ReadUInt32LittleEndian(header.AsSpan(0x30));
        uint difatSector = BinaryPrimitives.ReadUInt32LittleEndian(header.AsSpan(0x44));

        List<uint>? fatSectors = ReadFatSectorList(content, header, sectorSize, fatSectorCount, difatSector);
        if (fatSectors is null)
        {
            return false;
        }

        byte[] sector = new byte[sectorSize];
        int entriesPerFatSector = sectorSize / sizeof(uint);
        uint current = directorySector;
        for (int walked = 0; walked < MaxDirectorySectors && current <= MaxRegularSector; walked++)
        {
            if (!TryReadSector(content, current, sector))
            {
                return false;
            }

            for (int offset = 0; offset + DirectoryEntrySize <= sectorSize; offset += DirectoryEntrySize)
            {
                ReadOnlySpan<byte> entry = sector.AsSpan(offset, DirectoryEntrySize);
                ushort nameLength = BinaryPrimitives.ReadUInt16LittleEndian(entry[0x40..]);
                if (entry[0x42] == StreamObject && nameLength == name.Length && entry[..name.Length].SequenceEqual(name))
                {
                    return true;
                }
            }

            int fatIndex = (int)(current / (uint)entriesPerFatSector);
            if (fatIndex >= fatSectors.Count || !TryReadSector(content, fatSectors[fatIndex], sector))
            {
                return false;
            }

            current = BinaryPrimitives.ReadUInt32LittleEndian(
                sector.AsSpan((int)(current % (uint)entriesPerFatSector) * sizeof(uint)));
        }

        return false;
    }

    /// <summary>Collects the FAT sector numbers from the header DIFAT and the DIFAT chain.</summary>
    /// <param name="content">Compound file.</param>
    /// <param name="header">Header bytes.</param>
    /// <param name="sectorSize">Sector size.</param>
    /// <param name="fatSectorCount">Declared number of FAT sectors.</param>
    /// <param name="difatSector">First DIFAT sector.</param>
    /// <returns>FAT sector list, or null when the file is malformed.</returns>
    private static List<uint>? ReadFatSectorList(
        Stream content, byte[] header, int sectorSize, uint fatSectorCount, uint difatSector)
    {
        long maxSectors = content.Length / sectorSize;
        if (fatSectorCount > maxSectors)
        {
            return null;
        }

        var fatSectors = new List<uint>((int)fatSectorCount);
        for (int i = 0; i < HeaderDifatEntries && fatSectors.Count < fatSectorCount; i++)
        {
            fatSectors.Add(BinaryPrimitives.ReadUInt32LittleEndian(header.AsSpan(0x4C + (i * sizeof(uint)))));
        }

        byte[] sector = new byte[sectorSize];
        int perDifat = (sectorSize / sizeof(uint)) - 1;
        for (int walked = 0; fatSectors.Count < fatSectorCount && difatSector <= MaxRegularSector; walked++)
        {
            if (walked >= MaxDifatSectors || !TryReadSector(content, difatSector, sector))
            {
                return null;
            }

            for (int i = 0; i < perDifat && fatSectors.Count < fatSectorCount; i++)
            {
                fatSectors.Add(BinaryPrimitives.ReadUInt32LittleEndian(sector.AsSpan(i * sizeof(uint))));
            }

            difatSector = BinaryPrimitives.ReadUInt32LittleEndian(sector.AsSpan(perDifat * sizeof(uint)));
        }

        return fatSectors;
    }

    /// <summary>Reads one regular sector; false when it lies outside the stream.</summary>
    /// <param name="content">Compound file.</param>
    /// <param name="sectorNumber">Sector number.</param>
    /// <param name="buffer">Destination of exactly one sector.</param>
    /// <returns>True when read.</returns>
    private static bool TryReadSector(Stream content, uint sectorNumber, byte[] buffer)
    {
        if (sectorNumber > MaxRegularSector)
        {
            return false;
        }

        long offset = ((long)sectorNumber + 1) * buffer.Length;
        if (offset + buffer.Length > content.Length)
        {
            return false;
        }

        content.Position = offset;
        content.ReadExactly(buffer);
        return true;
    }
}
