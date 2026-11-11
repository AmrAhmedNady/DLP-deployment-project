// Dlp.Service / Monitoring/VolumeCatalog.cs
// Purpose: the volumes the agent watches: fixed volumes (change journal when NTFS/ReFS, initial
// scan) and removable volumes (FileSystemWatcher plus an inventory on arrival, IMPL A5).
// Network drives and optical media are not watched.

namespace Dlp.Service.Monitoring;

/// <summary>One mounted volume.</summary>
/// <param name="Root">Root directory ("C:\").</param>
/// <param name="Removable">True for USB and other removable media.</param>
/// <param name="HasJournal">True when the file system has a change journal (NTFS, ReFS).</param>
public sealed record VolumeInfo(string Root, bool Removable, bool HasJournal);

/// <summary>Lists mounted volumes.</summary>
public interface IVolumeCatalog
{
    /// <summary>Returns the ready fixed and removable volumes.</summary>
    /// <returns>Volumes.</returns>
    IReadOnlyList<VolumeInfo> GetVolumes();
}

/// <summary>Volumes from <see cref="DriveInfo"/>.</summary>
public sealed class SystemVolumeCatalog : IVolumeCatalog
{
    /// <inheritdoc />
    public IReadOnlyList<VolumeInfo> GetVolumes()
    {
        var volumes = new List<VolumeInfo>();
        foreach (DriveInfo drive in DriveInfo.GetDrives())
        {
            try
            {
                if (drive.DriveType is not (DriveType.Fixed or DriveType.Removable) || !drive.IsReady)
                {
                    continue;
                }

                bool journal = drive.DriveFormat is "NTFS" or "ReFS";
                volumes.Add(new VolumeInfo(drive.RootDirectory.FullName, drive.DriveType == DriveType.Removable, journal));
            }
            catch (IOException)
            {
                // The medium was removed between enumeration and query.
            }
            catch (UnauthorizedAccessException)
            {
            }
        }

        return volumes;
    }
}
