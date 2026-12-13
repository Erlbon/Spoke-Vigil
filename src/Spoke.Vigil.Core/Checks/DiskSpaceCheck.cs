using System.Globalization;

namespace Spoke.Vigil;

/// <summary>One drive's capacity and free space.</summary>
public sealed record DriveReading(string Name, long FreeBytes, long TotalBytes, bool IsRemovable = false);

public interface IDiskSpaceSource
{
    /// <summary>Drives to judge for this target. Anything that could not be read goes into <paramref name="notes"/>.</summary>
    IReadOnlyList<DriveReading> Read(IWindowsTarget target, List<string> notes);
}

/// <summary>
/// 1769 &amp; 2506A: Vigil owns the low-disk thresholds and plain-words warnings (under 10 % free = LookAtThis,
/// under 5 % free = Suspicious). Works both live (all local fixed and removable drives, never network drives, 1784C)
/// and offline (the target drive). Read-only: never deletes or cleans anything itself.
/// </summary>
public sealed class DiskSpaceCheck : ICheck
{
    private const string Area = "Storage space";
    public const double YellowBelowPercent = 10.0;
    public const double RedBelowPercent = 5.0;

    private readonly IDiskSpaceSource _source;

    public DiskSpaceCheck() : this(new SystemDiskSpaceSource()) { }
    public DiskSpaceCheck(IDiskSpaceSource source) { _source = source; }

    public string Name => Area;

    public IEnumerable<Finding> Run(IWindowsTarget target, CheckContext ctx)
    {
        foreach (var d in _source.Read(target, ctx.Notes))
        {
            var f = Judge(d);
            if (f != null) yield return f;
        }
    }

    /// <summary>Pure threshold judgment (1769). Returns null when the drive has at least 10 % free or invalid size.</summary>
    public static Finding? Judge(DriveReading d)
    {
        if (d.TotalBytes <= 0 || d.FreeBytes < 0) return null;
        var pct = d.FreeBytes * 100.0 / d.TotalBytes;
        if (pct >= YellowBelowPercent) return null;

        var drive = d.Name.TrimEnd('\\');
        var id = "disk." + new string(drive.ToLowerInvariant().Where(char.IsLetterOrDigit).ToArray());
        var pctText = pct.ToString("0.#", CultureInfo.InvariantCulture);
        var freeText = FormatBytes(d.FreeBytes);
        var totalText = FormatBytes(d.TotalBytes);

        if (pct < RedBelowPercent)
        {
            return new Finding(
                id,
                Area,
                Mark.Suspicious,
                $"{drive} is almost full ({pctText} % free)",
                $"{freeText} free of {totalText}. Free up space soon so Windows and programs keep working.",
                d.Name,
                null);
        }

        return new Finding(
            id,
            Area,
            Mark.LookAtThis,
            $"{drive} is low on space ({pctText} % free)",
            $"{freeText} free of {totalText}. Clean up temporary files or check what is using space.",
            d.Name,
            null);
    }

    public static string FormatBytes(long bytes)
    {
        string[] units = { "B", "KB", "MB", "GB", "TB" };
        double v = bytes;
        var i = 0;
        while (v >= 1024 && i < units.Length - 1) { v /= 1024; i++; }
        return v.ToString(i >= 3 ? "0.#" : "0", CultureInfo.InvariantCulture) + " " + units[i];
    }
}

public sealed class SystemDiskSpaceSource : IDiskSpaceSource
{
    public IReadOnlyList<DriveReading> Read(IWindowsTarget target, List<string> notes)
    {
        var list = new List<DriveReading>();
        try
        {
            if (target.IsLive)
            {
                // Fixed drives and USB disks, never network drives (1784C).
                foreach (var d in DriveInfo.GetDrives())
                {
                    if (d.DriveType != DriveType.Fixed && d.DriveType != DriveType.Removable) continue;
                    try
                    {
                        if (!d.IsReady) continue;
                        list.Add(new DriveReading(d.Name, d.AvailableFreeSpace, d.TotalSize, d.DriveType == DriveType.Removable));
                    }
                    catch (Exception e) { notes.Add($"Storage space: could not read {d.Name} ({e.GetType().Name}: {e.Message})"); }
                }
            }
            else if (!string.IsNullOrWhiteSpace(target.Root))
            {
                var root = Path.GetPathRoot(Path.GetFullPath(target.Root));
                if (!string.IsNullOrEmpty(root) && root.Length >= 2 && root[1] == ':')
                {
                    var d = new DriveInfo(root);
                    if (d.IsReady)
                        list.Add(new DriveReading(d.Name, d.AvailableFreeSpace, d.TotalSize, d.DriveType == DriveType.Removable));
                }
            }
        }
        catch (Exception e)
        {
            notes.Add($"Storage space: drives could not be read ({e.GetType().Name}: {e.Message})");
        }
        return list;
    }
}
