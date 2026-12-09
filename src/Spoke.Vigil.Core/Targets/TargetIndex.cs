namespace Spoke.Vigil;

/// <summary>One folder where programs live, with the file names directly inside it.</summary>
public sealed record ProgramFolder(string RelativePath, string Name, IReadOnlyList<string> Files);

/// <summary>
/// The program folders of a target, listed once: Program Files, Program Files (x86), ProgramData and each user's
/// AppData (Roaming, Local, Local\Programs). One level below the base folder, and two below Program Files and ProgramData
/// (Vendor\Product). Only names are read; no file is opened.
/// </summary>
public sealed class TargetIndex
{
    public IReadOnlyList<ProgramFolder> Folders { get; }

    private readonly string _root;

    public TargetIndex(IWindowsTarget target)
    {
        _root = target.Root;
        var list = new List<ProgramFolder>();
        var bases = new List<(string rel, int depth)>
        {
            ("Program Files", 2), ("Program Files (x86)", 2), ("ProgramData", 2),
        };
        foreach (var u in target.Users)
        {
            var home = Path.GetRelativePath(target.Root, u.ProfileDir);
            bases.Add((Path.Combine(home, "AppData", "Roaming"), 2));
            bases.Add((Path.Combine(home, "AppData", "Local"), 1));
            bases.Add((Path.Combine(home, "AppData", "Local", "Programs"), 1));
        }
        foreach (var (rel, depth) in bases) Walk(target.Root, rel, depth, list);
        Folders = list;
    }

    private static void Walk(string root, string rel, int depth, List<ProgramFolder> into)
    {
        var abs = Path.Combine(root, rel);
        if (depth == 0 || !Directory.Exists(abs)) return;
        IEnumerable<string> dirs;
        try { dirs = Directory.EnumerateDirectories(abs).ToList(); }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { return; }
        foreach (var d in dirs)
        {
            var name = Path.GetFileName(d);
            var childRel = Path.Combine(rel, name);
            List<string> files;
            try { files = Directory.EnumerateFiles(d).Select(f => Path.GetFileName(f)).ToList(); }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException) { files = new(); }
            into.Add(new ProgramFolder(childRel, name, files));
            Walk(root, childRel, depth - 1, into);
        }
    }

    /// <summary>Folders whose name is in <paramref name="folderNames"/>, or that directly hold one of <paramref name="exeNames"/>.</summary>
    public IEnumerable<(ProgramFolder folder, string why)> Find(IEnumerable<string> folderNames, IEnumerable<string> exeNames)
    {
        var names = folderNames.Where(n => !n.Contains('<')).ToList();   // "<prefix>" placeholders cannot be matched
        // an entry with a backslash is a path from the drive root (Windows\System32\MPK): look at that place directly
        foreach (var p in names.Where(n => n.Contains('\\')))
        {
            var rel = p.Trim('\\');
            if (Directory.Exists(Path.Combine(_root, rel))) yield return (new ProgramFolder(rel, Path.GetFileName(rel), Array.Empty<string>()), "folder " + rel);
        }
        var fn = new HashSet<string>(names.Where(n => !n.Contains('\\')), StringComparer.OrdinalIgnoreCase);
        var ex = new HashSet<string>(exeNames, StringComparer.OrdinalIgnoreCase);
        foreach (var f in Folders)
        {
            if (fn.Contains(f.Name)) { yield return (f, "folder " + f.Name); continue; }
            var hit = f.Files.FirstOrDefault(x => ex.Contains(x));
            if (hit != null) yield return (f, "file " + hit);
        }
    }

    public static IReadOnlySet<string> ServiceNames(IWindowsTarget target)
    {
        var set = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        if (target.System == null) return set;
        foreach (var n in target.System.SubKeyNames(@"CurrentControlSet\Services")) set.Add(n);
        return set;
    }
}
