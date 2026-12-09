using Registry;

namespace Spoke.Vigil;

/// <summary>A switched-off Windows under a drive root, read from its files and hives. Never writes to it.</summary>
public sealed class OfflineTarget : IWindowsTarget, IDisposable
{
    private readonly string _scratch;
    private readonly List<string> _problems = new();
    private readonly List<UserProfile> _users = new();

    public OfflineTarget(string root, string? scratchRoot = null)
    {
        Root = Path.GetFullPath(root);
        _scratch = Path.Combine(scratchRoot ?? Path.GetTempPath(), "SpokeVigil-" + Guid.NewGuid().ToString("N"));
        var config = Path.Combine(Root, "Windows", "System32", "config");
        if (!Directory.Exists(config))
            throw new DirectoryNotFoundException("No Windows found under " + Root + " (Windows\\System32\\config is missing)");
        Software = OpenHive(Path.Combine(config, "SOFTWARE"), false);
        System = OpenHive(Path.Combine(config, "SYSTEM"), true);

        var usersDir = Path.Combine(Root, "Users");
        if (Directory.Exists(usersDir))
        {
            foreach (var dir in Directory.EnumerateDirectories(usersDir).OrderBy(d => d, StringComparer.OrdinalIgnoreCase))
            {
                var name = Path.GetFileName(dir);
                if (name.Equals("Public", StringComparison.OrdinalIgnoreCase) || name.Equals("All Users", StringComparison.OrdinalIgnoreCase)
                    || name.Equals("Default User", StringComparison.OrdinalIgnoreCase)) continue;
                var nt = Path.Combine(dir, "NTUSER.DAT");
                _users.Add(new UserProfile(name, dir, File.Exists(nt) ? OpenHive(nt, false) : null));
            }
        }
    }

    private IRegistryView? OpenHive(string path, bool isSystem)
    {
        if (!File.Exists(path)) { _problems.Add(Path.GetFileName(path) + ": not found at " + Rel(path)); return null; }
        try
        {
            var view = HiveRegistryView.Open(path, _scratch, isSystem, out var problem);
            if (problem != null) _problems.Add(problem);
            return view;
        }
        catch (Exception e)
        {
            _problems.Add(Path.GetFileName(path) + ": could not be read (" + e.GetType().Name + ": " + e.Message + ")");
            return null;
        }
    }

    private string Rel(string p) => Path.GetRelativePath(Root, p);

    public bool IsLive => false;
    public string Description => Root;
    public string Root { get; }
    public IRegistryView? Software { get; }
    public IRegistryView? System { get; }
    public IReadOnlyList<UserProfile> Users => _users;
    public IReadOnlyList<string> Problems => _problems;

    public void Dispose()
    {
        try { if (Directory.Exists(_scratch)) Directory.Delete(_scratch, true); } catch (IOException) { } catch (UnauthorizedAccessException) { }
    }
}
