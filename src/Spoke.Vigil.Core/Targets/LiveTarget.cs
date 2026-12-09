using Microsoft.Win32;

namespace Spoke.Vigil;

/// <summary>The running Windows: HKLM and the current user's HKCU, read-only.</summary>
public sealed class LiveTarget : IWindowsTarget
{
    private readonly List<UserProfile> _users = new();

    public LiveTarget()
    {
        Root = Path.GetPathRoot(Environment.GetFolderPath(Environment.SpecialFolder.Windows)) ?? @"C:\";
        Software = new LiveRegistryView(Microsoft.Win32.Registry.LocalMachine, "SOFTWARE");
        System = new LiveRegistryView(Microsoft.Win32.Registry.LocalMachine, "SYSTEM");
        var profile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        _users.Add(new UserProfile(Environment.UserName, profile, new LiveRegistryView(Microsoft.Win32.Registry.CurrentUser, "")));
        Problems = new[] { "Live mode reads this user's registry only; other users' hives are not loaded." };
    }

    public bool IsLive => true;
    public string Description => "this PC";
    public string Root { get; }
    public IRegistryView? Software { get; }
    public IRegistryView? System { get; }
    public IReadOnlyList<UserProfile> Users => _users;
    public IReadOnlyList<string> Problems { get; }
}

public sealed class LiveRegistryView : IRegistryView
{
    private readonly RegistryKey _root;
    private readonly string _prefix;

    public LiveRegistryView(RegistryKey root, string prefix) { _root = root; _prefix = prefix; }

    private string Full(string path) => _prefix.Length == 0 ? path : (path.Length == 0 ? _prefix : _prefix + "\\" + path);

    private RegistryKey? Open(string path)
    {
        try { return _root.OpenSubKey(Full(path), false); }
        catch (Exception e) when (e is System.Security.SecurityException or UnauthorizedAccessException or IOException) { return null; }
    }

    public bool KeyExists(string path) { using var k = Open(path); return k != null; }

    public IReadOnlyList<string> SubKeyNames(string path)
    {
        using var k = Open(path);
        return k == null ? Array.Empty<string>() : k.GetSubKeyNames();
    }

    public IReadOnlyList<string> ValueNames(string path)
    {
        using var k = Open(path);
        return k == null ? Array.Empty<string>() : k.GetValueNames();
    }

    public object? GetValue(string path, string name)
    {
        using var k = Open(path);
        return k?.GetValue(name, null, RegistryValueOptions.DoNotExpandEnvironmentNames);
    }

    public DateTime? LastWriteUtc(string path) => null; // the .NET registry API does not expose it
}
