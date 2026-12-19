using System.Management;
using System.Text.RegularExpressions;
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

    public IReadOnlyList<EventConsumer> EventConsumers
    {
        get
        {
            var queries = Wmi("SELECT Name, Query FROM __EventFilter").ToDictionary(o => Text(o, "Name"), o => Text(o, "Query"), StringComparer.OrdinalIgnoreCase);
            // a binding names both ends as object paths: ...:CommandLineEventConsumer.Name="x"
            var bindings = Wmi("SELECT Filter, Consumer FROM __FilterToConsumerBinding").Select(o => (Filter: Text(o, "Filter"), Consumer: Text(o, "Consumer"))).ToList();
            string? Trigger(string kind, string name)
            {
                var end = kind + ".Name=\"" + name + "\"";
                var bound = bindings.FirstOrDefault(b => b.Consumer.EndsWith(end, StringComparison.OrdinalIgnoreCase)).Filter;
                if (bound == null) return null;
                var filter = Regex.Match(bound, "Name=\"(.*)\"").Groups[1].Value;
                return queries.GetValueOrDefault(filter) ?? filter;
            }
            var list = new List<EventConsumer>();
            foreach (var o in Wmi("SELECT Name, CommandLineTemplate, ExecutablePath FROM CommandLineEventConsumer"))
            {
                string name = Text(o, "Name"), line = Text(o, "CommandLineTemplate"), exe = Text(o, "ExecutablePath");
                if (exe.Length > 0 && !line.Contains(Path.GetFileNameWithoutExtension(exe), StringComparison.OrdinalIgnoreCase)) line = ("\"" + exe + "\" " + line).Trim();
                list.Add(new EventConsumer(name, line, "", Trigger("CommandLineEventConsumer", name)));
            }
            foreach (var o in Wmi("SELECT Name, ScriptFileName, ScriptText FROM ActiveScriptEventConsumer"))
            {
                var name = Text(o, "Name");
                list.Add(new EventConsumer(name, Text(o, "ScriptFileName"), Text(o, "ScriptText"), Trigger("ActiveScriptEventConsumer", name)));
            }
            return list;
        }
    }

    private static List<ManagementObject> Wmi(string query)
    {
        using var searcher = new ManagementObjectSearcher(@"root\subscription", query);
        return searcher.Get().Cast<ManagementObject>().ToList();
    }

    private static string Text(ManagementObject o, string property) => o[property]?.ToString() ?? "";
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
