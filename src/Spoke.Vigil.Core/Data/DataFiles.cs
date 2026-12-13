using System.Reflection;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Spoke.Vigil;

/// <summary>An entry of the list of known monitoring programs (2500A). Every entry carries the public page it comes from.</summary>
public sealed class MonitoringEntry
{
    public string Id { get; set; } = "";
    public string Name { get; set; } = "";
    public string Vendor { get; set; } = "";
    public string Kind { get; set; } = "";
    public List<string> ExeNames { get; set; } = new();
    public List<string> FolderNames { get; set; } = new();
    public List<string> ServiceNames { get; set; } = new();
    public string Source { get; set; } = "";
    public string SourceNote { get; set; } = "";
}

public sealed class RegistryProbe
{
    public string Hive { get; set; } = "";
    public string Path { get; set; } = "";
    public string Value { get; set; } = "";
    public string Meaning { get; set; } = "";
}

/// <summary>An entry of "Ways into this PC" (2501B): a remote-control program or one of Windows' own doors.</summary>
public sealed class RemoteAccessEntry
{
    public string Id { get; set; } = "";
    public string Name { get; set; } = "";
    public string Kind { get; set; } = "";
    public List<string> ExeNames { get; set; } = new();
    public List<string> FolderNames { get; set; } = new();
    public List<string> ServiceNames { get; set; } = new();
    public List<RegistryProbe> Registry { get; set; } = new();
    public string Source { get; set; } = "";
    public string SourceNote { get; set; } = "";
}

/// <summary>The trusted root certificates Windows itself knows (from Microsoft's own list, see the file's "source").</summary>
public sealed class WindowsRoots
{
    public string Source { get; set; } = "";
    public string Generated { get; set; } = "";
    public List<string> Thumbprints { get; set; } = new();
}

public static class DataFiles
{
    private static readonly JsonSerializerOptions Options = new()
    {
        PropertyNameCaseInsensitive = true,
        ReadCommentHandling = JsonCommentHandling.Skip,
        Converters = { new JsonStringEnumConverter() },
    };

    public static List<MonitoringEntry> MonitoringList() => Load<List<MonitoringEntry>>("monitoring-list.json") ?? new();
    public static List<RemoteAccessEntry> RemoteAccessList() => Load<List<RemoteAccessEntry>>("remote-access-list.json") ?? new();

    /// <summary>Microsoft's Windows Update list plus the roots Windows itself requires, which that list does not all hold.</summary>
    public static WindowsRoots WindowsRootList()
    {
        var roots = Load<WindowsRoots>("windows-roots.json") ?? new();
        var required = Load<WindowsRoots>("windows-required-roots.json") ?? new();
        roots.Thumbprints = roots.Thumbprints.Union(required.Thumbprints).ToList();
        return roots;
    }

    public static T? Parse<T>(string json) => JsonSerializer.Deserialize<T>(json, Options);

    private static T? Load<T>(string file)
    {
        using var s = typeof(DataFiles).Assembly.GetManifestResourceStream("Spoke.Vigil.Data." + file)
            ?? throw new InvalidOperationException("Embedded data file missing: " + file);
        return JsonSerializer.Deserialize<T>(s, Options);
    }
}
