namespace Spoke.Vigil;

/// <summary>Read-only view of one registry hive (offline file or live).</summary>
public interface IRegistryView
{
    bool KeyExists(string path);
    IReadOnlyList<string> SubKeyNames(string path);
    IReadOnlyList<string> ValueNames(string path);
    /// <summary>The value's data (string, int, long, byte[]) or null when the key or value is not there.</summary>
    object? GetValue(string path, string name);
    DateTime? LastWriteUtc(string path);
}

public sealed record UserProfile(string Name, string ProfileDir, IRegistryView? Hive);

/// <summary>
/// The Windows being checked: a switched-off installation under a drive (offline) or the running one (live).
/// Checks only read; nothing here writes to the target.
/// </summary>
public interface IWindowsTarget
{
    bool IsLive { get; }
    string Description { get; }
    /// <summary>Root folder of the Windows drive, e.g. D:\ (offline) or C:\ (live).</summary>
    string Root { get; }
    /// <summary>HKLM\SOFTWARE. CurrentControlSet in <see cref="System"/> paths is resolved for the offline hive.</summary>
    IRegistryView? Software { get; }
    IRegistryView? System { get; }
    IReadOnlyList<UserProfile> Users { get; }
    /// <summary>Messages about hives or files that could not be read.</summary>
    IReadOnlyList<string> Problems { get; }
}
