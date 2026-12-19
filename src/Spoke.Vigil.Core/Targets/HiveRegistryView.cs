using System.Text;
using Registry;
using Registry.Abstractions;

namespace Spoke.Vigil;

/// <summary>An offline hive file read with the MIT-licensed "Registry" parser. Works on a scratch copy, never the original.</summary>
public sealed class HiveRegistryView : IRegistryView
{
    private readonly RegistryHive _hive;
    private readonly bool _isSystemHive;
    private string? _currentControlSet;

    public HiveRegistryView(RegistryHive hive, bool isSystemHive = false)
    {
        _hive = hive;
        _isSystemHive = isSystemHive;
    }

    /// <summary>Copies the hive (and its .LOG1/.LOG2) to the scratch folder, replays the logs if any, parses it.</summary>
    public static HiveRegistryView Open(string hivePath, string scratchDir, bool isSystemHive, out string? problem)
    {
        problem = null;
        Directory.CreateDirectory(scratchDir);
        var name = Path.GetFileName(hivePath);
        var copy = Path.Combine(scratchDir, Guid.NewGuid().ToString("N") + "_" + name);
        File.Copy(hivePath, copy, overwrite: true);
        var logs = new List<string>();
        foreach (var ext in new[] { ".LOG1", ".LOG2" })
        {
            var src = hivePath + ext;
            if (!File.Exists(src)) continue;
            var dst = copy + ext;
            File.Copy(src, dst, overwrite: true);
            logs.Add(dst);
        }
        var hive = new RegistryHive(copy) { RecoverDeleted = false, FlushRecordListsAfterParse = false };
        try
        {
            if (hive.Header.PrimarySequenceNumber != hive.Header.SecondarySequenceNumber && logs.Count > 0)
                hive.ProcessTransactionLogs(logs, true);
        }
        catch (Exception e) { problem = $"{name}: the hive's change log could not be replayed ({e.GetType().Name}); recent changes may be missing"; }
        hive.ParseHive();
        return new HiveRegistryView(hive, isSystemHive);
    }

    private string Map(string path)
    {
        path = path.Trim('\\');
        if (!_isSystemHive) return path;
        const string ccs = "CurrentControlSet";
        if (!path.StartsWith(ccs, StringComparison.OrdinalIgnoreCase)) return path;
        _currentControlSet ??= ResolveControlSet();
        return _currentControlSet + path.Substring(ccs.Length);
    }

    private string ResolveControlSet()
    {
        var select = _hive.GetKey("Select");
        var cur = select?.Values.FirstOrDefault(v => v.ValueName.Equals("Current", StringComparison.OrdinalIgnoreCase));
        if (cur != null && int.TryParse(cur.ValueData, out var n) && n > 0) return $"ControlSet{n:000}";
        return "ControlSet001";
    }

    public bool KeyExists(string path) => _hive.GetKey(Map(path)) != null;

    public IReadOnlyList<string> SubKeyNames(string path)
        => _hive.GetKey(Map(path))?.SubKeys.Select(k => k.KeyName).ToList() ?? new List<string>();

    public IReadOnlyList<string> ValueNames(string path)
        => _hive.GetKey(Map(path))?.Values.Select(v => v.ValueName == Unnamed ? "" : v.ValueName).ToList() ?? new List<string>();

    // the parser's name for a key's unnamed value; the live registry calls it ""
    private const string Unnamed = "(default)";

    public object? GetValue(string path, string name)
    {
        var key = _hive.GetKey(Map(path));
        var wanted = name.Length == 0 ? Unnamed : name;
        var v = key?.Values.FirstOrDefault(x => x.ValueName.Equals(wanted, StringComparison.OrdinalIgnoreCase));
        if (v == null) return null;
        switch (v.ValueType)
        {
            case "RegDword": return int.TryParse(v.ValueData, out var i) ? i : v.ValueData;
            case "RegQword": return long.TryParse(v.ValueData, out var l) ? l : v.ValueData;
            case "RegBinary": return v.ValueDataRaw;
            // ValueData joins the strings with spaces; they end at the first empty one
            case "RegMultiSz": return Encoding.Unicode.GetString(v.ValueDataRaw).Split("\0\0")[0].Split('\0', StringSplitOptions.RemoveEmptyEntries);
            default: return v.ValueData;
        }
    }

    public DateTime? LastWriteUtc(string path) => _hive.GetKey(Map(path))?.LastWriteTime?.UtcDateTime;
}
