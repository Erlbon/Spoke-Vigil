using System.Text.Json.Serialization;

namespace Spoke.Vigil;

/// <summary>The marks Ianitor's Startup doctor already uses, plus Known (something we set up ourselves).</summary>
[JsonConverter(typeof(JsonStringEnumConverter))]
public enum Mark
{
    Known = 0,
    LooksFine = 1,
    LookAtThis = 2,
    Suspicious = 3,
}

/// <summary>One thing Vigil wants the person to know about, in plain words.</summary>
public sealed record Finding(
    string Id,          // stable id of the check or list entry, for example "spy.refog"
    string Area,        // "Spyware", "Ways into this PC", "Certificates"
    Mark Mark,
    string Title,
    string Reason,      // plain words
    string? Where,      // the path, service or registry key that was seen (target-relative)
    string? Source,     // the public page behind a list entry, when there is one
    TurnOffKey? Off = null)   // for a startup entry on a live PC: what a caller needs to switch it off (Vigil itself never writes)
{
    /// <summary>The parts of Reason, one text each, so that a caller can translate them.</summary>
    public IReadOnlyList<string> Reasons { get; init; } = new[] { Reason };

    /// <summary>A finding whose Reason is these parts, with a space between them.</summary>
    public static Finding Of(string id, string area, Mark mark, string title, IReadOnlyList<string> reasons, string? where, string? source, TurnOffKey? off = null)
        => new(id, area, mark, title, string.Join(" ", reasons), where, source, off) { Reasons = reasons };
}

/// <summary>
/// Where a startup entry lives, so a caller can switch it off and undo that. Kind is "run-value" (Where is the
/// registry key, "HKLM\SOFTWARE\..." or "HKCU\Software\...", Name the value), "startup-file" (Where the file),
/// "service" (Where the service name, Name its Start value now), "task" (Where the task's path),
/// "proxy" (Where the HKCU Internet Settings key, Name the value: ProxyEnable or AutoConfigURL),
/// "extension-folder" (Where the Chrome or Edge extension's folder) or "extension-file" (Where the Firefox add-on's file).
/// </summary>
public sealed record TurnOffKey(string Kind, string Where, string? Name = null);

public sealed record VigilReport(
    string Mode,                    // "offline" or "live"
    string Target,                  // the drive or "this PC"
    DateTimeOffset At,
    IReadOnlyList<string> Notes,    // things Vigil could not read; "not found" is stated, never guessed
    IReadOnlyList<Finding> Findings)
{
    /// <summary>0 nothing to look at, 1 some "Look at this", 2 some "Suspicious".</summary>
    public int ExitCode => Findings.Any(f => f.Mark == Mark.Suspicious) ? 2
                         : Findings.Any(f => f.Mark == Mark.LookAtThis) ? 1 : 0;
}

public interface ICheck
{
    string Name { get; }
    IEnumerable<Finding> Run(IWindowsTarget target, CheckContext context);
}

/// <summary>Marks a check that reads the running PC only (processes, connections, Security Center); the runner skips it offline.</summary>
public interface ILiveCheck { }

/// <summary>Options and a place for a check to say what it could not read.</summary>
public sealed class CheckContext
{
    /// <summary>List-entry ids the caller has set up itself (for example the RustDesk Roda installed): marked Known.</summary>
    public ISet<string> KnownIds { get; init; } = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
    public List<string> Notes { get; } = new();
    /// <summary>The program folders of the target, listed once per run.</summary>
    public TargetIndex Index { get; set; } = null!;
    /// <summary>Names of the services in the target's SYSTEM hive.</summary>
    public IReadOnlySet<string> Services { get; set; } = new HashSet<string>();
}
