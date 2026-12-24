namespace Spoke.Vigil;

/// <summary>2500A: programs from the list of known monitoring programs (keyloggers, "employee" and "parental" monitors, stalkerware).</summary>
public sealed class KnownMonitoringCheck : ICheck
{
    private readonly IReadOnlyList<MonitoringEntry> _list;

    public KnownMonitoringCheck() : this(DataFiles.MonitoringList()) { }
    public KnownMonitoringCheck(IReadOnlyList<MonitoringEntry> list) { _list = list; }

    public string Name => "Known monitoring programs";

    public IEnumerable<Finding> Run(IWindowsTarget target, CheckContext ctx)
    {
        foreach (var e in _list)
        {
            var seen = ProgramMatcher.Seen(ctx, e.FolderNames, e.ExeNames, e.ServiceNames);
            if (seen.Count == 0) continue;
            var known = ctx.KnownIds.Contains(e.Id);
            yield return Finding.Of(
                e.Id, "Spyware",
                known ? Mark.Known : Mark.Suspicious,
                (known ? "Known: " : "A known monitoring program: ") + e.Name,
                known
                    ? new[] { $"{e.Name} is on the list of monitoring programs, but you said that it is yours." }
                    : new[]
                    {
                        $"{e.Name} is {Describe(e.Kind)}.",
                        "If you did not install it, someone may be watching this PC.",
                    },
                string.Join("; ", seen),
                e.Source);
        }
    }

    private static string Describe(string kind) => kind switch
    {
        "keylogger" => "a keylogger: it records what you type",
        "employee-monitor" => "made to watch employees: it tells someone else what you do on this PC",
        "parental-monitor" => "made for parents: it tells someone else what you do on this PC",
        "stalkerware" => "made to spy on the person who uses the PC",
        _ => "a monitoring program: it records what you do on this PC",
    };
}
