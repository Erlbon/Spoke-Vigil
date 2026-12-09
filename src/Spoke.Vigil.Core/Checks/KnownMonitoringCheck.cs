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
            yield return new Finding(
                e.Id, "Spyware",
                known ? Mark.Known : Mark.Suspicious,
                (known ? "Known: " : "A known monitoring program: ") + e.Name,
                known
                    ? $"{e.Name} is on the list of monitoring programs, but you told Vigil it is yours."
                    : $"{e.Name} is made to record what is done on a PC ({Describe(e.Kind)}). It is on the list of known monitoring programs. If you did not put it there, or the person who uses this PC does not know about it, treat it as spying.",
                string.Join("; ", seen),
                e.Source);
        }
    }

    private static string Describe(string kind) => kind switch
    {
        "keylogger" => "a keylogger: it records what is typed",
        "employee-monitor" => "an employee monitor: it reports what is done on the PC to someone else",
        "parental-monitor" => "a parental monitor: it reports what is done on the PC to someone else",
        "stalkerware" => "stalkerware: it spies on the person who uses the PC",
        _ => "a monitoring program",
    };
}
