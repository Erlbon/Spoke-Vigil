using System.Diagnostics;
using System.Globalization;
using System.Text;
using System.Xml.Linq;

namespace Spoke.Vigil;

/// <summary>Something Windows named as having slowed one start.</summary>
public sealed record BootCulprit(string Kind, string Name, double ExtraMs);

/// <summary>
/// One start of Windows. Measured by Windows itself, or (FromSystemLog) only roughly: from Windows starting to the first
/// sign-in, which includes any wait at the sign-in screen.
/// </summary>
public sealed record BootStart(DateTime At, double TotalMs, double DesktopMs, double SettleMs, bool Slower, bool FromSystemLog)
{
    public List<BootCulprit> Culprits { get; } = new();
}

/// <summary>
/// 4004A: how long Windows took to start, from its own event logs. Which events to read follows Kestrel's BootHistory.cs
/// (MIT, see THIRD-PARTY-NOTICES.md). Reads with Windows' wevtutil: the running PC's logs, or an offline drive's log files.
/// </summary>
public static class BootHistory
{
    private const string PerformanceLog = "Microsoft-Windows-Diagnostics-Performance/Operational";
    private const string PerformanceQuery = "*[System[(EventID>=100 and EventID<=110)]]";
    private const string SystemQuery =
        "*[System[(Provider[@Name='Microsoft-Windows-Kernel-General'] and EventID=12) or (Provider[@Name='Microsoft-Windows-Winlogon'] and EventID=7001)]]";

    /// <summary>The starts found, newest first; says in the notes what could not be read.</summary>
    public static IReadOnlyList<BootStart> Read(IWindowsTarget target, List<string> notes)
    {
        var performance = Query(target, PerformanceLog, PerformanceQuery, 400, notes, "Windows' own start-up measurements");
        var system = Query(target, "System", SystemQuery, 200, notes, "the System log");
        return Parse(performance, system);
    }

    private static string Query(IWindowsTarget target, string log, string query, int count, List<string> notes, string what)
    {
        var source = log;
        if (!target.IsLive)
        {
            source = Path.Combine(target.Root, @"Windows\System32\winevt\Logs", log.Replace("/", "%4") + ".evtx");
            if (!File.Exists(source)) { notes.Add("Start-up times: " + what + " not found on the target."); return ""; }
        }
        var start = new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "wevtutil.exe"))
        {
            UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true, RedirectStandardError = true,
            StandardOutputEncoding = Encoding.Unicode, StandardErrorEncoding = Encoding.Unicode,
        };
        foreach (var argument in new[] { "qe", source, "/q:" + query, "/rd:true", "/c:" + count, "/f:xml", "/uni:true", "/lf:" + (target.IsLive ? "false" : "true") })
            start.ArgumentList.Add(argument);
        using var process = Process.Start(start)!;
        var error = process.StandardError.ReadToEndAsync();
        var text = process.StandardOutput.ReadToEnd();
        process.WaitForExit();
        if (process.ExitCode == 0) return text;
        notes.Add(process.ExitCode == 5
            ? "Start-up times: " + what + " need administrator rights."
            : "Start-up times: " + what + " could not be read (" + error.Result.Trim() + ").");
        return "";
    }

    private sealed record Event(int Id, string Provider, DateTime Written, Dictionary<string, string> Data);

    private static List<Event> Events(string xml)
    {
        var list = new List<Event>();
        if (string.IsNullOrWhiteSpace(xml)) return list;
        XNamespace ns = "http://schemas.microsoft.com/win/2004/08/events/event";
        foreach (var e in XDocument.Parse("<Events>" + xml.TrimStart('\uFEFF') + "</Events>").Root!.Elements(ns + "Event"))
        {
            var system = e.Element(ns + "System")!;
            var data = new Dictionary<string, string>(StringComparer.Ordinal);
            foreach (var d in e.Descendants(ns + "Data"))
                if (d.Attribute("Name") is { } name) data[name.Value] = d.Value;
            list.Add(new Event((int)system.Element(ns + "EventID")!, (string?)system.Element(ns + "Provider")?.Attribute("Name") ?? "",
                Time((string?)system.Element(ns + "TimeCreated")?.Attribute("SystemTime")) ?? DateTime.MinValue, data));
        }
        return list;
    }

    private static DateTime? Time(string? utc)
        => DateTime.TryParse(utc, CultureInfo.InvariantCulture, DateTimeStyles.AdjustToUniversal | DateTimeStyles.AssumeUniversal, out var t) ? t.ToLocalTime() : null;

    private static double Ms(Event e, string name)
        => e.Data.TryGetValue(name, out var v) && double.TryParse(v, NumberStyles.Float, CultureInfo.InvariantCulture, out var n) ? n : 0;

    /// <summary>wevtutil's XML from the two logs, as starts, newest first.</summary>
    public static IReadOnlyList<BootStart> Parse(string performanceXml, string systemXml)
    {
        var performance = Events(performanceXml);
        var summaries = performance.Where(e => e.Id == 100 && Ms(e, "BootTime") > 0).Select(e => (Event: e, Start: new BootStart(
            Time(e.Data.GetValueOrDefault("BootStartTime")) ?? e.Written, Ms(e, "BootTime"), Ms(e, "MainPathBootTime"), Ms(e, "BootPostBootTime"),
            e.Data.GetValueOrDefault("BootIsDegradation") is "true" or "1", false))).ToList();

        // what slowed a start is written in the same minutes as its summary
        foreach (var e in performance.Where(e => e.Id != 100))
        {
            var name = e.Data.GetValueOrDefault("FriendlyName") is { Length: > 0 } friendly ? friendly : e.Data.GetValueOrDefault("Name") ?? "";
            var near = summaries.OrderBy(s => (s.Event.Written - e.Written).Duration()).FirstOrDefault();
            if (name.Length == 0 || near.Start == null || (near.Event.Written - e.Written).Duration() > TimeSpan.FromMinutes(10)) continue;
            var kind = e.Id switch { 101 => "program", 102 => "driver", 103 => "service", 109 => "device", _ => "part of Windows" };
            near.Start.Culprits.Add(new BootCulprit(kind, name, Ms(e, "DegradationTime")));
        }

        var starts = summaries.Select(s => s.Start).ToList();
        var system = Events(systemXml);
        var signIns = system.Where(e => e.Id == 7001).Select(e => e.Written).OrderBy(t => t).ToList();
        var begins = system.Where(e => e.Id == 12).Select(e => e.Written).OrderBy(t => t).ToList();
        foreach (var begin in begins)
        {
            if (summaries.Any(s => (s.Start.At - begin).Duration() < TimeSpan.FromMinutes(3))) continue;   // Windows measured this one
            // a sign-in after the next start of Windows belongs to that one
            var until = begins.Where(t => t > begin).Append(begin.AddMinutes(30)).Min();
            var signIn = signIns.FirstOrDefault(t => t > begin && t < until);
            if (signIn != default) starts.Add(new BootStart(begin, (signIn - begin).TotalMilliseconds, 0, 0, false, true));
        }
        return starts.OrderByDescending(s => s.At).ToList();
    }
}
