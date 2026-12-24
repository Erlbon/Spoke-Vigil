using System.Management;

namespace Spoke.Vigil;

/// <summary>One antivirus program as Windows reports it.</summary>
/// <param name="RealTimeOn">null = not known.</param>
/// <param name="DefinitionsOutOfDate">The product's own "out of date" flag; null = not known.</param>
/// <param name="DefinitionsUpdated">When the definitions were last updated; null = not known (only Defender tells).</param>
public sealed record AvProduct(string Name, bool? RealTimeOn, bool? DefinitionsOutOfDate, DateTimeOffset? DefinitionsUpdated);

public interface IAntivirusSource
{
    /// <summary>The antivirus programs Windows knows. Anything that could not be read goes into <paramref name="notes"/>.</summary>
    IReadOnlyList<AvProduct> Read(List<string> notes);
}

/// <summary>
/// 2504A: the PC's own virus protection: which antivirus, real-time protection on or off, how old its definitions are.
/// Live only. "Look at this" when protection is off, or the definitions are more than a week old (or the product says so).
/// </summary>
public sealed class AntivirusCheck : ICheck, ILiveCheck
{
    private const string Area = "Virus protection";
    public static readonly TimeSpan MaxDefinitionAge = TimeSpan.FromDays(7);

    private readonly IAntivirusSource _source;
    private readonly Func<DateTimeOffset> _now;

    public AntivirusCheck() : this(new WmiAntivirusSource(), () => DateTimeOffset.Now) { }
    public AntivirusCheck(IAntivirusSource source, Func<DateTimeOffset> now) { _source = source; _now = now; }

    public string Name => Area;

    public IEnumerable<Finding> Run(IWindowsTarget target, CheckContext ctx)
    {
        var notesBefore = ctx.Notes.Count;
        var products = _source.Read(ctx.Notes);
        if (products.Count == 0)
        {
            // a read that failed has already put its note in; an empty list is then "not known", not "none"
            if (ctx.Notes.Count > notesBefore) yield break;
            yield return new Finding("av.none", Area, Mark.LookAtThis, "No antivirus program found",
                "Windows does not list any virus protection on this PC. Turn on Windows Security, or install an antivirus program.",
                null, null);
            yield break;
        }
        foreach (var p in products) yield return Judge(p, _now());
    }

    public static Finding Judge(AvProduct p, DateTimeOffset now)
    {
        var problems = new List<string>();
        if (p.RealTimeOn == false)
            problems.Add("Its real-time protection is turned off, so it checks nothing while you work. This is normal if another antivirus program protects this PC.");
        string age = "";
        if (p.DefinitionsUpdated is { } updated)
        {
            var days = (int)Math.Floor((now - updated).TotalDays);
            age = days <= 0 ? "updated today" : $"updated {days} day{(days == 1 ? "" : "s")} ago";
            if (now - updated > MaxDefinitionAge)
                problems.Add($"Its virus list is {days} days old, so it does not know new threats. Update it.");
        }
        else if (p.DefinitionsOutOfDate == true)
            problems.Add("Its virus list is out of date, so it does not know new threats. Update it.");

        var id = "av." + new string(p.Name.ToLowerInvariant().Where(char.IsLetterOrDigit).ToArray());
        if (problems.Count > 0)
            return Finding.Of(id, Area, Mark.LookAtThis, p.Name + ": needs attention", problems, null, null);

        var parts = new List<string>();
        parts.Add(p.RealTimeOn == true ? "Real-time protection is on." : "Vigil could not see if real-time protection is on (not found).");
        parts.Add(age.Length > 0 ? "The virus list was " + age + "." : p.DefinitionsOutOfDate == false ? "The virus list is up to date." : "The age of the virus list was not found.");
        return Finding.Of(id, Area, Mark.LooksFine, p.Name + ": looks fine", parts, null, null);
    }
}

/// <summary>
/// Reads Windows Security Center (root\SecurityCenter2, AntiVirusProduct) and, for Microsoft Defender, its own status
/// (root\Microsoft\Windows\Defender, MSFT_MpComputerStatus). The bit layout of productState is community-documented,
/// not published by Microsoft; Vigil reads only the "on" bit (0x1000) and the "out of date" bit (0x10).
/// </summary>
public sealed class WmiAntivirusSource : IAntivirusSource
{
    public IReadOnlyList<AvProduct> Read(List<string> notes)
    {
        var list = new List<AvProduct>();
        try
        {
            using var s = new ManagementObjectSearcher(@"root\SecurityCenter2", "SELECT displayName, productState FROM AntiVirusProduct");
            foreach (ManagementObject o in s.Get())
            {
                using var _ = o;
                var name = o["displayName"]?.ToString() ?? "(unnamed antivirus)";
                var state = Convert.ToInt32(o["productState"]);
                list.Add(new AvProduct(name, (state & 0x1000) != 0, (state & 0x10) != 0, null));
            }
        }
        catch (Exception e) { notes.Add($"Virus protection: Security Center could not be read ({e.GetType().Name}: {e.Message})"); }

        try
        {
            using var s = new ManagementObjectSearcher(@"root\Microsoft\Windows\Defender",
                "SELECT RealTimeProtectionEnabled, AntivirusSignatureLastUpdated FROM MSFT_MpComputerStatus");
            foreach (ManagementObject o in s.Get())
            {
                using var _ = o;
                bool? rt = o["RealTimeProtectionEnabled"] is bool b ? b : null;
                DateTimeOffset? upd = o["AntivirusSignatureLastUpdated"] is string d && d.Length > 0
                    ? new DateTimeOffset(ManagementDateTimeConverter.ToDateTime(d)) : null;
                var i = list.FindIndex(p => p.Name.Contains("Defender", StringComparison.OrdinalIgnoreCase));
                if (i >= 0) list[i] = list[i] with { RealTimeOn = rt ?? list[i].RealTimeOn, DefinitionsUpdated = upd };
                else if (list.Count == 0) list.Add(new AvProduct("Microsoft Defender Antivirus", rt, null, upd));
                // Defender not listed while another antivirus is: Defender is passive, so its own status is not the PC's protection.
            }
        }
        catch (Exception e) { notes.Add($"Virus protection: Defender's own status could not be read ({e.GetType().Name}: {e.Message})"); }
        return list;
    }
}
