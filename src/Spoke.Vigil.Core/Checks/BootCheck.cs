using System.Globalization;

namespace Spoke.Vigil;

/// <summary>
/// 4004A: how long starting Windows takes, and what Windows says slows it. Never "Suspicious": slow is not a sign of harm.
/// The thresholds are Windows' own flag on the newest start, and being named more than once.
/// </summary>
public sealed class BootCheck : ICheck
{
    private const string Area = "Boot time";
    private const int Recent = 10;
    private const double SignInWaitMs = 180_000;   // longer than this to sign-in is someone away from the keyboard
    private readonly bool _includeFine;

    /// <param name="includeFine">True for the whole history (vigil startup); false for Vigil's report.</param>
    public BootCheck(bool includeFine = false) => _includeFine = includeFine;

    public string Name => Area;

    public IEnumerable<Finding> Run(IWindowsTarget target, CheckContext context)
    {
        foreach (var f in Judge(BootHistory.Read(target, context.Notes)))
            if (_includeFine || f.Mark != Mark.LooksFine) yield return context.KnownIds.Contains(f.Id) ? f with { Mark = Mark.Known } : f;
    }

    public static IEnumerable<Finding> Judge(IReadOnlyList<BootStart> starts)
    {
        var measured = starts.Where(s => !s.FromSystemLog).OrderByDescending(s => s.At).Take(Recent).ToList();
        if (measured.Count == 0)
        {
            var rough = starts.Where(s => s.FromSystemLog && s.TotalMs <= SignInWaitMs).OrderByDescending(s => s.At).Take(Recent).ToList();
            if (rough.Count > 0)
                yield return Finding.Of("boot:time", Area, Mark.LooksFine, "Windows takes about " + Seconds(Middle(rough)) + " to reach sign-in",
                    new[]
                    {
                        "This is a rough figure: the typical time of the last " + rough.Count + " full starts, until someone signed in.",
                        "For the time that Windows measured, run the check as administrator.",
                    }, "System log", null);
            yield break;
        }

        const string log = "Diagnostics-Performance log";
        var last = measured[0];
        var reasons = new List<string>
        {
            "Measured by Windows on " + last.At.ToString("d MMM yyyy", CultureInfo.InvariantCulture) + ".",
            Seconds(last.DesktopMs) + " to the desktop, then " + Seconds(last.SettleMs) + " until everything was ready.",
            "The typical time of the last " + measured.Count + " measured starts is " + Seconds(Middle(measured)) + ".",
        };
        if (last.Slower) reasons.Add("Windows marked this start as slower than usual.");
        yield return Finding.Of("boot:time", Area, last.Slower ? Mark.LookAtThis : Mark.LooksFine, "Windows took " + Seconds(last.TotalMs) + " to start",
            reasons, log, null);

        var blamed = measured
            .SelectMany(s => s.Culprits.Select(c => (Start: s, Culprit: c)))
            .GroupBy(x => (x.Culprit.Kind, Name: x.Culprit.Name.ToLowerInvariant()))
            .Select(g => (g.Key.Kind, g.First().Culprit.Name, Times: g.Select(x => x.Start).Distinct().Count(), Extra: g.Average(x => x.Culprit.ExtraMs)))
            .OrderByDescending(b => b.Times * b.Extra);
        foreach (var b in blamed)
            yield return new Finding("boot:slow:" + b.Kind + ":" + b.Name.ToLowerInvariant(), Area, b.Times > 1 ? Mark.LookAtThis : Mark.LooksFine,
                b.Name + " slows the start of Windows",
                "Windows named this " + b.Kind + " in " + b.Times + " of the last " + measured.Count + " measured starts. On average, it was " + Seconds(b.Extra) + " slower than usual.",
                log, null);
    }

    private static double Middle(List<BootStart> starts)
    {
        var sorted = starts.Select(s => s.TotalMs).OrderBy(t => t).ToList();
        return (sorted[(sorted.Count - 1) / 2] + sorted[sorted.Count / 2]) / 2;
    }

    private static string Seconds(double ms)
        => ms < 10_000 ? (ms / 1000).ToString("0.#", CultureInfo.InvariantCulture) + " s" : Math.Round(ms / 1000).ToString(CultureInfo.InvariantCulture) + " s";
}
