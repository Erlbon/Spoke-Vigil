namespace Spoke.Vigil.Tests;

/// <summary>4004A: boot history from event XML shaped as wevtutil writes it. No log of this PC is read.</summary>
public class BootCheckTests
{
    private static string Event(int id, string utc, params (string Name, string Value)[] data)
        => "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='p'/><EventID>" + id + "</EventID>" +
           "<TimeCreated SystemTime='" + utc + "'/></System><EventData>" +
           string.Concat(data.Select(d => "<Data Name='" + d.Name + "'>" + d.Value + "</Data>")) + "</EventData></Event>";

    private static string Summary(int day, int ms, bool slower)
        => Event(100, $"2026-12-{day:00}T08:05:00Z", ("BootStartTime", $"2026-12-{day:00}T08:00:00Z"), ("BootTime", ms.ToString()),
            ("MainPathBootTime", "30000"), ("BootPostBootTime", "12000"), ("BootIsDegradation", slower ? "true" : "false"));

    private static string Slow(int day, string name)
        => Event(101, $"2026-12-{day:00}T08:05:01Z", ("Name", name), ("FriendlyName", ""), ("DegradationTime", "8000"));

    [Fact]
    public void ASlowStartAndAProgramNamedTwice_areToLookAt_aOneOffIsNot()
    {
        var performance = Slow(12, "often.exe") + Slow(12, "once.exe") + Summary(12, 90000, true) + Slow(11, "often.exe") + Summary(11, 40000, false);
        // the full start Windows measured is in the System log too, and must not be counted twice
        var system = Event(12, "2026-12-12T08:00:01Z") + Event(7001, "2026-12-12T08:00:40Z");

        var starts = BootHistory.Parse(performance, system);
        Assert.Equal(2, starts.Count);
        var found = BootCheck.Judge(starts).ToDictionary(f => f.Id);

        Assert.Equal(Mark.LookAtThis, found["boot:time"].Mark);
        Assert.Equal("Windows took 90 s to start", found["boot:time"].Title);
        Assert.Equal(Mark.LookAtThis, found["boot:slow:program:often.exe"].Mark);
        Assert.Equal(Mark.LooksFine, found["boot:slow:program:once.exe"].Mark);
    }

    [Fact]
    public void WithoutWindowsOwnMeasurement_theSystemLogGivesARoughFigure_andAWaitAtTheSignInScreenIsNotBootTime()
    {
        var system = Event(12, "2026-12-12T08:00:00Z") + Event(7001, "2026-12-12T08:25:00Z")
                   + Event(12, "2026-12-11T08:00:00Z") + Event(7001, "2026-12-11T08:00:50Z")
                   // restarted at the sign-in screen: the next start's sign-in is not this one's
                   + Event(12, "2026-12-11T07:59:00Z");

        var f = Assert.Single(BootCheck.Judge(BootHistory.Parse("", system)));
        Assert.Equal(Mark.LooksFine, f.Mark);
        Assert.Equal("Windows takes about 50 s to reach sign-in", f.Title);
    }
}
