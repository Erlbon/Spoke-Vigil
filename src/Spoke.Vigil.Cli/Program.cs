using Spoke.Vigil;

// vigil.exe check --target <drive-or-folder> | --live  [--json <file|->] [--known <id>]...
// Exit codes: 0 nothing to look at, 1 some "Look at this", 2 some "Suspicious", 10 could not run.
return Cli.Run(args, Console.Out, Console.Error);

public static class Cli
{
    public const int CouldNotRun = 10;

    public static int Run(string[] args, TextWriter stdout, TextWriter stderr)
    {
        if (args.Length == 0 || args[0] is "-h" or "--help" or "help") { stdout.WriteLine(Usage); return args.Length == 0 ? CouldNotRun : 0; }
        if (args[0] != "check" && args[0] != "startup") { stderr.WriteLine("Unknown command: " + args[0] + "\n" + Usage); return CouldNotRun; }
        // "startup" is the Startup doctor's list: only that check, and every entry, "Looks fine" too (2514A)
        var startupOnly = args[0] == "startup";

        string? target = null, json = null;
        var live = false;
        var names = false;
        var asNew = false;
        var boot = true;
        var known = new List<string>();
        for (var i = 1; i < args.Length; i++)
        {
            switch (args[i])
            {
                case "--target" when i + 1 < args.Length: target = args[++i]; break;
                case "--json" when i + 1 < args.Length: json = args[++i]; break;
                case "--known" when i + 1 < args.Length: known.Add(args[++i]); break;
                case "--live": live = true; break;
                case "--names": names = true; break;
                case "--new" when startupOnly: asNew = true; break;
                case "--no-boot" when startupOnly: boot = false; break;
                default: stderr.WriteLine("Unknown or incomplete option: " + args[i] + "\n" + Usage); return CouldNotRun; }
        }
        if (live == (target != null)) { stderr.WriteLine("Give exactly one of --target <drive> or --live.\n" + Usage); return CouldNotRun; }

        try
        {
            VigilReport report;
            if (names && (!live || startupOnly)) { stderr.WriteLine("--names only works with check --live.\n" + Usage); return CouldNotRun; }
            if (live)
            {
                var resolver = names ? DnsNames.Create(TimeSpan.FromSeconds(2)) : null;
                report = VigilRunner.Run(new LiveTarget(), startupOnly ? StartupList(asNew, boot) : VigilRunner.DefaultChecks(resolver), known);
            }
            else { using var t = new OfflineTarget(target!); report = VigilRunner.Run(t, startupOnly ? StartupList(asNew, boot) : null, known); }

            var text = VigilRunner.ToJson(report);
            if (json == null || json == "-") stdout.WriteLine(text);
            else File.WriteAllText(json, text, new System.Text.UTF8Encoding(false));
            return report.ExitCode;
        }
        catch (Exception e)
        {
            stderr.WriteLine("Vigil could not run: " + e.Message);
            return CouldNotRun;
        }
    }

    private static IEnumerable<ICheck> StartupList(bool asNew, bool boot)
    {
        yield return new StartupCheck(new WinTrustChecker(), includeFine: true, newIsNotAPoint: asNew);
        if (boot) yield return new BootCheck(includeFine: true);
    }

    private const string Usage =
        "Usage: vigil check --target <drive> [--json <file>] [--known <id>]...\n" +
        "       vigil check --live [--names] [--json <file>] [--known <id>]...\n" +
        "       vigil startup --target <drive> | --live [--json <file>]   (what starts by itself and how long starting takes, every entry)\n" +
        "                      [--new] [--no-boot]\n" +
        "--new does not count it against an entry that it is new (for a caller that asks because it is new). --no-boot leaves out the start-up times.\n" +
        "--names looks up a name for each remote address (asks the internet; live only).\n" +
        "JSON goes to the file, or to the screen when --json is - or left out.\n" +
        "Exit codes: 0 nothing to look at, 1 some \"Look at this\", 2 some \"Suspicious\", 10 could not run.";
}
