using System.Text.Json;
using System.Text.Json.Serialization;

namespace Spoke.Vigil;

/// <summary>Runs the checks on a target and gathers one report. Read-only.</summary>
public static class VigilRunner
{
    public static IReadOnlyList<ICheck> DefaultChecks(Func<System.Net.IPAddress, string?>? addressNames = null) => new ICheck[]
    {
        new WaysIntoPcCheck(),      // first: the section at the top of the results (2501B)
        new KnownMonitoringCheck(), // 2500A
        new RootCertificateCheck(), // 2502A
        new DiskSpaceCheck(),       // 1769 & 2506A, live and offline
        new AntivirusCheck(),       // 2504A, live only
        new ConnectionsCheck(new WindowsConnectionSource(), new WinTrustChecker(), addressNames), // 2505A, live only
        new StartupCheck(new WinTrustChecker()), // 2514A: what starts by itself; only what to look at (vigil startup lists all)
        new BootCheck(),            // 4004A: how long starting takes, and what Windows says slows it
    };

    public static VigilReport Run(IWindowsTarget target, IEnumerable<ICheck>? checks = null, IEnumerable<string>? knownIds = null)
    {
        var ctx = new CheckContext { KnownIds = new HashSet<string>(knownIds ?? Array.Empty<string>(), StringComparer.OrdinalIgnoreCase) };
        ctx.Index = new TargetIndex(target);
        ctx.Services = TargetIndex.ServiceNames(target);
        var findings = new List<Finding>();
        foreach (var c in checks ?? DefaultChecks())
        {
            if (c is ILiveCheck && !target.IsLive) continue; // reads the running PC; nothing to read offline
            try { findings.AddRange(c.Run(target, ctx)); }
            catch (Exception e) { ctx.Notes.Add($"{c.Name}: stopped with an error ({e.GetType().Name}: {e.Message})"); }
        }
        var notes = target.Problems.Concat(ctx.Notes).ToList();
        return new VigilReport(target.IsLive ? "live" : "offline", target.Description, DateTimeOffset.Now, notes, findings);
    }

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
        Converters = { new JsonStringEnumConverter(JsonNamingPolicy.CamelCase) },
    };

    public static string ToJson(VigilReport report)
    {
        // exitCode is part of the document so a caller that only reads the file has it too
        var doc = new
        {
            report.Mode, report.Target, report.At, ExitCode = report.ExitCode, report.Notes, report.Findings,
        };
        return JsonSerializer.Serialize(doc, JsonOptions);
    }
}
