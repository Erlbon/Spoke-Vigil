namespace Spoke.Vigil;

/// <summary>
/// 2501B "Ways into this PC": remote-control programs found on the PC, and Windows' own doors that are open
/// (Remote Desktop on, an SSH server, Tailscale, shared folders). Each is "Look at this", never "Suspicious":
/// many people want them. An id the caller marks as its own (a RustDesk Roda set up) is "Known".
/// </summary>
public sealed class WaysIntoPcCheck : ICheck
{
    private const string Area = "Ways into this PC";
    private readonly IReadOnlyList<RemoteAccessEntry> _list;

    public WaysIntoPcCheck() : this(DataFiles.RemoteAccessList()) { }
    public WaysIntoPcCheck(IReadOnlyList<RemoteAccessEntry> list) { _list = list; }

    public string Name => Area;

    public IEnumerable<Finding> Run(IWindowsTarget target, CheckContext ctx)
    {
        foreach (var e in _list)
        {
            if (e.Id == "way.rdp") { foreach (var f in Rdp(e, target)) yield return f; continue; }

            var seen = ProgramMatcher.Seen(ctx, e.FolderNames, e.ExeNames, Array.Empty<string>());
            foreach (var s in e.ServiceNames)
                if (ctx.Services.Contains(s) && !ServiceDisabled(target, s)) seen.Add("service " + s);
            if (seen.Count == 0) continue;

            var known = ctx.KnownIds.Contains(e.Id);
            var door = e.Kind == "windows-door";
            yield return Finding.Of(
                e.Id, Area, known ? Mark.Known : Mark.LookAtThis,
                (known ? "Known: " : door ? "A way in is set up: " : "A remote-control program is installed: ") + e.Name,
                known
                    ? new[] { $"{e.Name} lets someone use or reach this PC from another place.", "You said that it is yours." }
                    : new[]
                    {
                        $"{e.Name} lets someone use or reach this PC from another place.",
                        "If you did not set it up, remove it: anyone with its password can get into your PC.",
                    },
                string.Join("; ", seen), e.Source);
        }

        // Shared folders (key location is general Windows knowledge; no public page is attached yet, so no source is claimed)
        if (target.System != null)
        {
            foreach (var share in target.System.ValueNames(@"CurrentControlSet\Services\LanmanServer\Shares"))
            {
                yield return new Finding(
                    "way.shares", Area, ctx.KnownIds.Contains("way.shares") ? Mark.Known : Mark.LookAtThis,
                    "A shared folder: " + share,
                    "Other computers on the network can reach this folder. If you did not share it, stop sharing it.",
                    @"SYSTEM\CurrentControlSet\Services\LanmanServer\Shares (" + share + ")", null);
            }
        }
    }

    private static IEnumerable<Finding> Rdp(RemoteAccessEntry e, IWindowsTarget target)
    {
        var probe = e.Registry.FirstOrDefault(r => r.Hive.Equals("SYSTEM", StringComparison.OrdinalIgnoreCase));
        if (probe == null || target.System == null) yield break;
        var v = target.System.GetValue(probe.Path, probe.Value);
        if (v is int i && i == 0)
            yield return new Finding(
                e.Id, Area, Mark.LookAtThis, "Remote Desktop is turned on",
                "Anyone on the network who knows the password of an account can sign in to this PC. If you do not use Remote Desktop, turn it off in Windows Settings.",
                @"SYSTEM\" + probe.Path + " (" + probe.Value + " = 0)", e.Source);
    }

    private static bool ServiceDisabled(IWindowsTarget target, string service)
        => target.System?.GetValue(@"CurrentControlSet\Services\" + service, "Start") is int start && start == 4;
}
