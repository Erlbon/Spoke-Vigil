using System.Runtime.InteropServices;

namespace Spoke.Vigil;

/// <summary>
/// 4004A: the less obvious places code starts from: Active Setup, Office add-ins, hooks loaded into Windows itself
/// (LSA, print monitors, network providers, BootExecute), Explorer add-ons, codecs, Winsock providers and WMI event
/// subscriptions. The list of places follows Kestrel's MoreSources.cs (MIT, see THIRD-PARTY-NOTICES.md).
/// </summary>
public sealed partial class StartupCheck
{
    private const string ActiveSetupCategory = "Active Setup (runs once for each user at sign-in)";
    private const string OfficeCategory = "Office add-ins";
    private const string HookCategory = "Deep hooks (code loaded into Windows itself)";
    private const string ExplorerCategory = "Explorer add-ons";
    private const string CodecCategory = "Codecs";
    private const string WinsockCategory = "Network add-ins (Winsock)";
    private const string WmiCategory = "WMI event subscriptions";

    // shipped inside Windows but stamped with the original maker's name
    private static readonly string[] InboxCodecs = { "l3codeca.acm", "l3codecp.acm", "iccvid.dll" };

    private static bool IsWindowsOwn(Scan s, string file)
    {
        if (StartupFacts.IsHostProgram(file)) return false;   // what it runs is in its arguments
        var f = s.Facts.Facts(file);
        if (!f.Exists || f.Place != "windows") return false;
        // hardware makers' drivers carry Microsoft's catalog signature too, so the maker's name counts
        var company = f.Company.Trim();
        if (company.Length > 0 && !company.Contains("Microsoft") && Array.IndexOf(InboxCodecs, Path.GetFileName(file).ToLowerInvariant()) < 0) return false;
        // offline, most of Windows' signatures cannot be checked
        return f.SigKind == "ms" || (!s.Target.IsLive && f.SigKind == "unknown" && company.Length > 0);
    }

    /// <summary>An entry in a place that is mostly Windows' own: those files are left out, so that what was added stands out.</summary>
    private static void AddHook(Scan s, string category, string where, string name, string command, string file, string args, string note)
    {
        var argsAlone = new Entry();
        AddArgReasons(argsAlone, args);
        if (argsAlone.Score == 0 && IsWindowsOwn(s, file)) return;
        var e = new Entry { Category = category, Where = where, Name = name, Command = command };
        e.Add(0, note);
        AddFileReasons(s, e, file, args);
        s.Entries.Add(e);
    }

    // a bare file name in these lists is a file in System32 (SysWOW64 for the 32-bit lists)
    private static string SystemFile(Scan s, string name, string folder = "System32", string extension = ".dll")
    {
        var p = s.Facts.Expand(name, null);
        if (p.Length == 0 || p.Contains('\\')) return p;
        return Path.Combine(s.Facts.Root, "Windows", folder, Path.HasExtension(p) ? p : p + extension);
    }

    private static IEnumerable<string> Strings(object? value) => value switch
    {
        string[] many => many,
        string one => new[] { one },
        _ => Array.Empty<string>(),
    };

    private static void ReadActiveSetup(Scan s)
    {
        var sw = s.Target.Software;
        if (sw == null) return;
        foreach (var (root, bits) in new[] { (@"Microsoft\Active Setup\Installed Components", ""), (@"Wow6432Node\Microsoft\Active Setup\Installed Components", " (32-bit)") })
            foreach (var id in sw.SubKeyNames(root))
            {
                var key = root + "\\" + id;
                if (sw.GetValue(key, "StubPath") is not string stub || string.IsNullOrWhiteSpace(stub) || sw.GetValue(key, "IsInstalled") is 0) continue;
                // two of Windows' own entries hold a word for their installer here, not a command
                if (stub.Trim() is "U" or "/UserInstall") continue;
                var name = sw.GetValue(key, "") is string n && n.Trim().Length > 0 ? IndirectText(s, n) : id;
                var sc = s.Facts.Split(stub, null);
                AddHook(s, ActiveSetupCategory, "Active Setup " + id + bits, name, stub, sc.File, sc.Args, "Runs once for each user, at their next sign-in.");
            }
    }

    // ---- Office ----

    private static string FromFileUrl(string text) => text.StartsWith("file:///", StringComparison.OrdinalIgnoreCase)
        ? Uri.UnescapeDataString(text.Substring(8)).Replace('/', '\\')
        : text;

    private static void ReadOfficeAddins(Scan s)
    {
        foreach (var (view, prefix, user, who) in Hives(s))
            foreach (var (office, bits) in new[] { (@"Microsoft\Office", ""), (@"Wow6432Node\Microsoft\Office", " (32-bit)") })
            {
                if (user != null && bits.Length > 0) continue;
                foreach (var app in view.SubKeyNames(prefix + office))
                {
                    var addins = prefix + office + "\\" + app + @"\Addins";
                    foreach (var id in view.SubKeyNames(addins))
                    {
                        var key = addins + "\\" + id;
                        if (view.GetValue(key, "LoadBehavior") is not int load || load is 8 or 9) continue;   // 8, 9: only when asked for
                        var name = view.GetValue(key, "FriendlyName") is string n && n.Length > 0 ? IndirectText(s, n) : id;
                        var e = new Entry { Category = OfficeCategory, Where = app + " add-in " + id + ", " + who + bits, Name = name, Command = id };
                        // 3 and 16 load with the program; Office writes 2 (or 0) when one is switched off
                        if (load is not (3 or 16)) e.SwitchedOff = "Switched off in " + app + ", so it does not load by itself now.";
                        e.Add(0, "Loads when " + app + " starts, not at sign-in.");
                        if (view.GetValue(key, "Manifest") is string manifest && manifest.Length > 0) AddManifest(s, e, manifest, user);
                        else
                        {
                            var file = AddinFile(s, user, id);
                            if (file.Length == 0) e.Add(0, "Its file is not registered where Vigil looks, so it was not checked.");
                            else { e.Command = file; AddFileReasons(s, e, file, ""); }
                        }
                        s.Entries.Add(e);
                    }
                }
            }
    }

    // a .NET add-in made with Visual Studio is named by its manifest, which carries no Authenticode signature
    private static void AddManifest(Scan s, Entry e, string manifest, UserProfile? user)
    {
        var path = s.Facts.Expand(FromFileUrl(manifest.Split('|')[0]), user?.ProfileDir);
        e.Command = path;
        if (path.StartsWith("http", StringComparison.OrdinalIgnoreCase)) { e.Add(2, "Loaded from a web address."); return; }
        var f = s.Facts.Facts(path);
        if (f.Place != "away" && !f.Exists) e.Add(1, "Its manifest file is not there (perhaps left over from an uninstall).");
        else if (f.Place == "user") e.Add(1, "In a folder that any program can write to (AppData, Temp, Downloads), without admin rights.");
    }

    /// <summary>A COM add-in's file: ProgID to CLSID to InprocServer32. Offline, a user's own classes are not read.</summary>
    private static string AddinFile(Scan s, UserProfile? user, string progId)
    {
        var classes = new (IRegistryView? View, string Prefix)[]
            { (user?.Hive, @"Software\Classes\"), (s.Target.Software, @"Classes\"), (s.Target.Software, @"Wow6432Node\Classes\") };
        var clsid = classes.Select(c => c.View?.GetValue(c.Prefix + progId + @"\CLSID", "") as string).FirstOrDefault(v => !string.IsNullOrEmpty(v));
        if (clsid == null) return "";
        foreach (var (view, prefix) in classes)
        {
            var server = prefix + @"CLSID\" + clsid + @"\InprocServer32";
            // a .NET add-in names Windows' mscoree.dll as its server and its own file in CodeBase
            var file = view?.GetValue(server, "CodeBase") is string code ? FromFileUrl(code) : view?.GetValue(server, "") as string;
            if (!string.IsNullOrEmpty(file) && !file.EndsWith("mscoree.dll", StringComparison.OrdinalIgnoreCase)) return s.Facts.Expand(file, user?.ProfileDir);
        }
        return "";
    }

    // ---- hooks into Windows ----

    private static void ReadDeepHooks(Scan s)
    {
        var sys = s.Target.System;
        if (sys == null) return;

        const string lsa = @"CurrentControlSet\Control\Lsa";
        foreach (var value in new[] { "Authentication Packages", "Notification Packages", "Security Packages" })
        {
            var names = Strings(sys.GetValue(lsa, value));
            if (value == "Security Packages") names = names.Concat(Strings(sys.GetValue(lsa + @"\OSConfig", value)));
            foreach (var name in names.Select(n => n.Trim().Trim('"')).Where(n => n.Length > 0).Distinct(StringComparer.OrdinalIgnoreCase))
                AddHook(s, HookCategory, "LSA " + value, name, name, SystemFile(s, name), "", "Loaded into the Windows process that checks passwords.");
        }

        const string monitors = @"CurrentControlSet\Control\Print\Monitors";
        foreach (var monitor in sys.SubKeyNames(monitors))
            if (sys.GetValue(monitors + "\\" + monitor, "Driver") is string dll && dll.Length > 0)
                AddHook(s, HookCategory, "Print monitor", monitor, dll, SystemFile(s, dll), "", "Loaded by the print service.");

        var order = sys.GetValue(@"CurrentControlSet\Control\NetworkProvider\Order", "ProviderOrder") as string ?? "";
        foreach (var provider in order.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
            if (sys.GetValue(@"CurrentControlSet\Services\" + provider + @"\NetworkProvider", "ProviderPath") is string dll)
                AddHook(s, HookCategory, "Network provider", provider, dll, SystemFile(s, dll), "", "A network add-on that Windows loads at sign-in.");

        foreach (var line in Strings(sys.GetValue(@"CurrentControlSet\Control\Session Manager", "BootExecute")))
        {
            var words = line.Split(' ', StringSplitOptions.RemoveEmptyEntries).SkipWhile(w => w.Equals("autocheck", StringComparison.OrdinalIgnoreCase)).ToList();
            if (words.Count == 0) continue;
            var file = SystemFile(s, words[0], extension: ".exe");
            const string when = "Runs before Windows has started (BootExecute).";
            if (words[0].Equals("autochk", StringComparison.OrdinalIgnoreCase))
            {
                AddHook(s, HookCategory, "BootExecute", line, line, file, "", when);
                continue;
            }
            var e = new Entry { Category = HookCategory, Where = "BootExecute", Name = words[0], Command = line };
            e.Add(2, when + " Windows' own only entry is the disk check: autocheck autochk *.");
            AddFileReasons(s, e, file, "");
            s.Entries.Add(e);
        }
    }

    // several names often load one file, so there is one entry for each file
    private static void AddByFile(Scan s, string category, string where, IEnumerable<(string Name, string File)> loads, string note)
    {
        foreach (var file in loads.Where(l => l.File.Length > 0).GroupBy(l => l.File, StringComparer.OrdinalIgnoreCase))
        {
            var names = string.Join(", ", file.Select(l => l.Name.Trim()).Distinct(StringComparer.OrdinalIgnoreCase));
            AddHook(s, category, where, Path.GetFileName(file.Key), file.Key, file.Key, "", note + " Registered as: " + names + ".");
        }
    }

    private static void ReadExplorerAddOns(Scan s)
    {
        var sw = s.Target.Software;
        if (sw == null) return;
        var loads = new List<(string, string)>();
        foreach (var root in new[] { @"Microsoft\Windows\CurrentVersion\Explorer", @"Wow6432Node\Microsoft\Windows\CurrentVersion\Explorer" })
        {
            var overlays = root + @"\ShellIconOverlayIdentifiers";
            foreach (var name in sw.SubKeyNames(overlays))
                if (sw.GetValue(overlays + "\\" + name, "") is string clsid) loads.Add((name, ComFile(s, clsid)));
            foreach (var clsid in sw.ValueNames(root + @"\ShellExecuteHooks"))
                if (clsid.Length > 0) loads.Add(("ShellExecute hook " + clsid, ComFile(s, clsid)));
        }
        AddByFile(s, ExplorerCategory, "Explorer add-on", loads, "Loaded into Explorer.");
    }

    private static void ReadCodecs(Scan s)
    {
        var sw = s.Target.Software;
        if (sw == null) return;
        var loads = new List<(string, string)>();
        foreach (var (key, folder) in new[] { (@"Microsoft\Windows NT\CurrentVersion\Drivers32", "System32"), (@"Wow6432Node\Microsoft\Windows NT\CurrentVersion\Drivers32", "SysWOW64") })
            foreach (var name in sw.ValueNames(key))
                if (sw.GetValue(key, name) is string dll && dll.Contains('.')) loads.Add((name, SystemFile(s, dll, folder)));
        AddByFile(s, CodecCategory, "Sound and video codec", loads, "Loaded by programs that play sound or video.");
    }

    private static void ReadWinsock(Scan s)
    {
        var sys = s.Target.System;
        if (sys == null) return;
        var loads = new List<(string, string)>();
        foreach (var catalog in new[] { "NameSpace_Catalog5", "Protocol_Catalog9" })
            foreach (var entries in new[] { "Catalog_Entries", "Catalog_Entries64" })
            {
                var key = @"CurrentControlSet\Services\WinSock2\Parameters\" + catalog + "\\" + entries;
                foreach (var number in sys.SubKeyNames(key))
                {
                    var entry = key + "\\" + number;
                    // a protocol entry is a packed record that starts with the DLL's path
                    var dll = sys.GetValue(entry, "LibraryPath") as string
                              ?? (sys.GetValue(entry, "PackedCatalogItem") is byte[] packed ? System.Text.Encoding.Latin1.GetString(packed).Split('\0')[0] : "");
                    loads.Add((sys.GetValue(entry, "DisplayString") is string d && !d.StartsWith('@') ? d : catalog + " " + number, SystemFile(s, dll)));
                }
            }
        AddByFile(s, WinsockCategory, "Winsock provider", loads, "Loaded into programs that use the network.");
    }

    // ---- WMI ----

    private static void ReadEventConsumers(Scan s)
    {
        if (!s.Target.IsLive) { s.Ctx.Notes.Add("WMI event subscriptions are not read on a switched-off Windows."); return; }
        IReadOnlyList<EventConsumer> consumers;
        try { consumers = s.Target.EventConsumers; }
        catch (Exception ex) when (ex is System.Management.ManagementException or UnauthorizedAccessException or COMException)
        {
            s.Ctx.Notes.Add("WMI event subscriptions could not be read (" + ex.Message.Trim() + ").");
            return;
        }
        foreach (var c in consumers)
        {
            var e = new Entry { Category = WmiCategory, Where = "WMI event subscription", Name = c.Name, Command = c.Command };
            e.Add(2, "Runs when a Windows event happens (a WMI subscription). Ordinary programs seldom use this; some malware does.");
            if (c.Trigger == null) e.SwitchedOff = "No event is tied to it, so it does not run now.";
            else e.Add(0, "The event: " + c.Trigger);
            if (c.Script.Length > 0)
            {
                e.Add(1, "Its script is kept inside Windows' management database, not in a file.");
                AddArgReasons(e, c.Script);
            }
            if (c.Command.Length > 0)
            {
                // a good signature does not make this way of starting ordinary, so only what counts against the file is added
                var file = new Entry();
                var sc = s.Facts.Split(c.Command, null);
                AddFileReasons(s, file, sc.File, sc.Args);
                foreach (var reason in file.Reasons) e.Add(1, reason);
                foreach (var note in file.Notes) e.Add(0, note);
            }
            s.Entries.Add(e);
        }
    }
}
