using System.Globalization;
using System.Text.RegularExpressions;

namespace Spoke.Vigil;

/// <summary>
/// 2514A: Ianitor's Startup doctor, ported from PowerShell (IanitorStartupScan.ps1): what starts by itself, each with plain-words
/// reasons and one of three marks (182A). Slice 1 (16 Dec 2026): Run keys, startup folders, Winlogon, IFEO and AppInit DLLs.
/// Slice 2 (16 Dec 2026): services and drivers, scheduled tasks. Slice 3: browsers, browser policies, the proxy and the hosts file
/// (StartupCheck.Browsers.cs).
/// Reads only. "Turn off" (a change to the target) stays in Ianitor (2514A). Generic facts only (184A): no list of bad names.
/// </summary>
public sealed partial class StartupCheck : ICheck
{
    public const string Area = "Startup";
    private const int NewDays = 14;
    private const string RunCategory = "Run keys (programs started at sign-in)";
    private const string FolderCategory = "Startup folders";
    private const string WinlogonCategory = "Sign-in settings (Winlogon)";
    private const string IfeoCategory = "Program hijacks (IFEO: a program replaced by another)";
    private const string AppInitCategory = "AppInit DLLs (code loaded into other programs)";
    private const string ServicesCategory = "Services and drivers";
    private const string TaskCategory = "Scheduled tasks";

    // Approved: the list under StartupApproved where Task Manager switches the key's entries off; null where it cannot
    private static readonly (string Key, string Label, string? Approved)[] RunKeys =
    {
        (@"Microsoft\Windows\CurrentVersion\Run", "Run", "Run"),
        (@"Microsoft\Windows\CurrentVersion\RunOnce", "RunOnce", null),
        (@"Microsoft\Windows\CurrentVersion\RunServices", "RunServices", null),
        (@"Microsoft\Windows\CurrentVersion\RunServicesOnce", "RunServicesOnce", null),
        (@"Microsoft\Windows\CurrentVersion\Policies\Explorer\Run", "Policies Run", null),
        (@"Wow6432Node\Microsoft\Windows\CurrentVersion\Run", "Run (32-bit)", "Run32"),
        (@"Wow6432Node\Microsoft\Windows\CurrentVersion\RunOnce", "RunOnce (32-bit)", null),
    };
    private const string StartupApproved = @"Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\";
    private const string RunOnceEx = @"Microsoft\Windows\CurrentVersion\RunOnceEx";
    private const string Winlogon = @"Microsoft\Windows NT\CurrentVersion\Winlogon";
    private static readonly string[] Ifeo =
    {
        @"Microsoft\Windows NT\CurrentVersion\Image File Execution Options",
        @"Wow6432Node\Microsoft\Windows NT\CurrentVersion\Image File Execution Options",
    };
    private const string SilentExit = @"Microsoft\Windows NT\CurrentVersion\SilentProcessExit";
    private static readonly string[] AppInit =
    {
        @"Microsoft\Windows NT\CurrentVersion\Windows",
        @"Wow6432Node\Microsoft\Windows NT\CurrentVersion\Windows",
    };
    private static readonly string[] CoreNames =
    {
        "svchost.exe", "explorer.exe", "lsass.exe", "csrss.exe", "winlogon.exe", "services.exe", "smss.exe", "wininit.exe", "rundll32.exe",
        "conhost.exe", "dllhost.exe", "taskhostw.exe", "spoolsv.exe", "ctfmon.exe", "dwm.exe", "lsm.exe", "userinit.exe",
    };
    // Ease of Access programs that can be started from the sign-in screen
    private static readonly string[] EaseExe = { "sethc.exe", "utilman.exe", "osk.exe", "narrator.exe", "magnify.exe", "displayswitch.exe", "atbroker.exe" };

    private readonly ISignatureChecker _sig;
    private readonly bool _includeFine;
    private readonly bool _newIsNotAPoint;

    /// <param name="includeFine">True for the doctor's own list (everything, "Looks fine" too); false for Vigil's report, which only names what to look at.</param>
    /// <param name="newIsNotAPoint">True for a caller that asks about an entry because it is new (Roda's watcher): being new is still said, but costs no point.</param>
    public StartupCheck(ISignatureChecker sig, bool includeFine = false, bool newIsNotAPoint = false)
    {
        _sig = sig; _includeFine = includeFine; _newIsNotAPoint = newIsNotAPoint;
    }

    public string Name => Area;

    private sealed class Entry
    {
        public string Category = "", Where = "", Name = "", Command = "", File = "", Advice = "";
        /// <summary>What the finding id holds instead of Name, where the name does not tell two entries apart.</summary>
        public string? IdName;
        public TurnOffKey? Off;
        public int Score;
        /// <summary>Why it does not start by itself, in plain words; null when it does.</summary>
        public string? SwitchedOff;
        public readonly List<string> Reasons = new();
        public readonly List<string> Notes = new();

        public void Add(int points, string text)
        {
            Score += points;
            if (points > 0) Reasons.Add(text); else Notes.Add(text);
        }
    }

    private sealed class Scan
    {
        public required IWindowsTarget Target;
        public required StartupFacts Facts;
        public required CheckContext Ctx;
        public bool NewIsNotAPoint;
        public readonly List<Entry> Entries = new();
        public readonly Dictionary<string, string> Texts = new(StringComparer.OrdinalIgnoreCase);
        public readonly Dictionary<string, string> Com = new(StringComparer.OrdinalIgnoreCase);
        private DateTime? _install; private bool _installRead;

        public DateTime? InstallDate()
        {
            if (_installRead) return _install;
            _installRead = true;
            const string key = @"Microsoft\Windows NT\CurrentVersion";
            var sw = Target.Software;
            if (sw == null) return null;
            try
            {
                if (sw.GetValue(key, "InstallTime") is long t) _install = DateTime.FromFileTimeUtc(t).ToLocalTime();
                else if (sw.GetValue(key, "InstallDate") is int s) _install = DateTime.UnixEpoch.AddSeconds(s).ToLocalTime();
            }
            catch (ArgumentOutOfRangeException) { }
            return _install;
        }
    }

    public IEnumerable<Finding> Run(IWindowsTarget target, CheckContext ctx)
    {
        var scan = new Scan { Target = target, Facts = new StartupFacts(target.Root, _sig), Ctx = ctx, NewIsNotAPoint = _newIsNotAPoint };
        ReadRunKeys(scan);
        ReadStartupFolders(scan);
        ReadWinlogon(scan);
        ReadIfeo(scan);
        ReadAppInit(scan);
        ReadServices(scan);
        ReadTasks(scan);
        ReadActiveSetup(scan);
        ReadOfficeAddins(scan);
        ReadDeepHooks(scan);
        ReadExplorerAddOns(scan);
        ReadCodecs(scan);
        ReadWinsock(scan);
        ReadEventConsumers(scan);
        var forced = ReadPolicies(scan);
        ReadChromium(scan, forced);
        ReadFirefox(scan);
        ReadProxyAndHosts(scan);

        var ids = new HashSet<string>(StringComparer.Ordinal);
        foreach (var e in scan.Entries)
        {
            var mark = e.Score >= 3 ? Mark.Suspicious : e.Score >= 1 ? Mark.LookAtThis : Mark.LooksFine;
            // switched off: left out like a disabled task or service, but a suspicious file is still there to be switched on again
            if (e.SwitchedOff != null ? mark != Mark.Suspicious : mark == Mark.LooksFine && !_includeFine) continue;
            var reasons = e.Reasons.Concat(e.Notes).ToList();
            if (e.Advice.Length > 0) reasons.Add(e.Advice);
            else if (mark == Mark.Suspicious && e.SwitchedOff == null && e.Off != null && scan.Target.IsLive) reasons.Add(IfNotKnown);
            if (reasons.Count == 0) reasons.Add("Nothing unusual found.");
            if (e.SwitchedOff != null) reasons.Insert(0, e.SwitchedOff);
            var key = ("startup:" + e.Category + ":" + e.Where + ":" + (e.IdName ?? e.Name)).ToLowerInvariant();
            // callers keep entries by id, so two of the same name must not share one
            var id = key;
            for (var n = 2; !ids.Add(id); n++) id = key + "#" + n;
            yield return Finding.Of(
                id, Area, ctx.KnownIds.Contains(id) ? Mark.Known : mark,
                e.Name + (e.SwitchedOff != null ? " is switched off" : " starts by itself"), reasons,
                e.Where + (e.Command.Length > 0 ? ": " + e.Command : ""), null, scan.Target.IsLive && e.SwitchedOff == null ? e.Off : null);
        }
    }

    // ---- reasons about a file and a command line ----

    private static void AddNew(Scan s, Entry e, DateTime when, string text)
    {
        // 229A: "New" unless it was made within 2 days of this Windows' install: then a neutral note
        var inst = s.InstallDate();
        if (inst != null && Math.Abs((when - inst.Value).TotalDays) <= 2)
            e.Add(0, "Made when this Windows was installed (" + inst.Value.ToString("d MMM yyyy", CultureInfo.InvariantCulture) + ").");
        else e.Add(s.NewIsNotAPoint ? 0 : 1, text + when.ToString("d MMM yyyy", CultureInfo.InvariantCulture) + ".");
    }

    private static void AddFileReasons(Scan s, Entry e, string file, string cmdArgs)
    {
        e.File = file;
        var leaf = ""; try { leaf = Path.GetFileName(file); } catch (ArgumentException) { }
        var f = s.Facts.Facts(file);
        AddArgReasons(e, cmdArgs);
        if (f.Place == "away") { e.Add(0, "On another drive (" + file.Substring(0, Math.Min(3, file.Length)) + "), not checked from here."); return; }
        if (!f.Exists)
            e.Add(1, "The file it starts is not there. An uninstalled program can leave this behind. " + (e.Category is HookCategory or WinsockCategory
                ? "Do not remove it by hand: that can break Windows."
                : "You can safely turn it off."));
        else
        {
            switch (f.Place)
            {
                case "user":
                    // 228A: ProgramData and Public are shared folders; a point only when ordinary users can change the file
                    var rel = s.Facts.Rel(file);
                    if (Regex.IsMatch(rel, @"^(ProgramData|Users\\Public)\\", RegexOptions.IgnoreCase))
                    {
                        var inU = Regex.IsMatch(rel, @"^ProgramData\\", RegexOptions.IgnoreCase) ? "ProgramData" : "the Public folder";
                        var can = s.Facts.UserCanChange(file);
                        if (can == false) e.Add(0, "In " + inU + ", where only an administrator can change it.");
                        else if (can == true) e.Add(1, "In " + inU + ", where any user of this PC can change it.");
                        else e.Add(1, "In " + inU + ", a shared folder. Vigil could not read who can change the file.");
                    }
                    else e.Add(1, "In a folder that any program can write to (AppData, Temp or Downloads).");
                    break;
                case "windows": e.Add(0, "In the Windows folder."); break;
                case "programs": e.Add(0, "In Program Files."); break;
            }
            DateTime? dateNew = null;
            if (f.Created > DateTime.Now.AddDays(-NewDays)) dateNew = f.Created;
            else if (f.FolderCreated > DateTime.Now.AddDays(-NewDays) && f.Place == "user") dateNew = f.FolderCreated;
            if (dateNew != null) AddNew(s, e, dateNew.Value, "New: the file or its folder appeared on ");
            switch (f.SigKind)
            {
                case "ms": e.Add(-2, "Signed by Microsoft."); break;
                case "signed": e.Add(-1, f.SigWho.Length > 0 ? "Signed by " + f.SigWho + "." : "Signed."); break;
                case "none":
                    if (f.Place == "windows") e.Add(0, "The file holds no signature. Windows keeps most of its signatures in a separate list, which Vigil cannot read here.");
                    else e.Add(1, "Not signed, so Windows cannot say who made it.");
                    break;
                default:
                    if (f.Place == "windows" && f.Company.Contains("Microsoft")) e.Add(0, "The file says that it is part of Windows. Vigil cannot check its signature here.");
                    else e.Add(0, "Vigil cannot check its signature here. This is not a fault.");
                    break;
            }
            if (f.Company.Length > 0 && f.SigKind != "ms" && !(f.Place == "windows" && f.Company.Contains("Microsoft")))
                e.Add(0, "The file says that its maker is " + f.Company + ".");
            // 241A: scripts never carry file details, so "no maker" is not held against them
            var isScript = false; try { isScript = Array.IndexOf(StartupFacts.ScriptExt, Path.GetExtension(file).ToLowerInvariant()) >= 0; } catch (ArgumentException) { }
            if (f.Place == "windows" && !isScript && f.Company.Trim().Length == 0 && (f.SigKind == "none" || f.SigKind == "unknown"))
                e.Add(1, "In the Windows folder, but the file names no maker and has no signature.");
        }
        if (leaf.Length > 0)
        {
            var low = leaf.ToLowerInvariant();
            if (Array.IndexOf(CoreNames, low) >= 0 && f.Place != "windows") e.Add(3, "Has the name of a Windows program (" + leaf + "), but is not in the Windows folder.");
            if (Regex.IsMatch(low, @"\.(pdf|doc|docx|xls|xlsx|jpg|jpeg|png|txt|mp3|mp4|zip)\.(exe|scr|com|pif|bat|cmd|vbs|js)$"))
                e.Add(3, "Looks like a document, but is a program.");
            if (f.Place != "windows" && f.Place != "programs")
            {
                var dirLeaf = ""; try { dirLeaf = Path.GetFileName(Path.GetDirectoryName(file) ?? ""); } catch (ArgumentException) { }
                if (StartupFacts.LooksRandom(leaf)) e.Add(1, "Its name looks random.");
                else if (dirLeaf.Length > 0 && StartupFacts.LooksRandom(dirLeaf)) e.Add(1, "Its folder name (" + dirLeaf + ") looks random.");
            }
            var ext = Path.GetExtension(low);
            if (Array.IndexOf(StartupFacts.ScriptExt, ext) >= 0) e.Add(1, "A script (" + ext + "), not a program.");
        }
    }

    private static void AddArgReasons(Entry e, string a)
    {
        if (a.Length == 0) return;
        if (Regex.IsMatch(a, @"(^|\s)-(e|ec|en|enc|enco|encod|encode|encoded|encodedc|encodedcommand)\s+[A-Za-z0-9+/=]{16,}", RegexOptions.IgnoreCase)) e.Add(3, "Runs a hidden (encoded) PowerShell command.");
        else if (Regex.IsMatch(a, @"\b(iex|invoke-expression)\b|downloadstring|downloadfile|invoke-webrequest|frombase64string", RegexOptions.IgnoreCase)) e.Add(2, "Downloads or builds code while it starts.");
        if (Regex.IsMatch(a, @"(^|\s)-w\w*[:\s]\s*hidden", RegexOptions.IgnoreCase)) e.Add(1, "Starts with a hidden window.");
        if (Regex.IsMatch(a, "(https?|ftp)://", RegexOptions.IgnoreCase)) e.Add(2, "Has a web address in its command line.");
        if (Regex.IsMatch(a, "(javascript|vbscript):", RegexOptions.IgnoreCase)) e.Add(3, "Runs script code given in its command line.");
        if (Regex.IsMatch(a, @"scrobj\.dll|/i:", RegexOptions.IgnoreCase)) e.Add(2, "Uses a Windows tool (regsvr32) to run a script.");
    }

    private static Entry AddCommandEntry(Scan s, string category, string where, string name, string cmd, string? home)
    {
        var e = new Entry { Category = category, Where = where, Name = name, Command = cmd };
        if (cmd.Length > 0)
        {
            var sc = s.Facts.Split(cmd, home);
            AddFileReasons(s, e, sc.File, sc.Args);
        }
        else e.Add(1, "Starts nothing: its command is empty.");
        s.Entries.Add(e);
        return e;
    }

    // ---- the readers ----

    private static string Label(UserProfile u) => u.Name.Equals("Default", StringComparison.OrdinalIgnoreCase) ? "Default profile (copied to new users)" : "user " + u.Name;

    private static IEnumerable<(IRegistryView View, string Prefix, UserProfile? User, string Who)> Hives(Scan s)
    {
        if (s.Target.Software != null) yield return (s.Target.Software, "", null, "all users");
        foreach (var u in s.Target.Users)
            if (u.Hive != null) yield return (u.Hive, "Software\\", u, Label(u));
    }

    private const string IfNotKnown = "If you do not know this, search the web for its name. If you still do not trust it, turn it off.";
    private const string OffInTaskManager = "Switched off in Task Manager, so it does not start by itself now.";

    // Task Manager keeps the Run value or the shortcut and writes an odd first byte here instead
    private static bool IsSwitchedOff(IRegistryView? hive, string prefix, string list, string name)
        => hive?.GetValue(prefix + StartupApproved + list, name) is byte[] { Length: > 0 } b && (b[0] & 1) != 0;

    private static void ReadRunKeys(Scan s)
    {
        foreach (var (view, prefix, user, who) in Hives(s))
        {
            foreach (var (key, label, approved) in RunKeys)
            {
                if (user != null && key.StartsWith("Wow6432Node", StringComparison.OrdinalIgnoreCase)) continue;
                var kp = prefix + key;
                foreach (var name in view.ValueNames(kp))
                {
                    if (view.GetValue(kp, name) is not string cmd) continue;
                    var nm = name.Length > 0 ? name : "(Default)";
                    var e = AddCommandEntry(s, RunCategory, label + ", " + who, nm, cmd, user?.ProfileDir);
                    if (approved != null && IsSwitchedOff(view, prefix, approved, name)) e.SwitchedOff = OffInTaskManager;
                    e.Off = new TurnOffKey("run-value", (user == null ? @"HKLM\SOFTWARE\" : @"HKCU\Software\") + key, name);
                    if (nm.StartsWith('!') || nm.StartsWith('*')) e.Add(0, "The name starts with ! or *, so it also runs in Safe mode.");
                }
            }
            // RunOnceEx: one subkey per step, the values are the commands
            var rkp = prefix + RunOnceEx;
            foreach (var step in view.SubKeyNames(rkp))
                foreach (var name in view.ValueNames(rkp + "\\" + step))
                    if (name.Length > 0 && view.GetValue(rkp + "\\" + step, name) is string cmd)
                        AddCommandEntry(s, RunCategory, "RunOnceEx " + step + ", " + who, name, cmd, user?.ProfileDir);
        }
    }

    private static void ReadStartupFolders(Scan s)
    {
        var folders = new List<(string Dir, string Who, UserProfile? User, bool Moved)>();
        var common = Path.Combine(s.Facts.Root, @"ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp");
        if (s.Target.Software != null)
            foreach (var kp in new[] { @"Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders", @"Microsoft\Windows\CurrentVersion\Explorer\Shell Folders" })
                if (s.Target.Software.GetValue(kp, "Common Startup") is string v)
                {
                    var p = s.Facts.Expand(v, null);
                    if (p.Length > 0 && !p.Equals(common, StringComparison.OrdinalIgnoreCase)) folders.Add((p, "all users", null, true));
                }
        folders.Add((common, "all users", null, false));
        foreach (var u in s.Target.Users)
        {
            var label = Label(u);
            var def = Path.Combine(u.ProfileDir, @"AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup");
            if (u.Hive?.GetValue(@"Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders", "Startup") is string v)
            {
                var p = s.Facts.Expand(v, u.ProfileDir);
                if (p.Length > 0 && !p.Equals(def, StringComparison.OrdinalIgnoreCase)) folders.Add((p, label, u, true));
            }
            folders.Add((def, label, u, false));
        }
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var fd in folders)
        {
            if (!fd.Dir.StartsWith(s.Facts.Root, StringComparison.OrdinalIgnoreCase))
            {
                s.Ctx.Notes.Add("The startup folder " + fd.Dir + " is not on the target disk (another drive or a network path), so it was not read.");
                continue;
            }
            if (!seen.Add(fd.Dir) || !Directory.Exists(fd.Dir)) continue;
            IEnumerable<string> files;
            try { files = Directory.EnumerateFiles(fd.Dir).ToList(); }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { s.Ctx.Notes.Add("Could not list the startup folder " + s.Facts.Rel(fd.Dir) + "."); continue; }
            foreach (var file in files)
            {
                var name = Path.GetFileName(file);
                if (name.Equals("desktop.ini", StringComparison.OrdinalIgnoreCase)) continue;
                var e = new Entry { Category = FolderCategory, Where = "Startup folder, " + fd.Who, Name = name, Command = file, Off = new TurnOffKey("startup-file", file) };
                var off = fd.User == null
                    ? IsSwitchedOff(s.Target.Software, "", "StartupFolder", name)
                    : IsSwitchedOff(fd.User.Hive, "Software\\", "StartupFolder", name);
                if (off) e.SwitchedOff = OffInTaskManager;
                if (fd.Moved) e.Add(1, "The startup folder was moved to another place in the registry.");
                if (Path.GetExtension(file).Equals(".lnk", StringComparison.OrdinalIgnoreCase))
                {
                    var l = StartupFacts.ReadShortcut(file);
                    if (l != null && l.Target.Length > 0)
                    {
                        e.Command = l.Target + (l.Args.Length > 0 ? " " + l.Args : "");
                        var sc = s.Facts.Split("\"" + l.Target + "\" " + l.Args, fd.User?.ProfileDir);
                        AddFileReasons(s, e, sc.File, sc.Args);
                        e.Add(0, "A shortcut: " + file);
                    }
                    else e.Add(1, "A shortcut whose target could not be read.");
                }
                else AddFileReasons(s, e, file, "");
                s.Entries.Add(e);
            }
        }
    }

    private static bool IsDefaultWinlogon(string name, string val)
    {
        var v = val.Trim().TrimEnd(',').Trim().ToLowerInvariant();
        if (name == "Shell") return v is "explorer.exe" or @"c:\windows\explorer.exe" or @"%systemroot%\explorer.exe" or @"%windir%\explorer.exe";
        return v is "userinit.exe" or @"c:\windows\system32\userinit.exe" or @"%systemroot%\system32\userinit.exe" or @"%windir%\system32\userinit.exe";
    }

    private static void ReadWinlogon(Scan s)
    {
        var sw = s.Target.Software;
        if (sw != null && sw.KeyExists(Winlogon))
        {
            foreach (var n in new[] { "Shell", "Userinit" })
            {
                if (sw.GetValue(Winlogon, n) is not string val) continue;
                var def = n == "Shell" ? "explorer.exe" : @"C:\Windows\system32\userinit.exe,";
                var e = new Entry { Category = WinlogonCategory, Where = "Winlogon " + n + ", all users", Name = n, Command = val };
                if (IsDefaultWinlogon(n, val)) e.Add(0, "Windows' normal value (" + def + ").");
                else
                {
                    e.Add(3, "Not Windows' normal value. Normal is: " + def + ". Anything added here starts at every sign-in.");
                    foreach (var part in val.Split(',').Where(p => p.Trim().Length > 0))
                    {
                        if (IsDefaultWinlogon(n, part)) continue;
                        var sc = s.Facts.Split(part, null);
                        var f = s.Facts.Facts(sc.File);
                        e.Add(0, "Also starts: " + sc.File + (!f.Exists ? " (not there)" : ""));
                        if (f.Exists && f.Place == "user") e.Add(1, "That file is in a user or temporary folder.");
                    }
                }
                s.Entries.Add(e);
            }
            foreach (var step in sw.SubKeyNames(Winlogon + @"\Notify"))
            {
                var dll = sw.GetValue(Winlogon + @"\Notify\" + step, "DllName") as string ?? "";
                var e = new Entry { Category = WinlogonCategory, Where = "Winlogon Notify, all users", Name = step, Command = dll };
                e.Add(1, "An old type of sign-in add-on. Windows 10 and 11 ignore it.");
                if (dll.Length > 0) AddFileReasons(s, e, s.Facts.Expand(dll, null), "");
                s.Entries.Add(e);
            }
        }
        foreach (var u in s.Target.Users)
        {
            var kp = "Software\\" + Winlogon;
            foreach (var n in new[] { "Shell", "Userinit" })
            {
                if (u.Hive?.GetValue(kp, n) is not string val || val.Length == 0) continue;
                var e = AddCommandEntry(s, WinlogonCategory, "Winlogon " + n + ", user " + u.Name, n, val, u.ProfileDir);
                e.Add(3, "A per-user " + n + " replaces Windows' own " + n + " at this user's sign-in. Windows itself never does this.");
            }
        }
    }

    private static void ReadIfeo(Scan s)
    {
        var sw = s.Target.Software;
        if (sw == null) return;
        foreach (var bp in Ifeo)
            foreach (var prog in sw.SubKeyNames(bp))
            {
                if (sw.GetValue(bp + "\\" + prog, "Debugger") is not string dbg || dbg.Length == 0) continue;
                var e = AddCommandEntry(s, IfeoCategory, "Starting " + prog + (bp.StartsWith("Wow", StringComparison.OrdinalIgnoreCase) ? " (32-bit)" : "") + " runs this instead", prog, dbg, null);
                e.Add(2, "When you start " + prog + ", Windows starts this program instead (a \"Debugger\" setting).");
                if (Array.IndexOf(EaseExe, prog.ToLowerInvariant()) >= 0)
                    e.Add(2, prog + " is an Ease of Access program that can be started from the sign-in screen, without a password.");
            }
        foreach (var prog in sw.SubKeyNames(SilentExit))
        {
            if (sw.GetValue(SilentExit + "\\" + prog, "MonitorProcess") is not string mp || mp.Length == 0) continue;
            var e = AddCommandEntry(s, IfeoCategory, "When " + prog + " closes, this starts", prog, mp, null);
            e.Add(2, "Starts this program whenever " + prog + " closes (SilentProcessExit).");
        }
    }

    private static void ReadServices(Scan s)
    {
        var sys = s.Target.System;
        if (sys == null) return;
        const string services = @"CurrentControlSet\Services";
        var names = sys.SubKeyNames(services);
        if (names.Count == 0) { s.Ctx.Notes.Add("No services list found in the SYSTEM registry."); return; }
        foreach (var svc in names)
        {
            var key = services + "\\" + svc;
            if (sys.GetValue(key, "Start") is not int start || sys.GetValue(key, "Type") is not int type) continue;
            if (start > 2) continue;                                  // only what starts by itself
            var drv = (type & 0x3) != 0;
            var img = sys.GetValue(key, "ImagePath") as string ?? "";
            if (img.Length == 0 && drv) img = @"System32\drivers\" + svc + ".sys";
            if (img.Length == 0) continue;
            string file, argv = "";
            if (drv) file = s.Facts.Expand(img, null);
            else { var sc = s.Facts.Split(img, null); file = sc.File; argv = sc.Args; }
            // svchost services: the real code is the ServiceDll
            if (Path.GetFileName(file).Equals("svchost.exe", StringComparison.OrdinalIgnoreCase))
            {
                var dll = sys.GetValue(key + @"\Parameters", "ServiceDll") as string ?? sys.GetValue(key, "ServiceDll") as string;
                if (!string.IsNullOrEmpty(dll)) { file = s.Facts.Expand(dll, null); argv = ""; }
            }
            var dn = sys.GetValue(key, "DisplayName") as string ?? "";
            dn = dn.Length == 0 || dn.StartsWith('@') ? svc : dn + " (" + svc + ")";
            var delayed = start == 2 && sys.GetValue(key, "DelayedAutostart") is 1;
            var startText = start == 0 ? "at boot (driver)" : start == 1 ? "with the system (driver)" : delayed ? "automatic, delayed" : "automatic";
            var e = new Entry { Category = ServicesCategory, Where = (drv ? "Driver" : "Service") + ", starts " + startText, Name = dn, Command = img, Off = new TurnOffKey("service", svc, start.ToString(CultureInfo.InvariantCulture)) };
            AddFileReasons(s, e, file, argv);
            var kt = sys.LastWriteUtc(key)?.ToLocalTime();
            if (kt > DateTime.Now.AddDays(-NewDays) && !string.Join(" ", e.Reasons.Concat(e.Notes)).Contains("New:") && !e.Notes.Any(n => n.StartsWith("Made when")))
                e.Add(0, "Its settings changed on " + kt.Value.ToString("d MMM yyyy", CultureInfo.InvariantCulture) + ".");
            s.Entries.Add(e);
        }
    }

    private static string? Local(System.Xml.Linq.XElement? e) => e?.Value;

    private static IEnumerable<System.Xml.Linq.XElement> Kids(System.Xml.Linq.XElement? parent, string name)
        => parent?.Elements().Where(x => x.Name.LocalName == name) ?? Enumerable.Empty<System.Xml.Linq.XElement>();

    private static System.Xml.Linq.XElement? Child(System.Xml.Linq.XElement? parent, string name) => Kids(parent, name).FirstOrDefault();

    private static void ReadTasks(Scan s)
    {
        var dir = Path.Combine(s.Facts.Root, @"Windows\System32\Tasks");
        if (!Directory.Exists(dir)) return;
        var sw = s.Target.Software;
        const string cache = @"Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache";
        var hasTree = sw != null && sw.KeyExists(cache + @"\Tree");
        List<string> files;
        // folders that cannot be read are skipped, not fatal
        try { files = Directory.EnumerateFiles(dir, "*", new EnumerationOptions { RecurseSubdirectories = true, IgnoreInaccessible = true, AttributesToSkip = 0 }).ToList(); }
        catch (IOException ex)
        {
            s.Ctx.Notes.Add("Could not list the scheduled tasks (" + ex.Message + ").");
            return;
        }
        var limited = s.Target.IsLive && !new System.Security.Principal.WindowsPrincipal(System.Security.Principal.WindowsIdentity.GetCurrent())
            .IsInRole(System.Security.Principal.WindowsBuiltInRole.Administrator);
        if (limited)
            s.Ctx.Notes.Add("Scheduled tasks: some task folders can only be read as administrator, so this list may be incomplete, and tasks the registry knows without a readable file are not reported.");
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var file in files)
        {
            var rel = file.Substring(dir.Length).TrimStart('\\');
            seen.Add("\\" + rel);
            var e = new Entry { Category = TaskCategory, Where = "Task \\" + rel, Name = Path.GetFileName(file), Off = new TurnOffKey("task", "\\" + rel) };
            System.Xml.Linq.XDocument? x = null;
            try { x = System.Xml.Linq.XDocument.Load(file); }
            catch (Exception ex) when (ex is System.Xml.XmlException or IOException or UnauthorizedAccessException) { }
            if (x?.Root == null) { e.Add(1, "The task file could not be read as a task."); s.Entries.Add(e); continue; }
            var root = x.Root;
            var settings = Child(root, "Settings");
            if (Local(Child(settings, "Enabled")) == "false") continue;      // already off
            var actions = Child(root, "Actions");
            var execs = Kids(actions, "Exec").ToList();
            var com = Kids(actions, "ComHandler").ToList();
            var registered = !hasTree || sw!.GetValue(cache + @"\Tree\" + rel, "Id") != null;
            if (execs.Count == 0)
            {
                if (com.Count == 0) continue;
                var cid = Local(Child(com[0], "ClassId"))?.Trim() ?? "";
                e.Command = "COM handler " + com[0].Value.Trim();
                var comFile = ComFile(s, cid);
                if (comFile.Length > 0)
                {
                    e.Add(0, "Loads a part of a program (a COM handler).");
                    AddFileReasons(s, e, comFile, "");
                }
                else e.Add(0, "Loads a part of a program (a COM handler), but Windows does not know its file.");
            }
            else
            {
                var ex = execs[0];
                var cmd = Local(Child(ex, "Command")) ?? "";
                var argv = Local(Child(ex, "Arguments")) ?? "";
                e.Command = (cmd + " " + argv).Trim();
                var sc = s.Facts.Split("\"" + cmd.Trim('"') + "\" " + argv, null);
                AddFileReasons(s, e, sc.File, sc.Args);
                if (execs.Count > 1) e.Add(0, "Has " + execs.Count + " actions; the first is shown.");
            }
            var triggers = Child(root, "Triggers");
            var trig = new List<string>();
            if (Child(triggers, "LogonTrigger") != null) trig.Add("at sign-in");
            if (Child(triggers, "BootTrigger") != null) trig.Add("at start-up");
            var interval = triggers?.Descendants().Where(d => d.Name.LocalName == "Repetition").Select(r => Local(Child(r, "Interval"))).FirstOrDefault(v => v != null);
            if (interval != null)
            {
                var m = Regex.Match(interval, @"^PT?(?:(\d{1,6})H)?(?:(\d{1,6})M)?");
                var mins = 0;
                if (m.Success) { if (m.Groups[1].Value.Length > 0) mins += 60 * int.Parse(m.Groups[1].Value); if (m.Groups[2].Value.Length > 0) mins += int.Parse(m.Groups[2].Value); }
                if (mins > 0 && mins <= 15) e.Add(1, "Repeats every " + mins + " minutes."); else if (mins > 0) trig.Add("every " + mins + " minutes");
            }
            if (trig.Count > 0) e.Add(0, "Runs " + string.Join(", ", trig) + ".");
            if (Local(Child(settings, "Hidden")) == "true")
            {
                // 240A: hidden counts only when the file it starts is not a Microsoft file in the Windows folder
                var hf = e.File.Length > 0 ? s.Facts.Facts(e.File) : null;
                var hostRun = e.File.Length > 0 && StartupFacts.IsHostProgram(e.File);
                if (hf != null && hf.Exists && !hf.IsDir && !hostRun && hf.Place == "windows" && hf.Company.Contains("Microsoft"))
                    e.Add(0, "Marked as hidden in the Task Scheduler, as many of Windows' own tasks are.");
                else e.Add(1, "Marked as hidden in the Task Scheduler.");
            }
            var author = Local(Child(Child(root, "RegistrationInfo"), "Author"));
            if (!string.IsNullOrEmpty(author)) e.Add(0, "Author: " + IndirectText(s, author) + ".");
            if (!registered) e.Add(0, "The Task Scheduler does not list it, so it may not run.");
            s.Entries.Add(e);
        }
        // tasks the registry knows but whose file is gone
        if (sw != null && !limited)
            foreach (var g in sw.SubKeyNames(cache + @"\Tasks"))
            {
                var p = sw.GetValue(cache + @"\Tasks\" + g, "Path") as string;
                if (string.IsNullOrEmpty(p) || seen.Contains(p)) continue;
                var e = new Entry { Category = TaskCategory, Where = "Task " + p, Name = p.Substring(p.LastIndexOf('\\') + 1), Command = "registry only: " + g };
                e.Add(1, "The Task Scheduler lists it, but its task file is missing. It can be left over, or hidden on purpose.");
                s.Entries.Add(e);
            }
    }

    /// <summary>A COM handler's file: Classes\CLSID\{id}\InprocServer32, then LocalServer32, then the 32-bit view; empty when not registered.</summary>
    private static string ComFile(Scan s, string classId)
    {
        if (classId.Length == 0 || s.Target.Software == null) return "";
        if (s.Com.TryGetValue(classId, out var cached)) return cached;
        var found = "";
        foreach (var bp in new[] { @"Classes\CLSID\", @"Wow6432Node\Classes\CLSID\" })
        {
            foreach (var srv in new[] { "InprocServer32", "LocalServer32" })
                if (s.Target.Software.GetValue(bp + classId + "\\" + srv, "") is string v && v.Trim().Length > 0) { found = s.Facts.Split(v, null).Exe; break; }
            if (found.Length > 0) break;
        }
        s.Com[classId] = found;
        return found;
    }

    /// <summary>242A: '$(@%SystemRoot%\system32\x.dll,-600)' or '@x.dll,-600' becomes that text, read from the file on the target;
    /// else 'a Windows file (x.dll)'. Plain text comes back as it is.</summary>
    private static string IndirectText(Scan s, string text)
    {
        var t = text.Trim();
        var m = Regex.Match(t, @"^(?:\$\()?@([^,]+),\s*(-?\d{1,6})\)?$");
        if (!m.Success) return text;
        if (s.Texts.TryGetValue(t, out var cached)) return cached;
        var file = s.Facts.Split(m.Groups[1].Value, null).Exe;
        var outText = "";
        if (file.StartsWith(s.Facts.Root, StringComparison.OrdinalIgnoreCase) && File.Exists(file))
            outText = StartupFacts.ResourceText(file, int.Parse(m.Groups[2].Value));
        if (outText.Length == 0) outText = "a Windows file (" + Path.GetFileName(m.Groups[1].Value) + ")";
        s.Texts[t] = outText;
        return outText;
    }

    private static void ReadAppInit(Scan s)
    {
        var sw = s.Target.Software;
        if (sw == null) return;
        foreach (var kp in AppInit)
        {
            var dlls = sw.GetValue(kp, "AppInit_DLLs") as string ?? "";
            if (dlls.Trim().Length == 0) continue;
            var e = new Entry
            {
                Category = AppInitCategory, Where = kp.StartsWith("Wow", StringComparison.OrdinalIgnoreCase) ? "AppInit_DLLs (32-bit programs)" : "AppInit_DLLs",
                Name = "AppInit_DLLs", Command = dlls,
            };
            if (sw.GetValue(kp, "LoadAppInit_DLLs") is int load && load == 1) e.Add(2, "Switched on: these DLLs are loaded into every program that shows a window.");
            else e.Add(1, "Set, but switched off (LoadAppInit_DLLs is 0).");
            e.Add(0, "Windows 8 and later do not load AppInit DLLs when Secure Boot is on.");
            foreach (var d in dlls.Split(' ', ',').Where(x => x.Length > 0))
            {
                var p = s.Facts.Expand(d, null);
                if (!p.Contains('\\')) p = Path.Combine(s.Facts.Root, @"Windows\System32", p);
                var sub = new Entry();
                AddFileReasons(s, sub, p, "");
                foreach (var r in sub.Reasons) e.Add(1, Path.GetFileName(p) + ": " + r);
            }
            s.Entries.Add(e);
        }
    }
}
