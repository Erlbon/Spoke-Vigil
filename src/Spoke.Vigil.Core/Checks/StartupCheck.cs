using System.Globalization;
using System.Text.RegularExpressions;

namespace Spoke.Vigil;

/// <summary>
/// 2514A: Ianitor's Startup doctor, ported from PowerShell (IanitorStartupScan.ps1): what starts by itself, each with plain-words
/// reasons and one of three marks (182A). First slice (16 Dec 2026): Run keys, startup folders, Winlogon, IFEO and AppInit DLLs.
/// Services, scheduled tasks and the browsers follow in later slices; until then the PowerShell doctor still covers them.
/// Reads only. "Turn off" (a change to the target) stays in Ianitor (2514A). Generic facts only (184A): no list of bad names.
/// </summary>
public sealed class StartupCheck : ICheck
{
    public const string Area = "Startup";
    private const int NewDays = 14;
    private const string RunCategory = "Run keys (programs started at sign-in)";
    private const string FolderCategory = "Startup folders";
    private const string WinlogonCategory = "Sign-in settings (Winlogon)";
    private const string IfeoCategory = "Program hijacks (IFEO: a program replaced by another)";
    private const string AppInitCategory = "AppInit DLLs (code loaded into other programs)";

    private static readonly (string Key, string Label)[] RunKeys =
    {
        (@"Microsoft\Windows\CurrentVersion\Run", "Run"),
        (@"Microsoft\Windows\CurrentVersion\RunOnce", "RunOnce"),
        (@"Microsoft\Windows\CurrentVersion\RunServices", "RunServices"),
        (@"Microsoft\Windows\CurrentVersion\RunServicesOnce", "RunServicesOnce"),
        (@"Microsoft\Windows\CurrentVersion\Policies\Explorer\Run", "Policies Run"),
        (@"Wow6432Node\Microsoft\Windows\CurrentVersion\Run", "Run (32-bit)"),
        (@"Wow6432Node\Microsoft\Windows\CurrentVersion\RunOnce", "RunOnce (32-bit)"),
    };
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

    /// <param name="includeFine">True for the doctor's own list (everything, "Looks fine" too); false for Vigil's report, which only names what to look at.</param>
    public StartupCheck(ISignatureChecker sig, bool includeFine = false) { _sig = sig; _includeFine = includeFine; }

    public string Name => Area;

    private sealed class Entry
    {
        public string Category = "", Where = "", Name = "", Command = "";
        public int Score;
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
        public readonly List<Entry> Entries = new();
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
        var scan = new Scan { Target = target, Facts = new StartupFacts(target.Root, _sig), Ctx = ctx };
        ReadRunKeys(scan);
        ReadStartupFolders(scan);
        ReadWinlogon(scan);
        ReadIfeo(scan);
        ReadAppInit(scan);

        foreach (var e in scan.Entries)
        {
            var mark = e.Score >= 3 ? Mark.Suspicious : e.Score >= 1 ? Mark.LookAtThis : Mark.LooksFine;
            if (mark == Mark.LooksFine && !_includeFine) continue;
            var reason = string.Join(" ", e.Reasons.Concat(e.Notes));
            if (reason.Length == 0) reason = "Nothing unusual found.";
            var id = ("startup:" + e.Category + ":" + e.Where + ":" + e.Name).ToLowerInvariant();
            yield return new Finding(
                id, Area, ctx.KnownIds.Contains(id) ? Mark.Known : mark,
                e.Name + " starts by itself", reason, e.Where + (e.Command.Length > 0 ? ": " + e.Command : ""), null);
        }
    }

    // ---- reasons about a file and a command line ----

    private static void AddNew(Scan s, Entry e, DateTime when, string text)
    {
        // 229A: "New" unless it was made within 2 days of this Windows' install: then a neutral note
        var inst = s.InstallDate();
        if (inst != null && Math.Abs((when - inst.Value).TotalDays) <= 2)
            e.Add(0, "Made when this Windows was installed (" + inst.Value.ToString("d MMM yyyy", CultureInfo.InvariantCulture) + ").");
        else e.Add(1, text + when.ToString("d MMM yyyy", CultureInfo.InvariantCulture) + ".");
    }

    private static void AddFileReasons(Scan s, Entry e, string file, string cmdArgs)
    {
        var leaf = ""; try { leaf = Path.GetFileName(file); } catch (ArgumentException) { }
        var f = s.Facts.Facts(file);
        if (f.Place == "away") { e.Add(0, "On another drive (" + file.Substring(0, Math.Min(3, file.Length)) + "), not checked from here."); return; }
        if (!f.Exists)
            e.Add(1, "The file it starts is not there (perhaps left over from an uninstall). Turning it off is harmless.");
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
                        if (can == false) e.Add(0, "In " + inU + ", where only admins can change or replace it.");
                        else if (can == true) e.Add(1, "In " + inU + ", where ordinary users can change or replace it.");
                        else e.Add(1, "In " + inU + ", a shared folder; who may change the file could not be read.");
                    }
                    else e.Add(1, "In a folder that any program can write to (AppData, Temp, Downloads), without admin rights.");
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
                    if (f.Place == "windows") e.Add(0, "Not signed inside the file. Windows keeps most of its signatures in a separate list that this tool cannot read here.");
                    else e.Add(1, "Not signed: the maker is not proven.");
                    break;
                default:
                    if (f.Place == "windows" && f.Company.Contains("Microsoft")) e.Add(0, "A Windows file by its details (its signature is in a catalog that cannot be checked from here).");
                    else e.Add(0, "The signature could not be checked from here (this is not a fault).");
                    break;
            }
            if (f.Company.Length > 0 && f.SigKind != "ms" && !(f.Place == "windows" && f.Company.Contains("Microsoft")))
                e.Add(0, "Made by (from the file details): " + f.Company + ".");
            // 241A: scripts never carry file details, so "no maker" is not held against them
            var isScript = false; try { isScript = Array.IndexOf(StartupFacts.ScriptExt, Path.GetExtension(file).ToLowerInvariant()) >= 0; } catch (ArgumentException) { }
            if (f.Place == "windows" && !isScript && f.Company.Trim().Length == 0 && (f.SigKind == "none" || f.SigKind == "unknown"))
                e.Add(1, "In the Windows folder, with no maker in its file details and no signature.");
        }
        if (leaf.Length > 0)
        {
            var low = leaf.ToLowerInvariant();
            if (Array.IndexOf(CoreNames, low) >= 0 && f.Place != "windows") e.Add(3, "Has the name of a core Windows program (" + leaf + ") but is not in the Windows folder.");
            if (Regex.IsMatch(low, @"\.(pdf|doc|docx|xls|xlsx|jpg|jpeg|png|txt|mp3|mp4|zip)\.(exe|scr|com|pif|bat|cmd|vbs|js)$"))
                e.Add(3, "Has a double extension (looks like a document, is a program).");
            if (f.Place != "windows" && f.Place != "programs")
            {
                var dirLeaf = ""; try { dirLeaf = Path.GetFileName(Path.GetDirectoryName(file) ?? ""); } catch (ArgumentException) { }
                if (StartupFacts.LooksRandom(leaf)) e.Add(1, "Its name looks random or machine-made.");
                else if (dirLeaf.Length > 0 && StartupFacts.LooksRandom(dirLeaf)) e.Add(1, "Its folder name (" + dirLeaf + ") looks random or machine-made.");
            }
            var ext = Path.GetExtension(low);
            if (Array.IndexOf(StartupFacts.ScriptExt, ext) >= 0) e.Add(1, "A script (" + ext + "), not a program.");
        }
        AddArgReasons(e, cmdArgs);
    }

    private static void AddArgReasons(Entry e, string a)
    {
        if (a.Length == 0) return;
        if (Regex.IsMatch(a, @"(^|\s)-(e|en|enc|enco|encod|encode|encoded|encodedc|encodedcommand)\s+[A-Za-z0-9+/=]{16,}", RegexOptions.IgnoreCase)) e.Add(3, "Runs a hidden (encoded) PowerShell command.");
        else if (Regex.IsMatch(a, "(iex|invoke-expression|downloadstring|downloadfile|invoke-webrequest|frombase64string)", RegexOptions.IgnoreCase)) e.Add(2, "Downloads or builds code while it starts.");
        if (Regex.IsMatch(a, @"(^|\s)-w(indowstyle)?\s+hidden", RegexOptions.IgnoreCase)) e.Add(1, "Asks for a hidden window.");
        if (Regex.IsMatch(a, "(https?|ftp)://", RegexOptions.IgnoreCase)) e.Add(2, "Has a web address in its command line.");
        if (Regex.IsMatch(a, "(javascript|vbscript):", RegexOptions.IgnoreCase)) e.Add(3, "Runs script code given in its command line.");
        if (Regex.IsMatch(a, @"scrobj\.dll|/i:", RegexOptions.IgnoreCase)) e.Add(2, "Uses regsvr32 to run a script.");
    }

    private static Entry AddCommandEntry(Scan s, string category, string where, string name, string cmd, string? home)
    {
        var e = new Entry { Category = category, Where = where, Name = name, Command = cmd };
        if (cmd.Length > 0)
        {
            var sc = s.Facts.Split(cmd, home);
            AddFileReasons(s, e, sc.File, sc.Args);
        }
        else e.Add(1, "Empty command.");
        s.Entries.Add(e);
        return e;
    }

    // ---- the readers ----

    private static IEnumerable<(IRegistryView View, string Prefix, UserProfile? User, string Who)> Hives(Scan s)
    {
        if (s.Target.Software != null) yield return (s.Target.Software, "", null, "all users");
        foreach (var u in s.Target.Users)
            if (u.Hive != null) yield return (u.Hive, "Software\\", u, u.Name.Equals("Default", StringComparison.OrdinalIgnoreCase) ? "Default profile (copied to new users)" : "user " + u.Name);
    }

    private static void ReadRunKeys(Scan s)
    {
        foreach (var (view, prefix, user, who) in Hives(s))
        {
            foreach (var (key, label) in RunKeys)
            {
                if (user != null && key.StartsWith("Wow6432Node", StringComparison.OrdinalIgnoreCase)) continue;
                var kp = prefix + key;
                foreach (var name in view.ValueNames(kp))
                {
                    if (view.GetValue(kp, name) is not string cmd) continue;
                    var nm = name.Length > 0 ? name : "(Default)";
                    var e = AddCommandEntry(s, RunCategory, label + ", " + who, nm, cmd, user?.ProfileDir);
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
            var label = u.Name.Equals("Default", StringComparison.OrdinalIgnoreCase) ? "Default profile (copied to new users)" : "user " + u.Name;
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
            if (!seen.Add(fd.Dir) || !Directory.Exists(fd.Dir)) continue;
            IEnumerable<string> files;
            try { files = Directory.EnumerateFiles(fd.Dir).ToList(); }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { s.Ctx.Notes.Add("Could not list the startup folder " + s.Facts.Rel(fd.Dir) + "."); continue; }
            foreach (var file in files)
            {
                var name = Path.GetFileName(file);
                if (name.Equals("desktop.ini", StringComparison.OrdinalIgnoreCase)) continue;
                var e = new Entry { Category = FolderCategory, Where = "Startup folder, " + fd.Who, Name = name, Command = file };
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
                        if (f.Exists && f.Place == "user") e.Add(1, "That file lives in a user or temporary folder.");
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
                e.Add(3, "A per-user " + n + " replaces Windows' own " + n + " at this user's sign-in; Windows does not set one.");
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
                e.Add(2, "Whenever " + prog + " is started, Windows starts this program instead (a \"Debugger\" setting).");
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
