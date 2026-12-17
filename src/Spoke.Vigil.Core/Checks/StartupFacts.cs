using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Text.RegularExpressions;

namespace Spoke.Vigil;

/// <summary>What the Startup check knows about one file: where it sits, its date, its maker and its signature.</summary>
public sealed class FileFacts
{
    public string Path { get; init; } = "";
    public bool Exists { get; set; }
    public bool IsDir { get; set; }
    /// <summary>"windows", "programs", "user" (AppData, Temp, ProgramData...), "other", or "away" (another drive).</summary>
    public string Place { get; set; } = "other";
    public DateTime? Created { get; set; }
    public DateTime? FolderCreated { get; set; }
    public string Company { get; set; } = "";
    /// <summary>"ms", "signed", "none" or "unknown": "unknown" is never held against a file.</summary>
    public string SigKind { get; set; } = "unknown";
    public string SigWho { get; set; } = "";
}

public sealed record SplitCommand(string Exe, string Args, string File);

public sealed record ShortcutTarget(string Target, string Args);

/// <summary>
/// Ported from Ianitor's IanitorStartupScan.ps1 (the path, command-line, shortcut and file-fact helpers). Generic facts only
/// (184A): no list of bad names. Reads the target's files; never writes.
/// </summary>
public sealed class StartupFacts
{
    private static readonly string[] HostExe = { "rundll32.exe", "regsvr32.exe", "cmd.exe", "powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe", "mshta.exe" };
    public static readonly string[] ScriptExt = { ".vbs", ".vbe", ".js", ".jse", ".wsf", ".wsh", ".hta", ".ps1", ".bat", ".cmd", ".scr", ".pif" };

    private readonly string _root;
    private readonly ISignatureChecker _sig;
    private readonly Dictionary<string, FileFacts> _facts = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, bool?> _userCanChange = new(StringComparer.OrdinalIgnoreCase);

    public StartupFacts(string root, ISignatureChecker sig)
    {
        _root = root.TrimEnd('\\') + "\\";
        _sig = sig;
    }

    public string Root => _root;

    /// <summary>A program that runs other code (powershell, cmd, rundll32 ...).</summary>
    public static bool IsHostProgram(string file) => Array.IndexOf(HostExe, System.IO.Path.GetFileName(file).ToLowerInvariant()) >= 0;

    [System.Runtime.InteropServices.DllImport("shlwapi.dll", CharSet = System.Runtime.InteropServices.CharSet.Unicode)]
    private static extern int SHLoadIndirectString(string source, StringBuilder buffer, uint size, IntPtr reserved);

    /// <summary>A text from a Windows file's string table (Windows finds its .mui beside it); empty when it cannot be read.</summary>
    public static string ResourceText(string file, int id)
    {
        try
        {
            var sb = new StringBuilder(512);
            return SHLoadIndirectString("@" + file + "," + id, sb, 512, IntPtr.Zero) == 0 ? sb.ToString().Trim() : "";
        }
        catch (Exception e) when (e is DllNotFoundException or EntryPointNotFoundException) { return ""; }
    }

    public string Rel(string path) => path.StartsWith(_root, StringComparison.OrdinalIgnoreCase) ? path.Substring(_root.Length) : path;

    // ---- paths ----

    /// <summary>A path as the target Windows wrote it, as the same file on the target disk. C: in its own registry is the target root.</summary>
    public string Expand(string? text, string? home)
    {
        if (string.IsNullOrWhiteSpace(text)) return "";
        var t = text.Trim().Trim('"');
        if (t.StartsWith(_root, StringComparison.OrdinalIgnoreCase)) return t;
        if (t.StartsWith(@"\??\", StringComparison.Ordinal)) t = t.Substring(4);
        var m = Regex.Match(t, @"^([A-Za-z]):\\");
        if (m.Success && m.Groups[1].Value.Equals("C", StringComparison.OrdinalIgnoreCase)) return System.IO.Path.Combine(_root, t.Substring(3));
        var win = System.IO.Path.Combine(_root, "Windows");
        var vars = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            ["SystemRoot"] = win, ["windir"] = win, ["SystemDrive"] = _root.TrimEnd('\\'),
            ["ProgramFiles"] = System.IO.Path.Combine(_root, "Program Files"), ["ProgramW6432"] = System.IO.Path.Combine(_root, "Program Files"),
            ["ProgramFiles(x86)"] = System.IO.Path.Combine(_root, "Program Files (x86)"),
            ["CommonProgramFiles"] = System.IO.Path.Combine(_root, @"Program Files\Common Files"),
            ["CommonProgramFiles(x86)"] = System.IO.Path.Combine(_root, @"Program Files (x86)\Common Files"),
            ["ProgramData"] = System.IO.Path.Combine(_root, "ProgramData"), ["ALLUSERSPROFILE"] = System.IO.Path.Combine(_root, "ProgramData"),
            ["PUBLIC"] = System.IO.Path.Combine(_root, @"Users\Public"),
        };
        if (home != null)
        {
            vars["USERPROFILE"] = home;
            vars["APPDATA"] = System.IO.Path.Combine(home, @"AppData\Roaming");
            vars["LOCALAPPDATA"] = System.IO.Path.Combine(home, @"AppData\Local");
            vars["TEMP"] = System.IO.Path.Combine(home, @"AppData\Local\Temp");
            vars["TMP"] = vars["TEMP"];
        }
        else { vars["TEMP"] = System.IO.Path.Combine(win, "Temp"); vars["TMP"] = vars["TEMP"]; }
        t = Regex.Replace(t, "%([^%]+)%", mm => vars.TryGetValue(mm.Groups[1].Value, out var v) ? v : mm.Value);
        if (Regex.IsMatch(t, @"^\\SystemRoot\\", RegexOptions.IgnoreCase)) t = System.IO.Path.Combine(win, t.Substring(12));
        else if (Regex.IsMatch(t, @"^system32\\", RegexOptions.IgnoreCase)) t = System.IO.Path.Combine(win, t);
        return t;
    }

    /// <summary>A bare program name ("rundll32", "cmd.exe") becomes the Windows copy of it; else the expanded path.</summary>
    private string ResolveExe(string exe, string? home)
    {
        var p = Expand(exe, home);
        if (p.Length > 0 && p.IndexOfAny(new[] { '\\', '/' }) < 0)
        {
            var n = System.IO.Path.GetExtension(p).Length == 0 ? p + ".exe" : p;
            foreach (var d in new[] { @"Windows\System32", "Windows", @"Windows\System32\WindowsPowerShell\v1.0", @"Windows\SysWOW64" })
            {
                var c = System.IO.Path.Combine(_root, d, n);
                if (File.Exists(c)) return c;
            }
            return n;
        }
        return p;
    }

    /// <summary>A command line becomes the program, its arguments and the file that really runs (the payload of rundll32 and the like).</summary>
    public SplitCommand Split(string cmd, string? home)
    {
        var c = cmd.Trim();
        string exe, rest = "";
        if (c.StartsWith('"'))
        {
            var e = c.IndexOf('"', 1);
            if (e > 0) { exe = c.Substring(1, e - 1); rest = c.Substring(e + 1).Trim(); } else exe = c.Trim('"');
        }
        else
        {
            // unquoted: the shortest run of words that ends in a program extension, else the first word
            var words = c.Split(' ');
            exe = words[0]; rest = string.Join(" ", words.Skip(1));
            for (var i = 0; i < words.Length; i++)
            {
                var cand = string.Join(" ", words.Take(i + 1));
                if (Regex.IsMatch(cand, @"\.(exe|com|bat|cmd|dll|sys|scr|vbs|js|ps1|hta|cpl|lnk|pif|msi)$", RegexOptions.IgnoreCase))
                {
                    exe = cand; rest = string.Join(" ", words.Skip(i + 1)); break;
                }
            }
        }
        var exePath = ResolveExe(exe, home);
        var file = exePath;
        var leaf = ""; try { leaf = System.IO.Path.GetFileName(exePath).ToLowerInvariant(); } catch (ArgumentException) { }
        if (Array.IndexOf(HostExe, leaf) >= 0 && rest.Length > 0)
        {
            var payload = "";
            switch (leaf)
            {
                case "rundll32.exe": payload = rest.Split(',')[0]; break;
                case "regsvr32.exe":
                case "wscript.exe":
                case "cscript.exe":
                case "mshta.exe":
                    payload = rest.Split(' ').FirstOrDefault(w => w.Length > 0 && !Regex.IsMatch(w, "^[/-]")) ?? ""; break;
                case "powershell.exe":
                case "pwsh.exe":
                    { var m = Regex.Match(rest, @"-f(ile)?\s+(""[^""]+""|\S+)", RegexOptions.IgnoreCase); if (m.Success) payload = m.Groups[2].Value; break; }
                case "cmd.exe":
                    { var m = Regex.Match(rest, @"/[ck]\s+(""[^""]+""|\S+)", RegexOptions.IgnoreCase); if (m.Success) payload = m.Groups[1].Value; break; }
            }
            payload = payload.Trim().Trim('"');
            if (payload.Length > 0 && !Regex.IsMatch(payload, "^(https?|javascript|vbscript):", RegexOptions.IgnoreCase))
            {
                var pp = ResolveExe(payload, home);
                if (pp.IndexOfAny(new[] { '\\', '/' }) >= 0 || File.Exists(pp)) file = pp;
            }
        }
        return new SplitCommand(exePath, rest, file);
    }

    // ---- shortcuts ([MS-SHLLINK]) ----

    public static ShortcutTarget? ReadShortcut(string path)
    {
        try
        {
            var b = File.ReadAllBytes(path);
            if (b.Length < 0x4c || BitConverter.ToUInt32(b, 0) != 0x4c) return null;
            var flags = BitConverter.ToUInt32(b, 0x14);
            var uni = (flags & 0x80) != 0;
            var o = 0x4c;
            if ((flags & 0x1) != 0) o += 2 + BitConverter.ToUInt16(b, o);
            var target = "";
            if ((flags & 0x2) != 0)
            {
                var li = o; var liSize = (int)BitConverter.ToUInt32(b, li); var liHead = BitConverter.ToUInt32(b, li + 4);
                var baseOff = (int)BitConverter.ToUInt32(b, li + 16); var sufOff = (int)BitConverter.ToUInt32(b, li + 24);
                string ReadA(int at) { var e = at; while (e < b.Length && b[e] != 0) e++; return Encoding.Latin1.GetString(b, at, e - at); }
                string ReadW(int at) { var e = at; while (e + 1 < b.Length && (b[e] != 0 || b[e + 1] != 0)) e += 2; return Encoding.Unicode.GetString(b, at, e - at); }
                if (liHead >= 0x24)
                {
                    var bu = (int)BitConverter.ToUInt32(b, li + 28); var su = (int)BitConverter.ToUInt32(b, li + 32);
                    if (bu != 0) target = ReadW(li + bu) + (su != 0 ? ReadW(li + su) : "");
                }
                if (target.Length == 0 && baseOff != 0) target = ReadA(li + baseOff) + (sufOff != 0 ? ReadA(li + sufOff) : "");
                o += liSize;
            }
            var strs = new Dictionary<string, string>();
            foreach (var (bit, key) in new[] { (0x4, "Name"), (0x8, "Rel"), (0x10, "Dir"), (0x20, "Args"), (0x40, "Icon") })
            {
                if ((flags & bit) == 0) continue;
                int n = BitConverter.ToUInt16(b, o); o += 2;
                if (uni) { strs[key] = Encoding.Unicode.GetString(b, o, n * 2); o += n * 2; }
                else { strs[key] = Encoding.Latin1.GetString(b, o, n); o += n; }
            }
            // extra data: the environment-variable block holds the target with %vars% when there is no LinkInfo
            if (target.Length == 0)
            {
                while (o + 8 <= b.Length)
                {
                    var sz = (int)BitConverter.ToUInt32(b, o); if (sz < 8) break;
                    if (BitConverter.ToUInt32(b, o + 4) == 0xA0000001 && o + 788 <= b.Length)
                    {
                        target = Encoding.Unicode.GetString(b, o + 268, 520).Split('\0')[0];
                        if (target.Length == 0) target = Encoding.Latin1.GetString(b, o + 8, 260).Split('\0')[0];
                        break;
                    }
                    o += sz;
                }
            }
            if (target.Length == 0 && strs.TryGetValue("Rel", out var rel) && rel.Length > 0)
                target = System.IO.Path.GetFullPath(System.IO.Path.Combine(System.IO.Path.GetDirectoryName(path)!, rel));
            return new ShortcutTarget(target, strs.GetValueOrDefault("Args", ""));
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or ArgumentException or IndexOutOfRangeException) { return null; }
    }

    // ---- facts about one file ----

    /// <summary>Looks machine-made: a GUID, a long hex run, letters with almost no vowels, or digits and letters mixed many times.</summary>
    public static bool LooksRandom(string name)
    {
        var b = System.IO.Path.GetFileNameWithoutExtension(name);
        if (Regex.IsMatch(b, @"^\{?[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\}?$")) return true;
        if (Regex.IsMatch(b, "^[0-9a-fA-F]{12,}$")) return true;
        var letters = Regex.Replace(b, "[^A-Za-z]", "");
        if (letters.Length >= 7)
        {
            var vow = Regex.Replace(letters, "[^AEIOUYaeiouy]", "").Length;
            if ((double)vow / letters.Length < 0.15) return true;
            if (Regex.IsMatch(letters, "[^AEIOUYaeiouy]{6,}")) return true;
        }
        if (b.Length >= 8 && Regex.IsMatch(b, "^[A-Za-z0-9]+$") && Regex.Matches(b, "(?<=[A-Za-z])(?=[0-9])|(?<=[0-9])(?=[A-Za-z])").Count >= 4) return true;
        return false;
    }

    public string PlaceOf(string path)
    {
        // a variable that Expand could not resolve (%APPDATA% outside a user hive) is expanded per user by Windows at run time
        if (path.Contains('%')) return "user";
        if (!path.StartsWith(_root, StringComparison.OrdinalIgnoreCase)) return "away";
        try { path = System.IO.Path.GetFullPath(path); }
        catch (Exception e) when (e is ArgumentException or NotSupportedException or IOException) { return "other"; }
        if (!path.StartsWith(_root, StringComparison.OrdinalIgnoreCase)) return "away";
        var rel = path.Substring(_root.Length);
        if (Regex.IsMatch(rel, @"^Windows\\Temp\\", RegexOptions.IgnoreCase)) return "user";
        if (Regex.IsMatch(rel, @"^Windows\\", RegexOptions.IgnoreCase)) return "windows";
        if (Regex.IsMatch(rel, @"^Program Files( \(x86\))?\\", RegexOptions.IgnoreCase)) return "programs";
        if (Regex.IsMatch(rel, @"^(ProgramData\\|Users\\Public\\|Users\\[^\\]+\\(AppData|Downloads|Desktop|Documents)\\|\$Recycle\.Bin\\|Temp\\|Tmp\\)", RegexOptions.IgnoreCase)) return "user";
        return "other";
    }

    public FileFacts Facts(string path)
    {
        if (string.IsNullOrEmpty(path)) return new FileFacts { Path = "" };
        if (_facts.TryGetValue(path, out var cached)) return cached;
        var f = new FileFacts { Path = path, Place = PlaceOf(path) };
        if (f.Place != "away")
        {
            try
            {
                FileSystemInfo it = Directory.Exists(path) ? new DirectoryInfo(path) : new FileInfo(path);
                if (it.Exists)
                {
                    f.Exists = true; f.IsDir = it is DirectoryInfo; f.Created = it.CreationTime;
                    if (it is FileInfo)
                    {
                        try { f.Company = System.Diagnostics.FileVersionInfo.GetVersionInfo(path).CompanyName ?? ""; } catch (IOException) { }
                        var (signed, who) = _sig.Check(path);
                        switch (signed)
                        {
                            case Signed.Yes:
                                if (who != null && who.StartsWith("Microsoft", StringComparison.OrdinalIgnoreCase)) { f.SigKind = "ms"; f.SigWho = "Microsoft"; }
                                else if (who != null) { f.SigKind = "signed"; f.SigWho = who; }
                                else f.SigKind = f.Place == "windows" || f.Company.StartsWith("Microsoft", StringComparison.OrdinalIgnoreCase) ? "ms" : "signed";
                                break;
                            case Signed.No: f.SigKind = "none"; break;
                        }
                        // a catalog-signed file (Windows' own, WHQL drivers) can read "not signed" from the file itself
                        if (f.SigKind == "none" && f.Company.Trim().Length > 0 && (f.Place == "windows" || f.Place == "programs")) f.SigKind = "unknown";
                    }
                    try { f.FolderCreated = new DirectoryInfo(System.IO.Path.GetDirectoryName(path)!).CreationTime; } catch (Exception e) when (e is IOException or ArgumentException) { }
                }
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException) { }
        }
        _facts[path] = f;
        return f;
    }

    /// <summary>Can an ordinary user change or replace this file? Null when the access lists cannot be read.</summary>
    public bool? UserCanChange(string file)
    {
        if (_userCanChange.TryGetValue(file, out var known)) return known;
        bool? res;
        try
        {
            var fa = new FileInfo(file).GetAccessControl();
            var da = new DirectoryInfo(System.IO.Path.GetDirectoryName(file)!).GetAccessControl();
            // file: write, append, delete, change permissions, take ownership, generic all/write; folder: delete-children, generic all/write
            res = Grants(fa, 0x500D0006) || Grants(da, 0x50000040);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or ArgumentException or InvalidOperationException or PlatformNotSupportedException) { res = null; }
        _userCanChange[file] = res;
        return res;
    }

    private static readonly string[] UserSids = { "S-1-1-0", "S-1-5-11", "S-1-5-32-545", "S-1-5-4" };

    private static bool Grants(FileSystemSecurity acl, long mask)
    {
        foreach (FileSystemAccessRule r in acl.GetAccessRules(true, true, typeof(SecurityIdentifier)))
        {
            if (r.AccessControlType != AccessControlType.Allow) continue;
            if ((r.PropagationFlags & PropagationFlags.InheritOnly) != 0) continue;
            if (Array.IndexOf(UserSids, r.IdentityReference.Value) < 0) continue;
            if (((long)(int)r.FileSystemRights & mask) != 0) return true;
        }
        return false;
    }
}
