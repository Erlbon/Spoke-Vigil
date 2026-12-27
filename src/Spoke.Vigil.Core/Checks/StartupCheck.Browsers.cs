using System.Globalization;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace Spoke.Vigil;

/// <summary>
/// 2514A, slice 3: the browsers (Chrome, Edge, Firefox: extensions, search engine, start pages, policies), the Windows proxy and
/// the hosts file. Ported from IanitorStartupScan.ps1 (181A). Generic facts only (184A): a short known-GOOD list of search engines,
/// not a list of adware names.
/// </summary>
public sealed partial class StartupCheck
{
    private const string BrowserCategory = "Browsers (add-ons and settings)";
    private const string ProxyCategory = "Proxy and hosts";
    private const string InetSettings = @"Microsoft\Windows\CurrentVersion\Internet Settings";

    private static readonly string[] KnownSearch =
        { "bing.com", "duckduckgo.com", "ecosia.org", "startpage.com", "baidu.com", "qwant.com", "brave.com", "naver.com", "seznam.cz" };
    // these run under many country endings (google.de, google.co.uk, yahoo.co.jp): the name must be the label right before the ending
    private static readonly Regex KnownSearchLabels = new(@"^([a-z0-9-]+\.)*(google|yahoo|yandex)\.(com?(\.[a-z]{2})?|[a-z]{2,3})$");
    private static readonly string[] StoreUrls = { "clients2.google.com/service/update2/crx", "edge.microsoft.com/extensionwebstorebase/v1/crx" };
    private static readonly (string Key, string Browser)[] PolicyRoots =
        { (@"Policies\Google\Chrome", "Chrome"), (@"Policies\Microsoft\Edge", "Edge"), (@"Policies\Mozilla\Firefox", "Firefox") };
    private static readonly string[] AllSites = { "<all_urls>", "*://*/*", "http://*/*", "https://*/*" };

    // ---- small helpers ----

    private static JsonElement? ReadJson(string path)
    {
        try
        {
            using var stream = File.OpenRead(path);
            using var doc = JsonDocument.Parse(stream, new JsonDocumentOptions { AllowTrailingCommas = true, CommentHandling = JsonCommentHandling.Skip });
            return doc.RootElement.Clone();
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or JsonException) { return null; }
    }

    private static JsonElement? Prop(JsonElement? o, string name)
        => o is { ValueKind: JsonValueKind.Object } j && j.TryGetProperty(name, out var v) ? v : null;

    private static string Str(JsonElement? v) => v switch
    {
        { ValueKind: JsonValueKind.String } j => j.GetString() ?? "",
        { ValueKind: JsonValueKind.Number or JsonValueKind.True or JsonValueKind.False } j => j.ToString(),
        _ => "",
    };

    private static int? Num(JsonElement? v) => v is { ValueKind: JsonValueKind.Number } j && j.TryGetInt32(out var i) ? i : null;

    private static bool? Bool(JsonElement? v) => v is { ValueKind: JsonValueKind.True } ? true : v is { ValueKind: JsonValueKind.False } ? false : null;

    private static bool Truthy(JsonElement? v) => v switch
    {
        { ValueKind: JsonValueKind.True } => true,
        { ValueKind: JsonValueKind.Number } j => j.TryGetDouble(out var d) && d != 0,
        { ValueKind: JsonValueKind.String } j => (j.GetString() ?? "").Length > 0,
        { ValueKind: JsonValueKind.Array } j => j.GetArrayLength() > 0,
        { ValueKind: JsonValueKind.Object } => true,
        _ => false,
    };

    /// <summary>The strings of a JSON array (or one string).</summary>
    private static IEnumerable<string> Items(JsonElement? v)
    {
        if (v is { ValueKind: JsonValueKind.Array } a) foreach (var x in a.EnumerateArray()) yield return Str(x);
        else if (v is { ValueKind: JsonValueKind.String } j) yield return j.GetString() ?? "";
    }

    private static List<string> SubDirs(string path)
    {
        try { return Directory.Exists(path) ? Directory.EnumerateDirectories(path).ToList() : new List<string>(); }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { return new List<string>(); }
    }

    private static bool IsKnownSearch(string url)
    {
        if (url.Length == 0) return true;
        var m = Regex.Match(url, "^[a-z]+://([^/:]+)", RegexOptions.IgnoreCase);
        if (!m.Success) return false;
        var host = m.Groups[1].Value.ToLowerInvariant();
        return KnownSearchLabels.IsMatch(host) || KnownSearch.Any(d => host == d || host.EndsWith("." + d));
    }

    private static bool FromStore(string updateUrl) => StoreUrls.Any(su => updateUrl.Contains(su, StringComparison.OrdinalIgnoreCase));

    private static string ValueText(object? v) => v switch
    {
        string t => t,
        int or long or uint => Convert.ToString(v, CultureInfo.InvariantCulture) ?? "",
        string[] many => string.Join(";", many),
        _ => "",
    };

    private static string ExtensionName(string dir, JsonElement? manifest)
    {
        var n = Str(Prop(manifest, "name"));
        var m = Regex.Match(n, "^__MSG_(.+)__$");
        if (m.Success)
        {
            var loc = Str(Prop(manifest, "default_locale"));
            foreach (var l in new[] { loc.Length > 0 ? loc : "en", "en", "en_US" })
            {
                var j = ReadJson(Path.Combine(dir, "_locales", l, "messages.json"));
                if (j is { ValueKind: JsonValueKind.Object } o)
                    foreach (var p in o.EnumerateObject())
                        if (p.Name.Equals(m.Groups[1].Value, StringComparison.OrdinalIgnoreCase)) return Str(Prop(p.Value, "message"));
            }
        }
        return n;
    }

    // ---- Chrome and Edge ----

    private static void ReadChromium(Scan s, Dictionary<string, string> forced)
    {
        var kinds = new[] { ("Chrome", @"AppData\Local\Google\Chrome\User Data"), ("Edge", @"AppData\Local\Microsoft\Edge\User Data") };
        foreach (var u in s.Target.Users)
            foreach (var (browser, rel) in kinds)
                foreach (var pd in SubDirs(Path.Combine(u.ProfileDir, rel))
                    .Where(d => Path.GetFileName(d) == "Default" || Path.GetFileName(d).StartsWith("Profile ", StringComparison.OrdinalIgnoreCase)))
                {
                    var who = browser + ", " + Label(u) + ", profile " + Path.GetFileName(pd);
                    var prefs = ReadJson(Path.Combine(pd, "Preferences"));
                    var sec = ReadJson(Path.Combine(pd, "Secure Preferences"));
                    var settings = new Dictionary<string, JsonElement>();
                    foreach (var src in new[] { prefs, sec })
                        if (Prop(Prop(src, "extensions"), "settings") is { ValueKind: JsonValueKind.Object } so)
                            foreach (var p in so.EnumerateObject()) settings[p.Name] = p.Value;

                    // extensions: the folders on disk, with what the preferences say about each
                    var ids = SubDirs(Path.Combine(pd, "Extensions")).ToDictionary(d => Path.GetFileName(d), d => d);
                    foreach (var (id, st) in settings)
                    {
                        var loc = Num(Prop(st, "location"));
                        if (loc is 5 or 10) continue;                               // built into the browser
                        if (!ids.ContainsKey(id))
                        {
                            var pth = Str(Prop(st, "path"));
                            if (pth.Length == 0 || !Path.IsPathRooted(pth)) continue;
                            var ext = s.Facts.Expand(pth, u.ProfileDir);
                            if (ext.StartsWith(s.Facts.Root, StringComparison.OrdinalIgnoreCase)) ids[id] = ext;
                            else s.Ctx.Notes.Add("The extension folder " + ext + " is not on the target disk (another drive or a network path), so it was not read.");
                        }
                    }
                    foreach (var (id, dir) in ids)
                    {
                        var verDir = SubDirs(dir).OrderBy(d => Path.GetFileName(d), StringComparer.Ordinal).LastOrDefault() ?? dir;
                        JsonElement? st = settings.TryGetValue(id, out var stv) ? stv : null;
                        var man = ReadJson(Path.Combine(verDir, "manifest.json")) ?? Prop(st, "manifest");
                        if (man == null && st == null) continue;                   // not an extension (Chrome keeps a "Temp" folder here)
                        var loc = Num(Prop(st, "location"));
                        if (loc is 5 or 10) continue;
                        var name = ExtensionName(verDir, man);
                        if (name.Length == 0) name = id;
                        var e = new Entry { Category = BrowserCategory, Where = who + ", extension", Name = name, Command = "extension " + id, File = dir, Off = new TurnOffKey("extension-folder", dir) };
                        var store = FromStore(Str(Prop(man, "update_url"))) || Bool(Prop(st, "from_webstore")) == true;
                        if (loc == 4) e.Add(2, "Loaded from a folder (developer mode), not installed from a store.");
                        else if (!store) e.Add(2, "Not from the Chrome Web Store or Edge Add-ons (its update address points elsewhere, or it has none).");
                        else e.Add(0, "From the browser's own store.");
                        var perms = new List<string>();
                        foreach (var pn in new[] { "permissions", "host_permissions", "optional_permissions" }) perms.AddRange(Items(Prop(man, pn)));
                        if (Prop(man, "content_scripts") is { ValueKind: JsonValueKind.Array } cs)
                            foreach (var c in cs.EnumerateArray()) perms.AddRange(Items(Prop(c, "matches")));
                        if (perms.Any(p => AllSites.Contains(p))) e.Add(1, "Can read and change every website you visit.");
                        if (perms.Contains("proxy")) e.Add(1, "Can change the browser's proxy (where your web traffic goes).");
                        if (perms.Contains("management")) e.Add(1, "Can manage (turn off or remove) other extensions.");
                        if (forced.TryGetValue(id, out var by)) e.Add(2, "Forced on by a policy (" + by + "); it cannot be removed in the browser.");
                        if (Num(Prop(st, "state")) == 0 || Truthy(Prop(st, "disable_reasons"))) e.Add(0, "Turned off in the browser.");
                        try { var ct = Directory.GetCreationTime(dir); if (ct > DateTime.Now.AddDays(-NewDays)) AddNew(s, e, ct, "New: installed on "); }
                        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
                        e.Advice = "If a policy forces it on, turn off the policy entry too, or the browser installs it again.";
                        s.Entries.Add(e);
                    }

                    // search engine and start pages
                    var dsp = Prop(Prop(prefs, "default_search_provider_data"), "template_url_data");
                    if (dsp != null)
                    {
                        var url = Str(Prop(dsp, "url")); var sn = Str(Prop(dsp, "short_name"));
                        var e = new Entry { Category = BrowserCategory, Where = who + ", search engine", Name = sn.Length > 0 ? sn : "Search engine", Command = url };
                        if (IsKnownSearch(url)) e.Add(0, "A well-known search engine."); else e.Add(2, "Not one of the well-known search engines.");
                        e.Advice = "Change it in the browser: Settings, Search engine (or Settings, Reset settings).";
                        s.Entries.Add(e);
                    }
                    var hp = Str(Prop(prefs, "homepage"));
                    var urls = new List<string>();
                    var ses = Prop(prefs, "session");
                    if (Num(Prop(ses, "restore_on_startup")) == 4) urls.AddRange(Items(Prop(ses, "startup_urls")));
                    if (hp.Length > 0 && Bool(Prop(prefs, "homepage_is_newtabpage")) != true) urls.Insert(0, hp);
                    foreach (var su in urls.Where(x => x.Length > 0).Distinct())
                    {
                        var e = new Entry { Category = BrowserCategory, Where = who + ", start page", Name = su, Command = su };
                        if (IsKnownSearch(su)) e.Add(0, "A well-known search site."); else e.Add(1, "Opens when the browser starts. Check that you chose it.");
                        e.Advice = "Change it in the browser: Settings, On start-up (or Settings, Reset settings).";
                        s.Entries.Add(e);
                    }
                }
    }

    // ---- Firefox ----

    private static Dictionary<string, string> ReadFirefoxPrefs(string file)
    {
        var m = new Dictionary<string, string>();
        try
        {
            if (!File.Exists(file)) return m;
            foreach (var ln in File.ReadAllLines(file))
            {
                var r = Regex.Match(ln, @"^\s*user_pref\(""([^""]+)"",\s*(.+)\);\s*$");
                if (r.Success) m[r.Groups[1].Value] = r.Groups[2].Value.Trim().Trim('"');
            }
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { }
        return m;
    }

    private static void ReadFirefox(Scan s)
    {
        foreach (var u in s.Target.Users)
            foreach (var pd in SubDirs(Path.Combine(u.ProfileDir, @"AppData\Roaming\Mozilla\Firefox\Profiles")))
            {
                var who = "Firefox, " + Label(u) + ", profile " + Path.GetFileName(pd);
                var j = ReadJson(Path.Combine(pd, "extensions.json"));
                if (Prop(j, "addons") is { ValueKind: JsonValueKind.Array } addons)
                    foreach (var a in addons.EnumerateArray())
                    {
                        if (Str(Prop(a, "type")) != "extension") continue;
                        var loc = Str(Prop(a, "location"));
                        // built into Firefox: app-system-*, app-builtin and (newer Firefox) app-builtin-addons
                        if (loc.StartsWith("app-system", StringComparison.OrdinalIgnoreCase) || loc.StartsWith("app-builtin", StringComparison.OrdinalIgnoreCase)) continue;
                        var id = Str(Prop(a, "id"));
                        var name = Str(Prop(Prop(a, "defaultLocale"), "name"));
                        if (name.Length == 0) name = id;
                        var path = s.Facts.Expand(Str(Prop(a, "path")), u.ProfileDir);
                        var e = new Entry { Category = BrowserCategory, Where = who + ", extension", Name = name, Command = "extension " + id, File = path, Off = new TurnOffKey("extension-file", path) };
                        if (Regex.IsMatch(Str(Prop(a, "sourceURI")), @"^https://(addons\.mozilla\.org|addons\.cdn\.mozilla\.net|archive\.mozilla\.org/pub/system-addons)/")) e.Add(0, "From Mozilla's own add-on servers.");
                        else e.Add(1, "Not installed from addons.mozilla.org (installed by a program, or from a file).");
                        if (loc != "app-profile") e.Add(1, "Installed from outside the profile (" + loc + "), usually by another program.");
                        var origins = Items(Prop(Prop(a, "userPermissions"), "origins")).Concat(Items(Prop(Prop(a, "optionalPermissions"), "origins")));
                        if (origins.Any(o => o is "<all_urls>" or "*://*/*")) e.Add(1, "Can read and change every website you visit.");
                        if (Bool(Prop(a, "active")) == false) e.Add(0, "Turned off in Firefox.");
                        if (Prop(a, "installDate") is { ValueKind: JsonValueKind.Number } it && it.TryGetDouble(out var ms))
                        {
                            var d = DateTime.UnixEpoch.AddMilliseconds(ms).ToLocalTime();
                            if (d > DateTime.Now.AddDays(-NewDays)) AddNew(s, e, d, "New: installed on ");
                        }
                        s.Entries.Add(e);
                    }
                var p = ReadFirefoxPrefs(Path.Combine(pd, "prefs.js"));
                if (p.TryGetValue("browser.startup.homepage", out var hp) && hp.Length > 0 && !Regex.IsMatch(hp, "^(about:|chrome://|moz-extension://)"))
                    foreach (var su in hp.Split('|'))
                    {
                        var e = new Entry { Category = BrowserCategory, Where = who + ", start page", Name = su, Command = su };
                        if (IsKnownSearch(su)) e.Add(0, "A well-known search site."); else e.Add(1, "Opens when Firefox starts. Check that you chose it.");
                        e.Advice = "Change it in Firefox: Settings, Home (or Help, More troubleshooting information, Refresh Firefox).";
                        s.Entries.Add(e);
                    }
                if (p.TryGetValue("network.proxy.type", out var pt) && pt is "1" or "2")
                {
                    var val = pt == "2" ? "PAC file " + p.GetValueOrDefault("network.proxy.autoconfig_url", "")
                        : p.GetValueOrDefault("network.proxy.http", "") + ":" + p.GetValueOrDefault("network.proxy.http_port", "");
                    var e = new Entry { Category = ProxyCategory, Where = who + ", proxy", Name = "Firefox proxy", Command = val };
                    e.Add(2, "Firefox sends web traffic through a proxy set in its own settings. Some companies do this. Adware does it to watch or change pages.");
                    e.Advice = "Change it in Firefox: Settings, Network settings.";
                    s.Entries.Add(e);
                }
            }
        foreach (var pf in new[] { @"Program Files\Mozilla Firefox\distribution\policies.json", @"Program Files (x86)\Mozilla Firefox\distribution\policies.json" })
        {
            var f = Path.Combine(s.Facts.Root, pf);
            if (!File.Exists(f)) continue;
            var j = ReadJson(f);
            var pol = Prop(j, "policies");
            var names = pol is { ValueKind: JsonValueKind.Object } po ? po.EnumerateObject().Select(x => x.Name).ToList() : new List<string>();
            var e = new Entry { Category = BrowserCategory, Where = "Firefox policies file, all users", Name = "policies.json", Command = f, File = f };
            e.Add(1, "A policies file sets Firefox settings that cannot be changed in Firefox: " + (names.Count > 0 ? string.Join(", ", names) : "not readable")
                + ". Normal in a company, unusual on a home PC.");
            if (Prop(pol, "ExtensionSettings") is { ValueKind: JsonValueKind.Object } es)
                foreach (var x in es.EnumerateObject())
                {
                    var iu = Str(Prop(x.Value, "install_url"));
                    if (iu.Length > 0 && !Regex.IsMatch(iu, @"^https://addons\.mozilla\.org/")) e.Add(2, "Installs an extension from outside addons.mozilla.org: " + iu);
                }
            s.Entries.Add(e);
        }
    }

    // ---- browser policies in the registry; returns the forced extension ids and who forces them ----

    private static Dictionary<string, string> ReadPolicies(Scan s)
    {
        var forced = new Dictionary<string, string>();
        foreach (var (view, prefix, _, hiveWho) in Hives(s))
            foreach (var (key, browser) in PolicyRoots)
            {
                var kp = prefix + key;
                if (!view.KeyExists(kp)) continue;
                var who = browser + " policy, " + hiveWho;
                foreach (var name in view.ValueNames(kp))
                {
                    var val = ValueText(view.GetValue(kp, name));
                    var e = new Entry { Category = BrowserCategory, Where = who, Name = name.Length > 0 ? name : "(Default)", Command = val };
                    if (Regex.IsMatch(name, "^(Proxy|ProxyServer|ProxyPacUrl|ProxyMode|ProxySettings)$", RegexOptions.IgnoreCase))
                        e.Add(2, "A policy sets the browser's proxy (where web traffic goes).");
                    else if (Regex.IsMatch(name, "(Homepage|NewTabPage|RestoreOnStartup|DefaultSearchProvider|SearchEngines)", RegexOptions.IgnoreCase))
                    {
                        if (Regex.IsMatch(name, "URL$", RegexOptions.IgnoreCase) && !IsKnownSearch(val))
                            e.Add(2, "A policy sets the start page or search engine to a site that is not a well-known search engine.");
                        else e.Add(1, "A policy sets the start page or search engine; it cannot be changed in the browser.");
                    }
                    else e.Add(1, "A browser policy: normal in a company, unusual on a home PC.");
                    s.Entries.Add(e);
                }
                foreach (var sub in view.SubKeyNames(kp))
                {
                    foreach (var name in view.ValueNames(kp + "\\" + sub))
                    {
                        var val = ValueText(view.GetValue(kp + "\\" + sub, name));
                        var e = new Entry { Category = BrowserCategory, Where = who + ", " + sub, Name = sub + " " + name, Command = val };
                        if (sub == "ExtensionInstallForcelist")
                        {
                            var parts = val.Split(';', 2); var id = parts[0].Trim();
                            e.Name = "Forced extension " + id;
                            if (id.Length > 0) forced[id] = who;
                            var store = parts.Length <= 1 || parts[1].Length == 0 || FromStore(parts[1]);
                            e.Add(2, "Forces an extension on; it cannot be removed in the browser.");
                            if (!store) e.Add(2, "From outside the browser's store.");
                        }
                        else if (Regex.IsMatch(sub, "(RestoreOnStartupURLs|NewTabPage)", RegexOptions.IgnoreCase))
                        {
                            if (IsKnownSearch(val)) e.Add(1, "A policy sets a start page."); else e.Add(2, "A policy sets a start page that is not a well-known search site.");
                        }
                        else e.Add(1, "A browser policy list: normal in a company, unusual on a home PC.");
                        s.Entries.Add(e);
                    }
                }
            }
        return forced;
    }

    // ---- the Windows proxy and the hosts file ----

    private static void ReadProxyAndHosts(Scan s)
    {
        foreach (var u in s.Target.Users)
        {
            if (u.Hive == null) continue;
            var kp = "Software\\" + InetSettings;
            var enabled = u.Hive.GetValue(kp, "ProxyEnable") is int en && en == 1;
            var srv = u.Hive.GetValue(kp, "ProxyServer") as string ?? "";
            var pac = u.Hive.GetValue(kp, "AutoConfigURL") as string ?? "";
            if (enabled && srv.Length > 0)
            {
                var e = new Entry { Category = ProxyCategory, Where = "Windows proxy, " + Label(u), Name = "Proxy server", Command = srv, Off = new TurnOffKey("proxy", @"HKCU\" + kp, "ProxyEnable") };
                e.Add(2, "Web traffic goes through a proxy. Some companies do this. Adware does it to watch or change pages.");
                if (Regex.IsMatch(srv, @"^(127\.|localhost|\[?::1)", RegexOptions.IgnoreCase))
                    e.Add(0, "The proxy is a program on this PC itself (some security and developer tools do this too).");
                s.Entries.Add(e);
            }
            if (pac.Length > 0)
            {
                var e = new Entry { Category = ProxyCategory, Where = "Windows proxy script, " + Label(u), Name = "Proxy script (PAC)", Command = pac, Off = new TurnOffKey("proxy", @"HKCU\" + kp, "AutoConfigURL") };
                e.Add(2, "A proxy script decides where web traffic goes. Some companies do this. Adware does it too.");
                s.Entries.Add(e);
            }
        }
        var hf = Path.Combine(s.Facts.Root, @"Windows\System32\drivers\etc\hosts");
        if (!File.Exists(hf)) return;
        List<string> lines;
        try { lines = File.ReadAllLines(hf).Select(l => Regex.Replace(l, "#.*$", "").Trim()).Where(l => l.Length > 0).ToList(); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { return; }
        var extra = lines.Where(l => !Regex.IsMatch(l, @"^(127\.0\.0\.1|::1)\s+localhost\s*$")).ToList();
        if (extra.Count == 0) return;
        var redirected = extra.Where(l => !Regex.IsMatch(l, @"^(0\.0\.0\.0|127\.0\.0\.1|::1|::)\s")).ToList();
        var h = new Entry
        {
            Category = ProxyCategory, Where = "hosts file", Name = "hosts", File = hf,
            Command = extra.Count + " line(s): " + string.Join("; ", extra.Take(3)) + (extra.Count > 3 ? "; ..." : ""),
        };
        if (redirected.Count > 0) h.Add(2, "Sends " + (redirected.Count == 1 ? "1 web name" : redirected.Count + " web names") + " to another address than the real one.");
        else h.Add(0, "Only blocks names (sends them nowhere), as ad blockers do.");
        h.Advice = "Open the hosts file to check the lines (Show in folder). A clean hosts file has no active lines.";
        s.Entries.Add(h);
    }
}
