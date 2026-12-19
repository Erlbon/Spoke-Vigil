namespace Spoke.Vigil.Tests;

/// <summary>2514A: the Startup check on an in-memory registry and a throw-away folder tree. Nothing of this PC is read.</summary>
public sealed class StartupCheckTests : IDisposable
{
    private sealed class FakeRegistry : IRegistryView
    {
        private readonly Dictionary<string, Dictionary<string, object>> _keys = new(StringComparer.OrdinalIgnoreCase);
        public void Set(string key, string name, object value)
        {
            if (!_keys.TryGetValue(key, out var v)) _keys[key] = v = new Dictionary<string, object>(StringComparer.OrdinalIgnoreCase);
            v[name] = value;
        }
        public bool KeyExists(string path) => _keys.Keys.Any(k => k.Equals(path, StringComparison.OrdinalIgnoreCase) || k.StartsWith(path + "\\", StringComparison.OrdinalIgnoreCase));
        public IReadOnlyList<string> SubKeyNames(string path) => _keys.Keys
            .Where(k => k.StartsWith(path + "\\", StringComparison.OrdinalIgnoreCase))
            .Select(k => k.Substring(path.Length + 1).Split('\\')[0]).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        public IReadOnlyList<string> ValueNames(string path) => _keys.TryGetValue(path, out var v) ? v.Keys.ToList() : new List<string>();
        public object? GetValue(string path, string name) => _keys.TryGetValue(path, out var v) && v.TryGetValue(name, out var o) ? o : null;
        public DateTime? LastWriteUtc(string path) => null;
    }

    private sealed class FakeTarget : IWindowsTarget
    {
        public bool IsLive { get; init; }
        public string Description => "test";
        public string Root { get; init; } = "";
        public IRegistryView? Software { get; init; }
        public IRegistryView? System { get; init; }
        public IReadOnlyList<UserProfile> Users { get; init; } = Array.Empty<UserProfile>();
        public IReadOnlyList<string> Problems => Array.Empty<string>();
        public IReadOnlyList<EventConsumer> EventConsumers { get; init; } = Array.Empty<EventConsumer>();
    }

    private sealed class FakeSig : ISignatureChecker
    {
        public Dictionary<string, (Signed, string?)> Map = new(StringComparer.OrdinalIgnoreCase);
        public (Signed Signed, string? Publisher) Check(string path) => Map.GetValueOrDefault(path, (Signed.No, null));
    }

    private readonly string _folder = Path.Combine(Path.GetTempPath(), "VigilStartup-" + Guid.NewGuid().ToString("N").Substring(0, 10));
    private readonly string _root;
    private readonly FakeRegistry _sw = new();
    private readonly FakeRegistry _user = new();
    private readonly FakeRegistry _sys = new();
    private readonly FakeSig _sig = new();

    private const string Run = @"Microsoft\Windows\CurrentVersion\Run";
    private const string Winlogon = @"Microsoft\Windows NT\CurrentVersion\Winlogon";

    public StartupCheckTests()
    {
        _root = Path.Combine(_folder, "D");
        Directory.CreateDirectory(Path.Combine(_root, "Windows", "System32"));
    }

    public void Dispose()
    {
        try { Directory.Delete(_folder, true); } catch (IOException) { } catch (UnauthorizedAccessException) { }
    }

    /// <summary>A file made long ago, so "New" does not add a point to every test.</summary>
    private string File_(string relative)
    {
        var p = Path.Combine(_root, relative);
        Directory.CreateDirectory(Path.GetDirectoryName(p)!);
        File.WriteAllText(p, "x");
        File.SetCreationTime(p, new DateTime(2020, 1, 1));
        Directory.SetCreationTime(Path.GetDirectoryName(p)!, new DateTime(2020, 1, 1));
        return p;
    }

    private bool _live;
    private EventConsumer[] _consumers = Array.Empty<EventConsumer>();

    private List<Finding> Scan(bool includeFine = false, params string[] known)
    {
        var target = new FakeTarget
        {
            IsLive = _live, Root = _root, Software = _sw, System = _sys,
            Users = new[] { new UserProfile("bob", Path.Combine(_root, "Users", "bob"), _user) },
            EventConsumers = _consumers,
        };
        var ctx = new CheckContext { KnownIds = new HashSet<string>(known, StringComparer.OrdinalIgnoreCase) };
        _notes = ctx.Notes;
        return new StartupCheck(_sig, includeFine, _newIsNotAPoint).Run(target, ctx).ToList();
    }

    private bool _newIsNotAPoint;
    private List<string> _notes = new();

    [Fact]
    public void MachineRunKey_withAVariableThatNeedsAUserHive_isStillJudged()
    {
        _sw.Set(Run, "Updater", @"%APPDATA%\Foo\evil.exe -w hidden -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQA");
        var f = Assert.Single(Scan());
        Assert.Equal(Mark.Suspicious, f.Mark);
    }

    [Fact]
    public void RunKey_onAnotherDrive_stillGetsItsCommandLineReasons()
    {
        _sw.Set(Run, "Updater", @"Z:\tools\upd.exe -w hidden https://x.example/a");
        var f = Assert.Single(Scan());
        Assert.Equal(Mark.Suspicious, f.Mark);
        Assert.Contains("web address", f.Reason);
        Assert.Contains("hidden window", f.Reason);
    }

    [Fact]
    public void RunKey_pathThatLeavesTheWindowsFolderWithDotDot_isJudgedWhereItReallyIs()
    {
        File_(@"ProgramData\x.exe");
        _sw.Set(Run, "Sneaky", @"%SystemRoot%\..\ProgramData\x.exe");
        var f = Assert.Single(Scan());
        Assert.Equal(Mark.LookAtThis, f.Mark);
        Assert.Contains("Not signed", f.Reason);
    }

    [Fact]
    public void Task_withARepeatIntervalTooBigForANumber_doesNotStopTheCheck()
    {
        File_(@"Program Files\Upd\upd.exe");
        Task("Huge", "<Triggers><TimeTrigger><Repetition><Interval>PT99999999999M</Interval></Repetition></TimeTrigger></Triggers>" +
            "<Actions><Exec><Command>%ProgramFiles%\\Upd\\upd.exe</Command></Exec></Actions>");
        _sw.Set(Run, "Gone", @"%ProgramFiles%\Old\gone.exe");
        Assert.Equal(2, Scan().Count);
    }

    [Fact]
    public void StartupFolderOnAnotherMachine_isNotReadFromTheNetwork_andIsSaidInTheNotes()
    {
        _user.Set(@"Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders", "Startup", @"\\203.0.113.1\share\Startup");
        Assert.Empty(Scan());
        Assert.Contains(_notes, n => n.Contains("not on the target disk"));
    }

    [Theory]
    [InlineData("-ec SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQA", "encoded")]
    [InlineData("-EncodedCommand SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQA", "encoded")]
    [InlineData("-nop iex (New-Object Net.WebClient).DownloadString('x')", "Downloads or builds code")]
    public void PowerShellArguments_thatRunHiddenOrDownloadedCode_areRecognised(string args, string reason)
    {
        File_(@"Windows\System32\WindowsPowerShell\v1.0\powershell.exe");
        _sw.Set(Run, "Updater", "powershell.exe " + args);
        Assert.Contains(reason, Assert.Single(Scan()).Reason);
    }

    [Fact]
    public void ArgumentsThatOnlyContainIexInsideAWord_orSayHiddenWithAColon_areRead()
    {
        var exe = File_(@"Program Files\Tool\t.exe");
        _sig.Map[exe] = (Signed.Yes, "Microsoft Corporation");
        _sw.Set(Run, "Tool", @"%ProgramFiles%\Tool\t.exe /open iexplore.exe -WindowStyle:Hidden");
        var f = Assert.Single(Scan(includeFine: true));
        Assert.DoesNotContain("Downloads or builds code", f.Reason);
        Assert.Contains("hidden window", f.Reason);
    }

    [Fact]
    public void ReadShortcut_readsTheTargetAndArguments_andATruncatedFileIsNull()
    {
        const string target = @"C:\Tools\app.exe";
        const string args = "-w hidden";
        var linkInfo = new List<byte>();
        linkInfo.AddRange(BitConverter.GetBytes(28 + target.Length + 2));           // LinkInfoSize
        linkInfo.AddRange(BitConverter.GetBytes(28));                                // header size
        linkInfo.AddRange(BitConverter.GetBytes(1));                                 // local path present
        linkInfo.AddRange(BitConverter.GetBytes(0));                                 // volume id offset (unused by the reader)
        linkInfo.AddRange(BitConverter.GetBytes(28));                                // local base path offset
        linkInfo.AddRange(BitConverter.GetBytes(0));                                 // network offset
        linkInfo.AddRange(BitConverter.GetBytes(28 + target.Length + 1));            // path suffix offset (an empty suffix)
        linkInfo.AddRange(System.Text.Encoding.Latin1.GetBytes(target + "\0\0"));
        var bytes = new byte[0x4c];
        BitConverter.GetBytes(0x4cu).CopyTo(bytes, 0);
        BitConverter.GetBytes(0x2u | 0x20u | 0x80u).CopyTo(bytes, 0x14);              // LinkInfo, arguments, unicode strings
        var all = bytes.Concat(linkInfo).Concat(BitConverter.GetBytes((ushort)args.Length)).Concat(System.Text.Encoding.Unicode.GetBytes(args)).ToArray();
        var lnk = Path.Combine(_folder, "a.lnk");
        File.WriteAllBytes(lnk, all);

        var l = StartupFacts.ReadShortcut(lnk)!;
        Assert.Equal(target, l.Target);
        Assert.Equal(args, l.Args);

        File.WriteAllBytes(lnk, all.Take(0x4c + 10).ToArray());
        Assert.Null(StartupFacts.ReadShortcut(lnk));
    }

    [Fact]
    public void UserCanChange_isTrueWhenEveryoneMayWriteTheFile_andFalseWhenOnlyTheOwnerMay()
    {
        var facts = new StartupFacts(_root, _sig);
        var me = System.Security.Principal.WindowsIdentity.GetCurrent().User!;
        var locked = Path.Combine(_folder, "locked");
        Directory.CreateDirectory(locked);
        var dirSec = new DirectoryInfo(locked).GetAccessControl();
        dirSec.SetAccessRuleProtection(true, false);
        dirSec.AddAccessRule(new System.Security.AccessControl.FileSystemAccessRule(me, System.Security.AccessControl.FileSystemRights.FullControl,
            System.Security.AccessControl.InheritanceFlags.ContainerInherit | System.Security.AccessControl.InheritanceFlags.ObjectInherit,
            System.Security.AccessControl.PropagationFlags.None, System.Security.AccessControl.AccessControlType.Allow));
        new DirectoryInfo(locked).SetAccessControl(dirSec);
        var mine = Path.Combine(locked, "mine.exe");
        File.WriteAllText(mine, "x");
        Assert.False(facts.UserCanChange(mine));

        var open = Path.Combine(_folder, "open.exe");
        File.WriteAllText(open, "x");
        var fileSec = new FileInfo(open).GetAccessControl();
        fileSec.AddAccessRule(new System.Security.AccessControl.FileSystemAccessRule(
            new System.Security.Principal.SecurityIdentifier("S-1-1-0"), System.Security.AccessControl.FileSystemRights.Modify, System.Security.AccessControl.AccessControlType.Allow));
        new FileInfo(open).SetAccessControl(fileSec);
        Assert.True(facts.UserCanChange(open));
    }

    [Fact]
    public void ANewProgramInProgramFilesWhoseSignatureCannotBeChecked_costsNoPointWhenTheCallerAsksBecauseItIsNew()
    {
        var exe = File_(@"Program Files\Tool\tool.exe");
        File.SetCreationTime(exe, DateTime.Now);
        _sig.Map[exe] = (Signed.Unknown, null);
        _sw.Set(Run, "Tool", @"""%ProgramFiles%\Tool\tool.exe""");

        Assert.Equal(Mark.LookAtThis, Assert.Single(Scan()).Mark);

        _newIsNotAPoint = true;
        var f = Assert.Single(Scan(includeFine: true));
        Assert.Equal(Mark.LooksFine, f.Mark);
        Assert.Contains("New:", f.Reason);
    }

    [Fact]
    public void RunKey_unsignedProgramInAppData_isLookAtThis()
    {
        File_(@"Users\bob\AppData\Roaming\Helper\helper.exe");
        _user.Set(@"Software\" + Run, "Helper", @"%APPDATA%\Helper\helper.exe");
        var f = Assert.Single(Scan());
        Assert.Equal(Mark.LookAtThis, f.Mark);
        Assert.Contains("any program can write to", f.Reason);
        Assert.Contains("Not signed", f.Reason);
    }

    [Fact]
    public void OnALivePc_anEntryCarriesWhatACallerNeedsToTurnItOff_andOfflineItDoesNot()
    {
        File_(@"Users\bob\AppData\Roaming\Helper\helper.exe");
        _user.Set(@"Software\" + Run, "Helper", @"%APPDATA%\Helper\helper.exe");
        _sw.Set(Run, "Machine one", @"%ProgramFiles%\Gone\gone.exe");
        Assert.All(Scan(), f => Assert.Null(f.Off));

        _live = true;
        var all = Scan();
        var user = Assert.Single(all, f => f.Title.StartsWith("Helper"));
        Assert.Equal(new TurnOffKey("run-value", @"HKCU\Software\" + Run, "Helper"), user.Off);
        var machine = Assert.Single(all, f => f.Title.StartsWith("Machine one"));
        Assert.Equal(new TurnOffKey("run-value", @"HKLM\SOFTWARE\" + Run, "Machine one"), machine.Off);
    }

    [Fact]
    public void RunKey_microsoftSignedProgramInProgramFiles_isFine_andOnlyListedWhenAskedFor()
    {
        var exe = File_(@"Program Files\Tool\tool.exe");
        _sig.Map[exe] = (Signed.Yes, "Microsoft Corporation");
        _sw.Set(Run, "Tool", @"""%ProgramFiles%\Tool\tool.exe"" /background");
        Assert.Empty(Scan());
        var f = Assert.Single(Scan(includeFine: true));
        Assert.Equal(Mark.LooksFine, f.Mark);
    }

    [Fact]
    public void RunKey_encodedPowerShell_isSuspicious()
    {
        File_(@"Windows\System32\WindowsPowerShell\v1.0\powershell.exe");
        _sw.Set(Run, "Updater", @"powershell.exe -w hidden -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQA");
        var f = Assert.Single(Scan());
        Assert.Equal(Mark.Suspicious, f.Mark);
        Assert.Contains("encoded", f.Reason);
    }

    [Fact]
    public void RunKey_coreWindowsNameOutsideWindows_isSuspicious()
    {
        File_(@"Users\bob\AppData\Local\svchost.exe");
        _user.Set(@"Software\" + Run, "Svc", @"%LOCALAPPDATA%\svchost.exe");
        Assert.Equal(Mark.Suspicious, Assert.Single(Scan()).Mark);
    }

    [Fact]
    public void RunKey_fileThatIsNotThere_isLookAtThis()
    {
        _sw.Set(Run, "Gone", @"%ProgramFiles%\Old\gone.exe");
        var f = Assert.Single(Scan());
        Assert.Equal(Mark.LookAtThis, f.Mark);
        Assert.Contains("not there", f.Reason);
    }

    [Fact]
    public void Winlogon_changedShell_isSuspicious_andWindowsOwnValueIsNot()
    {
        _sw.Set(Winlogon, "Shell", "explorer.exe");
        _sw.Set(Winlogon, "Userinit", @"C:\Windows\system32\userinit.exe,");
        Assert.Empty(Scan());

        _sw.Set(Winlogon, "Shell", @"explorer.exe,%APPDATA%\evil.exe");
        var f = Assert.Single(Scan());
        Assert.Equal(Mark.Suspicious, f.Mark);
        Assert.Contains("normal value", f.Reason);
    }

    [Fact]
    public void Ifeo_debuggerOnAnEaseOfAccessProgram_isSuspicious()
    {
        _sw.Set(@"Microsoft\Windows NT\CurrentVersion\Image File Execution Options\sethc.exe", "Debugger", @"C:\Windows\System32\cmd.exe");
        var f = Assert.Single(Scan());
        Assert.Equal(Mark.Suspicious, f.Mark);
        Assert.Contains("without a password", f.Reason);
    }

    [Fact]
    public void StartupFolder_programInTheUsersFolder_isListed()
    {
        File_(@"Users\bob\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\sync.exe");
        var f = Assert.Single(Scan());
        Assert.Equal("Startup folder, user bob", f.Where!.Split(':')[0]);
        Assert.Equal(Mark.LookAtThis, f.Mark);
    }

    private void Service(string name, int start, string image, int type = 0x10)
    {
        var key = @"CurrentControlSet\Services\" + name;
        _sys.Set(key, "Start", start);
        _sys.Set(key, "Type", type);
        _sys.Set(key, "ImagePath", image);
    }

    [Fact]
    public void Service_startingByItselfFromAUserFolder_isLookAtThis_andManualOnesAreSkipped()
    {
        File_(@"Program Files\Sync\sync.exe");
        Service("SyncSvc", 2, @"%ProgramFiles%\Sync\sync.exe");
        Service("ManualSvc", 3, @"%ProgramFiles%\Sync\sync.exe");
        var f = Assert.Single(Scan());
        Assert.Equal(Mark.LookAtThis, f.Mark);
        Assert.Contains("SyncSvc", f.Title);
        Assert.Contains("starts automatic", f.Where);
    }

    [Fact]
    public void Service_underSvchost_isJudgedByItsServiceDll()
    {
        File_(@"Windows\System32\svchost.exe");
        File_(@"Program Files\Evil\evil.dll");
        Service("Hosted", 2, @"%SystemRoot%\System32\svchost.exe -k netsvcs", 0x20);
        _sys.Set(@"CurrentControlSet\Services\Hosted\Parameters", "ServiceDll", @"%ProgramFiles%\Evil\evil.dll");
        var f = Assert.Single(Scan());
        Assert.Equal(Mark.LookAtThis, f.Mark);
        Assert.Contains("Not signed", f.Reason);
    }

    private void Task(string name, string xml)
    {
        var p = Path.Combine(_root, @"Windows\System32\Tasks", name);
        Directory.CreateDirectory(Path.GetDirectoryName(p)!);
        File.WriteAllText(p, "<?xml version=\"1.0\" encoding=\"UTF-16\"?><Task xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\">" + xml + "</Task>", System.Text.Encoding.Unicode);
    }

    [Fact]
    public void Task_hiddenAndRepeatingFromAUserFolder_isListedWithItsReasons_andADisabledTaskIsNot()
    {
        File_(@"Program Files\Upd\upd.exe");
        Task("Updater", "<Triggers><LogonTrigger/><TimeTrigger><Repetition><Interval>PT5M</Interval></Repetition></TimeTrigger></Triggers>" +
            "<Settings><Hidden>true</Hidden></Settings>" +
            "<Actions><Exec><Command>%ProgramFiles%\\Upd\\upd.exe</Command></Exec></Actions>");
        Task("Off", "<Settings><Enabled>false</Enabled></Settings><Actions><Exec><Command>%ProgramFiles%\\Upd\\upd.exe</Command></Exec></Actions>");
        var f = Assert.Single(Scan());
        Assert.Equal(Mark.Suspicious, f.Mark);   // unsigned + repeats every 5 minutes + hidden
        Assert.Contains("Repeats every 5 minutes", f.Reason);
        Assert.Contains("hidden in the Task Scheduler", f.Reason);
        Assert.Equal(@"Task \Updater", f.Where!.Split(':')[0]);
    }

    [Fact]
    public void Task_thatOnlyTheRegistryKnows_isLookAtThis()
    {
        _sw.Set(@"Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tasks\{1234}", "Path", @"\Ghost");
        Directory.CreateDirectory(Path.Combine(_root, @"Windows\System32\Tasks"));
        var f = Assert.Single(Scan());
        Assert.Equal(Mark.LookAtThis, f.Mark);
        Assert.Contains("task file is missing", f.Reason);
    }

    private string ChromeProfile() => Path.Combine(_root, @"Users\bob\AppData\Local\Google\Chrome\User Data\Default");

    private void ChromeExtension(string id, string manifest)
    {
        var dir = Path.Combine(ChromeProfile(), "Extensions", id, "1.0");
        Directory.CreateDirectory(dir);
        File.WriteAllText(Path.Combine(dir, "manifest.json"), manifest);
        var made = new DateTime(2020, 1, 1);
        Directory.SetCreationTime(Path.Combine(ChromeProfile(), "Extensions", id), made);
    }

    [Fact]
    public void Chrome_extensionFromOutsideTheStoreThatReadsEverySite_isSuspicious_andAStoreOneIsFine()
    {
        ChromeExtension("evilid", "{\"name\":\"Helper\",\"permissions\":[\"<all_urls>\"],\"update_url\":\"https://evil.example/u.xml\"}");
        ChromeExtension("goodid", "{\"name\":\"Notes\",\"update_url\":\"https://clients2.google.com/service/update2/crx\"}");
        var f = Assert.Single(Scan());
        Assert.Equal(Mark.Suspicious, f.Mark);
        Assert.Contains("every website", f.Reason);
        Assert.Contains("Helper", f.Title);
        Assert.Equal(2, Scan(includeFine: true).Count);
    }

    [Theory]
    [InlineData("https://www.google.co.uk/search?q={searchTerms}", true)]
    [InlineData("https://search.yahoo.com/search?p={searchTerms}", true)]
    [InlineData("https://google.evil.xyz/?q={searchTerms}", false)]
    [InlineData("https://google.com.evil.example/?q={searchTerms}", false)]
    [InlineData("https://notbing.com/?q={searchTerms}", false)]
    public void Chrome_searchEngineThatOnlyLooksLikeAWellKnownOne_isLookAtThis(string url, bool known)
    {
        Directory.CreateDirectory(ChromeProfile());
        File.WriteAllText(Path.Combine(ChromeProfile(), "Preferences"),
            "{\"default_search_provider_data\":{\"template_url_data\":{\"short_name\":\"S\",\"url\":" + System.Text.Json.JsonSerializer.Serialize(url) + "}}}");
        var found = Scan();
        if (known) Assert.Empty(found); else Assert.Equal(Mark.LookAtThis, Assert.Single(found).Mark);
    }

    [Fact]
    public void Chrome_unknownSearchEngine_isLookAtThis_andAKnownOneIsNot()
    {
        Directory.CreateDirectory(ChromeProfile());
        File.WriteAllText(Path.Combine(ChromeProfile(), "Preferences"),
            "{\"default_search_provider_data\":{\"template_url_data\":{\"short_name\":\"FastSearch\",\"url\":\"https://fastsearch.example/?q={searchTerms}\"}}}");
        Assert.Equal(Mark.LookAtThis, Assert.Single(Scan()).Mark);
        File.WriteAllText(Path.Combine(ChromeProfile(), "Preferences"),
            "{\"default_search_provider_data\":{\"template_url_data\":{\"short_name\":\"Google\",\"url\":\"https://www.google.com/search?q={searchTerms}\"}}}");
        Assert.Empty(Scan());
    }

    [Fact]
    public void Policy_forcingAnExtensionFromElsewhere_isSuspicious_andMarksTheExtensionForced()
    {
        _sw.Set(@"Policies\Google\Chrome\ExtensionInstallForcelist", "1", "forcedid;https://evil.example/u.xml");
        ChromeExtension("forcedid", "{\"name\":\"Forced\",\"update_url\":\"https://clients2.google.com/service/update2/crx\"}");
        var all = Scan();
        Assert.Equal(2, all.Count);
        Assert.Contains(all, f => f.Title.StartsWith("Forced extension forcedid") && f.Mark == Mark.Suspicious);
        Assert.Contains(all, f => f.Reason.Contains("Forced on by a policy"));
    }

    [Fact]
    public void Browsers_ownFoldersAndBuiltInAddOns_areNotListed()
    {
        Directory.CreateDirectory(Path.Combine(ChromeProfile(), "Extensions", "Temp"));   // Chrome's scratch folder, not an extension
        var pd = Path.Combine(_root, @"Users\bob\AppData\Roaming\Mozilla\Firefox\Profiles\abc.default");
        Directory.CreateDirectory(pd);
        File.WriteAllText(Path.Combine(pd, "extensions.json"),
            "{\"addons\":[{\"type\":\"extension\",\"id\":\"newtab@mozilla.org\",\"location\":\"app-builtin-addons\",\"defaultLocale\":{\"name\":\"New Tab\"}}]}");
        Assert.Empty(Scan(includeFine: true));
    }

    [Fact]
    public void Firefox_proxyInItsOwnSettings_isLookAtThis()
    {
        var pd = Path.Combine(_root, @"Users\bob\AppData\Roaming\Mozilla\Firefox\Profiles\abc.default");
        Directory.CreateDirectory(pd);
        File.WriteAllText(Path.Combine(pd, "prefs.js"), "user_pref(\"network.proxy.type\", 1);\nuser_pref(\"network.proxy.http\", \"10.0.0.9\");\nuser_pref(\"network.proxy.http_port\", 8080);\n");
        var f = Assert.Single(Scan());
        Assert.Equal(Mark.LookAtThis, f.Mark);
        Assert.Contains("10.0.0.9:8080", f.Where);
    }

    [Fact]
    public void WindowsProxy_andAHostsFileThatRedirects_areLookAtThis_whileAnAdBlockingOneIsNot()
    {
        _user.Set(@"Software\Microsoft\Windows\CurrentVersion\Internet Settings", "ProxyEnable", 1);
        _user.Set(@"Software\Microsoft\Windows\CurrentVersion\Internet Settings", "ProxyServer", "10.1.1.1:8080");
        var hosts = Path.Combine(_root, @"Windows\System32\drivers\etc\hosts");
        Directory.CreateDirectory(Path.GetDirectoryName(hosts)!);
        File.WriteAllText(hosts, "127.0.0.1 localhost\n0.0.0.0 ads.example\n");
        var f = Assert.Single(Scan());
        Assert.Equal("Proxy server", f.Title.Replace(" starts by itself", ""));

        File.WriteAllText(hosts, "127.0.0.1 localhost\n93.184.216.34 bank.example\n");
        var both = Scan();
        Assert.Equal(2, both.Count);
        Assert.Contains(both, x => x.Where == "hosts file" || x.Where!.StartsWith("hosts file"));
    }

    [Fact]
    public void OnALivePc_browserAddOnsAndTheWindowsProxyCarryATurnOffKey()
    {
        ChromeExtension("evilid", "{\"name\":\"Helper\",\"permissions\":[\"<all_urls>\"],\"update_url\":\"https://evil.example/u.xml\"}");
        var ff = Path.Combine(_root, @"Users\bob\AppData\Roaming\Mozilla\Firefox\Profiles\abc.default");
        Directory.CreateDirectory(ff);
        var xpi = Path.Combine(ff, "extensions", "x@evil.example.xpi");
        File.WriteAllText(Path.Combine(ff, "extensions.json"),
            "{\"addons\":[{\"type\":\"extension\",\"id\":\"x@evil.example\",\"location\":\"app-profile\",\"path\":" + System.Text.Json.JsonSerializer.Serialize(xpi) + ",\"defaultLocale\":{\"name\":\"Ffx\"}}]}");
        const string inet = @"Software\Microsoft\Windows\CurrentVersion\Internet Settings";
        _user.Set(inet, "ProxyEnable", 1);
        _user.Set(inet, "ProxyServer", "10.1.1.1:8080");
        _user.Set(inet, "AutoConfigURL", "http://10.1.1.1/p.pac");
        Assert.All(Scan(includeFine: true), f => Assert.Null(f.Off));

        _live = true;
        var keys = Scan(includeFine: true).Select(f => f.Off).Where(o => o != null).ToList();
        Assert.Contains(new TurnOffKey("extension-folder", Path.Combine(ChromeProfile(), "Extensions", "evilid")), keys);
        Assert.Contains(new TurnOffKey("extension-file", xpi), keys);
        Assert.Contains(new TurnOffKey("proxy", @"HKCU\" + inet, "ProxyEnable"), keys);
        Assert.Contains(new TurnOffKey("proxy", @"HKCU\" + inet, "AutoConfigURL"), keys);
    }

    [Fact]
    public void DeepHooks_leaveOutWindowsOwnFiles_andNameWhatWasAdded()
    {
        var own = File_(@"Windows\System32\msv1_0.dll");
        _sig.Map[own] = (Signed.Yes, "Microsoft Windows");
        File_(@"Windows\System32\evilpkg.dll");
        const string lsa = @"CurrentControlSet\Control\Lsa";
        _sys.Set(lsa, "Authentication Packages", new[] { "msv1_0" });
        _sys.Set(lsa, "Security Packages", new[] { "\"\"", "evilpkg" });
        _sys.Set(@"CurrentControlSet\Control\Session Manager", "BootExecute", new[] { "autocheck sneaky /q" });

        var found = Scan(includeFine: true);
        Assert.Equal(new[] { "evilpkg starts by itself", "sneaky starts by itself" }, found.Select(f => f.Title).Order());
        Assert.Equal(Mark.Suspicious, found.Single(f => f.Title.StartsWith("sneaky")).Mark);
    }

    [Fact]
    public void ActiveSetup_andAnOfficeAddin_areJudged_andASwitchedOffAddinIsLeftOut()
    {
        File_(@"Users\bob\AppData\Roaming\x\stub.exe");
        const string active = @"Microsoft\Active Setup\Installed Components\{abc}";
        _sw.Set(active, "StubPath", @"C:\Users\bob\AppData\Roaming\x\stub.exe /once");
        _sw.Set(@"Microsoft\Active Setup\Installed Components\{themes}", "StubPath", "/UserInstall");

        var dll = File_(@"Program Files\Addin\addin.dll");
        _sig.Map[dll] = (Signed.Yes, "Some Vendor");
        _sw.Set(@"Classes\Vendor.Addin\CLSID", "", "{1}");
        _sw.Set(@"Classes\CLSID\{1}\InprocServer32", "", "mscoree.dll");
        _sw.Set(@"Classes\CLSID\{1}\InprocServer32", "CodeBase", "file:///C:/Program%20Files/Addin/addin.dll");
        _user.Set(@"Software\Microsoft\Office\Word\Addins\Vendor.Addin", "LoadBehavior", 3);
        _user.Set(@"Software\Microsoft\Office\Excel\Addins\Vendor.Addin", "LoadBehavior", 2);

        // an add-in for all users that bob switched off, and one loaded from another computer
        _sw.Set(@"Microsoft\Office\Word\Addins\Machine.Addin", "LoadBehavior", 3);
        _user.Set(@"Software\Microsoft\Office\Word\Addins\Machine.Addin", "LoadBehavior", 2);
        _user.Set(@"Software\Microsoft\Office\Word\Addins\Net.Addin", "LoadBehavior", 3);
        _user.Set(@"Software\Microsoft\Office\Word\Addins\Net.Addin", "Manifest", "file://server/share/net.vsto|vstolocal");

        var found = Scan(includeFine: true);
        Assert.Equal(3, found.Count);
        Assert.Equal(Mark.LookAtThis, found.Single(f => f.Title.StartsWith("Net.Addin")).Mark);
        var addin = found.Single(f => f.Where!.StartsWith("Word add-in Vendor"));
        Assert.Equal(Mark.LooksFine, addin.Mark);
        Assert.EndsWith(dll, addin.Where);
        Assert.Equal(Mark.LookAtThis, found.Single(f => f.Where!.StartsWith("Active Setup")).Mark);
    }

    [Fact]
    public void AWindowsProgramHandedSomethingElseToRun_isNotHidden()
    {
        foreach (var name in new[] { "rundll32.exe", "shell32.dll", "mscories.dll", "explorer.exe" })
            _sig.Map[File_(@"Windows\System32\" + name)] = (Signed.Yes, "Microsoft Windows");
        const string active = @"Microsoft\Active Setup\Installed Components\";
        _sw.Set(active + "{own}", "StubPath", @"C:\Windows\System32\rundll32.exe C:\Windows\System32\mscories.dll,Install");
        _sw.Set(active + "{dll}", "StubPath", @"rundll32.exe shell32.dll,ShellExec_RunDLL C:\Users\bob\AppData\Roaming\evil.exe");
        _sw.Set(active + "{exe}", "StubPath", @"C:\Windows\System32\explorer.exe evil.exe");

        var found = Scan();
        Assert.Equal(new[] { "{dll} starts by itself", "{exe} starts by itself" }, found.Select(f => f.Title).Order());
        Assert.All(found, f => Assert.Equal(Mark.LookAtThis, f.Mark));
    }

    [Fact]
    public void Offline_aFileThatOnlySaysItIsWindowsOwn_staysInTheFullList()
    {
        // a real file for its Microsoft version details; the fake signature check says it is not signed
        var claimed = Path.Combine(_root, "Windows", "System32", "claimed.dll");
        File.Copy(Path.Combine(Environment.SystemDirectory, "where.exe"), claimed);
        _sys.Set(@"CurrentControlSet\Control\Lsa", "Authentication Packages", new[] { "claimed" });

        Assert.Empty(Scan());
        var f = Assert.Single(Scan(includeFine: true));
        Assert.Equal(Mark.LooksFine, f.Mark);
        Assert.Contains("cannot be checked", f.Reason);
    }

    [Fact]
    public void TwoCodecsOfTheSameName_haveIdsThatHoldTheirPath()
    {
        File_(@"Windows\System32\x.dll");
        File_(@"Windows\SysWOW64\x.dll");
        _sw.Set(@"Microsoft\Windows NT\CurrentVersion\Drivers32", "vidc.x", "x.dll");
        _sw.Set(@"Wow6432Node\Microsoft\Windows NT\CurrentVersion\Drivers32", "vidc.x", "x.dll");

        var ids = Scan(includeFine: true).Select(f => f.Id).Order().ToList();
        Assert.Equal(2, ids.Count);
        Assert.EndsWith(@"windows\system32\x.dll", ids[0]);
        Assert.EndsWith(@"windows\syswow64\x.dll", ids[1]);
    }

    [Fact]
    public void AWmiConsumersProgramAndBinding_areReadAsWindowsWritesThem()
    {
        Assert.Equal(@"""C:\a b\evil.exe"" -run", LiveTarget.ConsumerCommand(@"C:\a b\evil.exe", "evil.exe -run"));
        Assert.Equal(@"""C:\a b\evil.exe"" -run", LiveTarget.ConsumerCommand(@"C:\a b\evil.exe", @"""C:\a b\evil.exe"" -run"));
        Assert.Equal(@"""C:\a b\evil.exe"" -run", LiveTarget.ConsumerCommand(@"C:\a b\evil.exe", "-run"));
        Assert.True(LiveTarget.Binds(@"\\PC\root\subscription:CommandLineEventConsumer.Name=""a\\b""", "CommandLineEventConsumer", @"a\b"));
    }

    [Fact]
    public void WmiConsumers_areNeverFine_andAnInlineScriptIsSuspicious()
    {
        _live = true;
        var tool = File_(@"Program Files\Tool\tool.exe");
        _sig.Map[tool] = (Signed.Yes, "Some Vendor");
        _consumers = new[]
        {
            new EventConsumer("Vendor", "\"" + tool + "\"", "", "SELECT * FROM X"),
            new EventConsumer("Inline", "", "CreateObject(\"WScript.Shell\")", "SELECT * FROM X"),
            new EventConsumer("Unbound", "\"" + tool + "\"", "", null),
        };
        var found = Scan(includeFine: true).Where(f => f.Where!.StartsWith("WMI")).ToDictionary(f => f.Title, f => f.Mark);
        Assert.Equal(Mark.LookAtThis, found["Vendor starts by itself"]);
        Assert.Equal(Mark.Suspicious, found["Inline starts by itself"]);
        Assert.Equal(2, found.Count);
    }

    [Fact]
    public void KnownId_marksTheEntryKnown()
    {
        _sw.Set(Run, "Gone", @"%ProgramFiles%\Old\gone.exe");
        var id = Assert.Single(Scan()).Id;
        Assert.Equal(Mark.Known, Assert.Single(Scan(false, id)).Mark);
    }

    [Theory]
    [InlineData("{3F2504E0-4F89-11D3-9A0C-0305E82C3301}.exe", true)]
    [InlineData("a3f9c2e7b1d4f6a8.exe", true)]
    [InlineData("xkqwrtzp.exe", true)]
    [InlineData("OneDrive.exe", false)]
    public void LooksRandom_tellsMachineNamesFromProgramNames(string name, bool random) => Assert.Equal(random, StartupFacts.LooksRandom(name));
}
