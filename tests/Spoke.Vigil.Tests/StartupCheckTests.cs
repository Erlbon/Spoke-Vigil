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
        public bool IsLive => false;
        public string Description => "test";
        public string Root { get; init; } = "";
        public IRegistryView? Software { get; init; }
        public IRegistryView? System => null;
        public IReadOnlyList<UserProfile> Users { get; init; } = Array.Empty<UserProfile>();
        public IReadOnlyList<string> Problems => Array.Empty<string>();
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

    private List<Finding> Scan(bool includeFine = false, params string[] known)
    {
        var target = new FakeTarget
        {
            Root = _root, Software = _sw,
            Users = new[] { new UserProfile("bob", Path.Combine(_root, "Users", "bob"), _user) },
        };
        var ctx = new CheckContext { KnownIds = new HashSet<string>(known, StringComparer.OrdinalIgnoreCase) };
        return new StartupCheck(_sig, includeFine).Run(target, ctx).ToList();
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
