namespace Spoke.Vigil.Tests;

public class DataTests
{
    [Fact]
    public void Every_monitoring_entry_has_an_https_source_and_something_to_look_for()
    {
        var list = DataFiles.MonitoringList();
        Assert.NotEmpty(list);
        Assert.Equal(list.Count, list.Select(e => e.Id).Distinct().Count());
        foreach (var e in list)
        {
            Assert.StartsWith("spy.", e.Id);
            Assert.StartsWith("https://", e.Source);
            Assert.False(string.IsNullOrWhiteSpace(e.SourceNote), e.Id);
            Assert.True(e.ExeNames.Count + e.FolderNames.Count + e.ServiceNames.Count > 0, e.Id);
        }
    }

    [Fact]
    public void Every_ways_in_entry_has_an_https_source()
    {
        var list = DataFiles.RemoteAccessList();
        Assert.NotEmpty(list);
        Assert.Equal(list.Count, list.Select(e => e.Id).Distinct().Count());
        Assert.All(list, e => { Assert.StartsWith("way.", e.Id); Assert.StartsWith("https://", e.Source); });
    }

    [Fact]
    public void Windows_roots_list_is_present_and_has_sha1_thumbprints()
    {
        var roots = DataFiles.WindowsRootList();
        Assert.True(roots.Thumbprints.Count > 100);
        Assert.All(roots.Thumbprints, t => Assert.Matches("^[0-9A-F]{40}$", t));
        Assert.Contains("certutil", roots.Source);
        // Windows' own old roots, on every clean Windows but not in the certutil list: no false alarm for them.
        Assert.Contains("7F88CD7223F3C813818C994614A89C99FA3B5247", roots.Thumbprints);
        Assert.Contains("245C97DF7514E7CF2DF8BE72AE957B9E04741E85", roots.Thumbprints);
    }
}

public class CliTests
{
    private static (int code, string stdout, string stderr) Run(params string[] args)
    {
        var o = new StringWriter(); var e = new StringWriter();
        var code = Cli.Run(args, o, e);
        return (code, o.ToString(), e.ToString());
    }

    [Fact]
    public void Offline_check_writes_json_to_a_file_and_returns_the_exit_code()
    {
        using var w = new FakeWindows(sample: true);
        var outFile = Path.Combine(w.Folder, "vigil.json");
        var (code, _, err) = Run("check", "--target", w.Root, "--json", outFile);
        Assert.Equal("", err);
        Assert.Equal(2, code);
        var json = File.ReadAllText(outFile);
        Assert.Contains("\"mode\": \"offline\"", json);
        Assert.Contains("\"exitCode\": 2", json);
    }

    [Fact]
    public void Offline_check_on_a_clean_tree_returns_0_and_prints_json_to_the_screen()
    {
        using var w = new FakeWindows(sample: false);
        var (code, stdout, _) = Run("check", "--target", w.Root);
        Assert.Equal(0, code);
        Assert.Contains("\"findings\": []", stdout);
    }

    [Fact]
    public void Known_option_marks_the_program_known()
    {
        using var w = new FakeWindows(sample: true);
        var (_, stdout, _) = Run("check", "--target", w.Root, "--known", "way.rustdesk");
        Assert.Contains("\"mark\": \"known\"", stdout);
    }

    [Fact]
    public void Bad_calls_return_10_and_say_why()
    {
        Assert.Equal(10, Run().code);
        Assert.Equal(10, Run("scan").code);
        Assert.Equal(10, Run("check").code);
        var missing = Path.Combine(Path.GetTempPath(), "VigilTest-nothing-" + Guid.NewGuid().ToString("N"));
        var (code, _, err) = Run("check", "--target", missing);
        Assert.Equal(10, code);
        Assert.Contains("could not run", err);
        Assert.Equal(10, Run("check", "--live", "--target", missing).code);
    }
}
