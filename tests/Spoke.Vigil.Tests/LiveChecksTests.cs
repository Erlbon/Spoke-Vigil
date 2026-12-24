using System.Net;
using System.Net.Sockets;

namespace Spoke.Vigil.Tests;

public class LiveChecksTests
{
    private sealed class StubTarget : IWindowsTarget
    {
        public StubTarget(bool live) { IsLive = live; }
        public bool IsLive { get; }
        public string Description => "stub";
        public string Root => "";
        public IRegistryView? Software => null;
        public IRegistryView? System => null;
        public IReadOnlyList<UserProfile> Users => Array.Empty<UserProfile>();
        public IReadOnlyList<string> Problems => Array.Empty<string>();
    }

    private sealed class FakeAv : IAntivirusSource
    {
        public List<AvProduct> Products = new();
        public string? FailureNote;
        public IReadOnlyList<AvProduct> Read(List<string> notes)
        {
            if (FailureNote != null) notes.Add(FailureNote);
            return Products;
        }
    }

    private sealed class FakeConns : IConnectionSource
    {
        public List<Connection> List = new();
        public Dictionary<int, string> Paths = new();
        public IReadOnlyList<Connection> Established(List<string> notes) => List;
        public string? ProgramPath(int pid) => Paths.GetValueOrDefault(pid);
    }

    private sealed class FakeSig : ISignatureChecker
    {
        public Dictionary<string, (Signed, string?)> Map = new(StringComparer.OrdinalIgnoreCase);
        public (Signed Signed, string? Publisher) Check(string path) => Map.GetValueOrDefault(path, (Signed.No, null));
    }

    private static readonly DateTimeOffset Now = new(2026, 12, 9, 12, 0, 0, TimeSpan.Zero);

    private static List<Finding> Av(params AvProduct[] products)
    {
        var src = new FakeAv();
        src.Products.AddRange(products);
        return new AntivirusCheck(src, () => Now).Run(new StubTarget(true), new CheckContext()).ToList();
    }

    [Fact]
    public void Antivirus_on_and_fresh_looks_fine()
    {
        var f = Assert.Single(Av(new AvProduct("Microsoft Defender Antivirus", true, null, Now.AddDays(-2))));
        Assert.Equal(Mark.LooksFine, f.Mark);
        Assert.Equal("Virus protection", f.Area);
        Assert.Contains("updated 2 days ago", f.Reason);
    }

    [Fact]
    public void Antivirus_realtime_off_is_look_at_this()
    {
        var f = Assert.Single(Av(new AvProduct("Defender", false, null, Now.AddDays(-1))));
        Assert.Equal(Mark.LookAtThis, f.Mark);
        Assert.Contains("turned off", f.Reason);
    }

    [Fact]
    public void Antivirus_definitions_older_than_a_week_is_look_at_this_but_exactly_a_week_is_fine()
    {
        var old = Assert.Single(Av(new AvProduct("Defender", true, null, Now.AddDays(-8))));
        Assert.Equal(Mark.LookAtThis, old.Mark);
        Assert.Contains("8 days old", old.Reason);
        var edge = Assert.Single(Av(new AvProduct("Defender", true, null, Now.AddDays(-7))));
        Assert.Equal(Mark.LooksFine, edge.Mark);
    }

    [Fact]
    public void Antivirus_out_of_date_flag_counts_when_no_date_is_known()
    {
        var f = Assert.Single(Av(new AvProduct("Other AV", true, true, null)));
        Assert.Equal(Mark.LookAtThis, f.Mark);
    }

    [Fact]
    public void Antivirus_unknown_state_is_said_as_not_found_not_guessed()
    {
        var f = Assert.Single(Av(new AvProduct("Other AV", null, null, null)));
        Assert.Equal(Mark.LooksFine, f.Mark);
        Assert.Contains("not found", f.Reason);
    }

    [Fact]
    public void No_antivirus_is_look_at_this()
    {
        var f = Assert.Single(Av());
        Assert.Equal("av.none", f.Id);
        Assert.Equal(Mark.LookAtThis, f.Mark);
    }

    [Fact]
    public void An_antivirus_list_that_could_not_be_read_is_not_reported_as_no_antivirus()
    {
        var src = new FakeAv { FailureNote = "Security Center could not be read" };
        var ctx = new CheckContext();
        Assert.Empty(new AntivirusCheck(src, () => Now).Run(new StubTarget(true), ctx));
        Assert.Contains("Security Center could not be read", ctx.Notes);
    }

    private static (List<Finding>, CheckContext) Net(FakeConns c, FakeSig s, Func<IPAddress, string?>? names = null)
    {
        var ctx = new CheckContext();
        return (new ConnectionsCheck(c, s, names).Run(new StubTarget(true), ctx).ToList(), ctx);
    }

    [Fact]
    public void Connections_group_by_program_and_mark_by_signature()
    {
        var c = new FakeConns();
        c.List.Add(new Connection(10, IPAddress.Parse("93.184.216.34"), 443));
        c.List.Add(new Connection(10, IPAddress.Parse("93.184.216.35"), 443));
        c.List.Add(new Connection(11, IPAddress.Parse("203.0.113.9"), 8080));
        c.Paths[10] = @"C:\Program Files\Good\good.exe";
        c.Paths[11] = @"C:\Users\x\AppData\Local\Temp\odd.exe";
        var s = new FakeSig();
        s.Map[c.Paths[10]] = (Signed.Yes, "Good Corp");
        s.Map[c.Paths[11]] = (Signed.No, null);

        var (f, ctx) = Net(c, s, a => a.ToString() == "93.184.216.34" ? "example.test" : null);

        Assert.Equal(2, f.Count);
        var good = Assert.Single(f, x => x.Id == "net.conn.good.exe");
        Assert.Equal(Mark.LooksFine, good.Mark);
        Assert.Contains("2 open connections", good.Reason);
        Assert.Contains("example.test (93.184.216.34:443)", good.Reason);
        Assert.Contains("Good Corp", good.Reason);
        var odd = Assert.Single(f, x => x.Id == "net.conn.odd.exe");
        Assert.Equal(Mark.LookAtThis, odd.Mark);
        Assert.Contains("not signed", odd.Title);
        Assert.Equal(c.Paths[11], odd.Where);
        Assert.Empty(ctx.Notes);   // Roda shows the first note under "This PC looks fine"
        Assert.Equal(2, odd.Reasons.Count);
        Assert.Equal(odd.Reason, string.Join(" ", odd.Reasons));
    }

    [Fact]
    public void Connections_skip_loopback_kernel_and_say_how_many_programs_were_unreadable()
    {
        var c = new FakeConns();
        c.List.Add(new Connection(10, IPAddress.Loopback, 5000));
        c.List.Add(new Connection(10, IPAddress.IPv6Loopback, 5000));
        c.List.Add(new Connection(4, IPAddress.Parse("10.0.0.5"), 445));
        c.List.Add(new Connection(77, IPAddress.Parse("10.0.0.6"), 443));
        var (f, ctx) = Net(c, new FakeSig());
        Assert.Empty(f);
        Assert.Contains(ctx.Notes, n => n.Contains("1 connection belong") && n.Contains("administrator"));
    }

    [Fact]
    public void Connections_unreadable_signature_is_look_at_this_never_looks_fine()
    {
        var c = new FakeConns();
        c.List.Add(new Connection(10, IPAddress.Parse("10.0.0.5"), 443));
        c.Paths[10] = @"C:\x\a.exe";
        var s = new FakeSig();
        s.Map[c.Paths[10]] = (Signed.Unknown, null);
        var f = Assert.Single(Net(c, s).Item1);
        Assert.Equal(Mark.LookAtThis, f.Mark);
    }

    [Fact]
    public void Live_checks_are_skipped_offline()
    {
        var src = new FakeAv();
        var report = VigilRunner.Run(new StubTarget(false), new ICheck[] { new AntivirusCheck(src, () => Now) });
        Assert.Empty(report.Findings); // would be "av.none" if it had run
        var live = VigilRunner.Run(new StubTarget(true), new ICheck[] { new AntivirusCheck(src, () => Now) });
        Assert.Single(live.Findings);
    }

    // ---- the real Windows readers, on this PC (read-only) ----

    [Fact]
    public void Real_connection_table_sees_our_own_local_connection_with_our_process_id()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;
        using var client = new TcpClient();
        client.Connect(IPAddress.Loopback, port);
        using var server = listener.AcceptTcpClient();

        var notes = new List<string>();
        var all = new WindowsConnectionSource().Established(notes);
        Assert.Contains(all, c => c.Pid == Environment.ProcessId && c.RemotePort == port && IPAddress.IsLoopback(c.Remote));
        Assert.DoesNotContain(notes, n => n.Contains("could not be read"));
    }

    [Fact]
    public void Real_program_path_of_this_process_is_found()
    {
        var path = new WindowsConnectionSource().ProgramPath(Environment.ProcessId);
        Assert.NotNull(path);
        Assert.True(File.Exists(path));
    }

    [Fact]
    public void Real_signature_check_knows_a_catalog_signed_windows_file_and_an_unsigned_file()
    {
        var win = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        var checker = new WinTrustChecker();
        Assert.Equal(Signed.Yes, checker.Check(Path.Combine(win, "System32", "svchost.exe")).Signed);   // catalog-signed
        Assert.Equal(Signed.Yes, checker.Check(Path.Combine(win, "System32", "notepad.exe")).Signed);   // catalog or embedded
        Assert.Equal(Signed.Unknown, checker.Check(Path.Combine(win, "no-such-file-xyz.exe")).Signed);

        var dir = Directory.CreateTempSubdirectory("vigil-sig-");
        try
        {
            var file = Path.Combine(dir.FullName, "plain.exe");
            File.WriteAllBytes(file, new byte[] { 0x4D, 0x5A, 0x90, 0, 3, 0, 0, 0 });
            Assert.Equal(Signed.No, checker.Check(file).Signed);
        }
        finally { dir.Delete(true); }
    }

    [Fact]
    public void Real_antivirus_source_runs_without_throwing_on_this_PC()
    {
        var notes = new List<string>();
        var list = new WmiAntivirusSource().Read(notes);
        // A PC without any antivirus is possible, so only the shape is checked here.
        foreach (var p in list) Assert.False(string.IsNullOrWhiteSpace(p.Name));
    }
}
