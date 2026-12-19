using System.Text.Json;

namespace Spoke.Vigil.Tests;

public class OfflineChecksTests
{
    private static VigilReport RunOn(FakeWindows w, IEnumerable<string>? known = null, string? scratchRoot = null)
    {
        using var t = new OfflineTarget(w.Root, scratchRoot);
        var checks = new ICheck[]
        {
            new WaysIntoPcCheck(), new KnownMonitoringCheck(),
            new RootCertificateCheck(new[] { w.WindowsThumbprint }.Where(x => x != "")),
        };
        return VigilRunner.Run(t, checks, known);
    }

    [Fact]
    public void Clean_tree_has_no_findings_and_exit_code_0()
    {
        using var w = new FakeWindows(sample: false);
        var report = RunOn(w);
        Assert.Empty(report.Findings);
        Assert.Equal(0, report.ExitCode);
        Assert.Equal("offline", report.Mode);
    }

    [Fact]
    public void Sample_tree_finds_monitoring_programs_as_suspicious_with_their_source()
    {
        using var w = new FakeWindows(sample: true);
        var report = RunOn(w);
        foreach (var id in new[] { "spy.actual-keylogger", "spy.interguard", "spy.teramind-agent" })
        {
            var f = Assert.Single(report.Findings, x => x.Id == id);
            Assert.Equal(Mark.Suspicious, f.Mark);
            Assert.Equal("Spyware", f.Area);
            Assert.StartsWith("http", f.Source);
            Assert.False(string.IsNullOrWhiteSpace(f.Reason));
        }
        Assert.Equal(2, report.ExitCode);
    }

    [Fact]
    public void Sample_tree_finds_ways_in_and_skips_a_disabled_service()
    {
        using var w = new FakeWindows(sample: true);
        var report = RunOn(w);
        var ways = report.Findings.Where(f => f.Area == "Ways into this PC").ToList();
        Assert.Contains(ways, f => f.Id == "way.anydesk" && f.Mark == Mark.LookAtThis);
        Assert.Contains(ways, f => f.Id == "way.rustdesk" && f.Mark == Mark.LookAtThis);
        Assert.Contains(ways, f => f.Id == "way.rdp" && f.Mark == Mark.LookAtThis);
        Assert.Contains(ways, f => f.Id == "way.openssh-server");
        Assert.Contains(ways, f => f.Id == "way.shares" && f.Title.Contains("Data"));
        Assert.DoesNotContain(ways, f => f.Id == "way.tailscale"); // service Start = 4 (disabled)
        Assert.DoesNotContain(ways, f => f.Mark == Mark.Suspicious);
    }

    [Fact]
    public void Startup_entries_switched_off_in_Task_Manager_are_left_out_unless_suspicious()
    {
        using var w = new FakeWindows(sample: true);
        using var t = new OfflineTarget(w.Root);
        var report = VigilRunner.Run(t, new ICheck[] { new StartupCheck(new WinTrustChecker(), includeFine: true) });
        var titles = report.Findings.Select(f => f.Title).ToList();
        Assert.Contains("PC on starts by itself", titles);
        foreach (var off in new[] { "PC off", "PC 32-bit off", "User off", "common-off.exe", "mine-off.exe" })
            Assert.DoesNotContain(titles, x => x.StartsWith(off));

        var fake = Assert.Single(report.Findings, f => f.Title.StartsWith("Fake svchost"));
        Assert.Equal("Fake svchost is switched off", fake.Title);
        Assert.Equal(Mark.Suspicious, fake.Mark);
        Assert.StartsWith("Switched off in Task Manager", fake.Reason);
    }

    [Fact]
    public void Startup_reads_multi_line_and_unnamed_values_from_the_real_hives()
    {
        using var w = new FakeWindows(sample: true);
        using var t = new OfflineTarget(w.Root);
        var report = VigilRunner.Run(t, new ICheck[] { new StartupCheck(new WinTrustChecker()) });
        var titles = report.Findings.Select(f => f.Title).ToList();
        Assert.Contains("acmepkg starts by itself", titles);
        Assert.Contains("otherpkg starts by itself", titles);
        Assert.Contains("overlay.dll starts by itself", titles);
    }

    [Fact]
    public void A_program_the_caller_set_up_itself_is_marked_known()
    {
        using var w = new FakeWindows(sample: true);
        var report = RunOn(w, new[] { "way.rustdesk" });
        var f = Assert.Single(report.Findings, x => x.Id == "way.rustdesk");
        Assert.Equal(Mark.Known, f.Mark);
    }

    [Fact]
    public void Added_root_certificates_are_found_for_the_pc_and_the_user_but_not_windows_own()
    {
        using var w = new FakeWindows(sample: true);
        var report = RunOn(w);
        var certs = report.Findings.Where(f => f.Area == "Certificates").ToList();
        Assert.Equal(2, certs.Count); // the PC's ROOT store and alice's user store
        Assert.All(certs, f =>
        {
            Assert.Equal(Mark.LookAtThis, f.Mark);
            Assert.Contains("Acme Corp Proxy Root", f.Title);
            Assert.Contains(w.AddedThumbprint, f.Where);
        });
        Assert.Contains(certs, f => f.Reason.Contains("user alice"));
        Assert.DoesNotContain(report.Findings, f => (f.Where ?? "").Contains(w.WindowsThumbprint));
    }

    [Fact]
    public void An_offline_run_changes_nothing_in_the_target_and_leaves_no_scratch_behind()
    {
        using var w = new FakeWindows(sample: true);
        var before = w.Fingerprint();
        var scratchRoot = Path.Combine(w.Folder, "scratch");
        Directory.CreateDirectory(scratchRoot);
        RunOn(w, scratchRoot: scratchRoot);
        Assert.Equal(before, w.Fingerprint());
        Assert.Empty(Directory.GetFileSystemEntries(scratchRoot));
    }

    private sealed class ThrowingCheck : ICheck
    {
        public string Name => "Boom";
        public IEnumerable<Finding> Run(IWindowsTarget target, CheckContext context) => throw new InvalidOperationException("broken");
    }

    [Fact]
    public void A_check_that_throws_is_said_in_the_notes_and_the_other_checks_still_report()
    {
        using var w = new FakeWindows(sample: true);
        using var t = new OfflineTarget(w.Root);
        var report = VigilRunner.Run(t, new ICheck[] { new ThrowingCheck(), new KnownMonitoringCheck() });
        Assert.Contains(report.Notes, n => n.StartsWith("Boom: stopped with an error"));
        Assert.Contains(report.Findings, f => f.Id == "spy.actual-keylogger");
    }

    [Fact]
    public void A_folder_without_windows_is_refused()
    {
        var dir = Path.Combine(Path.GetTempPath(), "VigilTest-" + Guid.NewGuid().ToString("N").Substring(0, 10));
        Directory.CreateDirectory(dir);
        try { Assert.Throws<DirectoryNotFoundException>(() => new OfflineTarget(dir)); }
        finally { Directory.Delete(dir, true); }
    }

    [Fact]
    public void Json_has_marks_exit_code_and_findings()
    {
        using var w = new FakeWindows(sample: true);
        var json = VigilRunner.ToJson(RunOn(w));
        using var doc = JsonDocument.Parse(json);
        Assert.Equal("offline", doc.RootElement.GetProperty("mode").GetString());
        Assert.Equal(2, doc.RootElement.GetProperty("exitCode").GetInt32());
        var findings = doc.RootElement.GetProperty("findings");
        Assert.True(findings.GetArrayLength() >= 8);
        Assert.Contains(findings.EnumerateArray(), f => f.GetProperty("mark").GetString() == "suspicious");
        Assert.Contains(findings.EnumerateArray(), f => f.GetProperty("mark").GetString() == "lookAtThis");
    }

    [Fact]
    public void A_certificate_blob_that_is_cut_short_is_reported_not_crashed()
    {
        Assert.False(RootCertificateCheck.TryCert(new byte[] { 32, 0, 0, 0, 1, 0, 0, 0, 255, 255, 0, 0, 1, 2 }, out _));
        Assert.False(RootCertificateCheck.TryCert(Array.Empty<byte>(), out _));
    }
}
