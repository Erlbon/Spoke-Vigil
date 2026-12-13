namespace Spoke.Vigil.Tests;

public class DiskSpaceCheckTests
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

    private sealed class FakeDisks : IDiskSpaceSource
    {
        public List<DriveReading> Drives { get; } = new();
        public IReadOnlyList<DriveReading> Read(IWindowsTarget target, List<string> notes) => Drives;
    }

    private const long GB = 1024L * 1024 * 1024;

    [Fact]
    public void Healthy_drive_produces_no_finding()
    {
        Assert.Null(DiskSpaceCheck.Judge(new DriveReading(@"C:\", 100 * GB, 500 * GB)));
        Assert.Null(DiskSpaceCheck.Judge(new DriveReading(@"C:\", 50 * GB, 500 * GB))); // exactly 10 %
    }

    [Fact]
    public void Under_ten_percent_is_look_at_this()
    {
        var f = DiskSpaceCheck.Judge(new DriveReading(@"C:\", 40 * GB, 500 * GB));
        Assert.NotNull(f);
        Assert.Equal("disk.c", f.Id);
        Assert.Equal("Storage space", f.Area);
        Assert.Equal(Mark.LookAtThis, f.Mark);
        Assert.Contains("8 % free", f.Title);
        Assert.Contains("40 GB free of 500 GB", f.Reason);
        Assert.Equal(@"C:\", f.Where);
    }

    [Fact]
    public void Under_five_percent_is_suspicious()
    {
        var f = DiskSpaceCheck.Judge(new DriveReading(@"D:\", 20 * GB, 500 * GB));
        Assert.NotNull(f);
        Assert.Equal("disk.d", f.Id);
        Assert.Equal(Mark.Suspicious, f.Mark);
        Assert.Contains("4 % free", f.Title);
        Assert.Contains("almost full", f.Title);
    }

    [Fact]
    public void Zero_total_bytes_is_ignored()
    {
        Assert.Null(DiskSpaceCheck.Judge(new DriveReading(@"E:\", 0, 0)));
    }

    [Fact]
    public void Check_runs_both_live_and_offline()
    {
        var src = new FakeDisks();
        src.Drives.Add(new DriveReading(@"C:\", 15 * GB, 500 * GB));
        src.Drives.Add(new DriveReading(@"D:\", 400 * GB, 500 * GB));

        var live = new DiskSpaceCheck(src).Run(new StubTarget(true), new CheckContext()).ToList();
        var offline = new DiskSpaceCheck(src).Run(new StubTarget(false), new CheckContext()).ToList();

        Assert.Single(live);
        Assert.Single(offline);
        Assert.Equal(Mark.Suspicious, live[0].Mark);
        Assert.Equal(Mark.Suspicious, offline[0].Mark);
    }
}
