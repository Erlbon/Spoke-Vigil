namespace Spoke.Vigil.Tests;

public class SpaceMapTests
{
    // gdu's lean export of C:\ (900 bytes of files in Users\anna, a lump of small files, one 5 byte file in the root)
    private const string Export = @"[1,2,{""progname"":""gdu"",""ianitor_source"":""walk""},
        [{""name"":""C:\\"",""gdu_dsize"":1000},
          [{""name"":""Users"",""gdu_dsize"":650},
            [{""name"":""anna"",""gdu_dsize"":600},{""name"":""big.iso"",""dsize"":500},{""name"":""small"",""dsize"":100,""ianitor_lump"":true}]],
          {""name"":""pagefile.sys"",""dsize"":300},
          {""name"":""tiny.txt"",""dsize"":5}]]";

    [Fact]
    public void Gdu_export_is_read_into_a_tree_biggest_first()
    {
        var root = GduExport.Read(Export)!;
        Assert.Equal(new[] { "Users", "pagefile.sys", "tiny.txt" }, root.Children.Select(c => c.Name));
        var anna = root.Children[0].Children[0];
        Assert.Equal(SpaceKind.Folder, anna.Kind);
        Assert.Equal(new[] { SpaceKind.File, SpaceKind.SmallFiles }, anna.Children.Select(c => c.Kind));
        Assert.Null(GduExport.Read("[1,2]"));
        Assert.Null(GduExport.Read("not json"));
    }

    [Fact]
    public void A_size_that_is_not_a_number_does_not_stop_the_reading()
    {
        var root = GduExport.Read(@"[1,2,{},[{""name"":""C:\\"",""gdu_dsize"":""big""},{""name"":""f"",""dsize"":""x""}]]");
        Assert.NotNull(root);
        Assert.Equal(0, root!.Children.Single().Size);
    }

    [Fact]
    public void Boxes_fill_the_rectangle_in_proportion_to_their_size_and_never_overlap()
    {
        var sizes = new double[] { 600, 300, 50, 30, 20 };
        var boxes = Treemap.Squarify(sizes, 1.6, 1);

        Assert.Equal(1.6, boxes.Sum(b => b.W * b.H), 9);
        for (int i = 0; i < boxes.Length; i++)
        {
            Assert.Equal(sizes[i] / 1000 * 1.6, boxes[i].W * boxes[i].H, 9);
            Assert.True(boxes[i].X >= -1e-9 && boxes[i].Y >= -1e-9 && boxes[i].X + boxes[i].W <= 1.6 + 1e-9 && boxes[i].Y + boxes[i].H <= 1 + 1e-9);
            for (int j = i + 1; j < boxes.Length; j++)
            {
                double overlapW = Math.Min(boxes[i].X + boxes[i].W, boxes[j].X + boxes[j].W) - Math.Max(boxes[i].X, boxes[j].X);
                double overlapH = Math.Min(boxes[i].Y + boxes[i].H, boxes[j].Y + boxes[j].H) - Math.Max(boxes[i].Y, boxes[j].Y);
                Assert.False(overlapW > 1e-9 && overlapH > 1e-9, $"boxes {i} and {j} overlap");
            }
        }
    }

    [Fact]
    public void Items_under_the_share_are_put_together_and_the_children_fill_their_folder()
    {
        var map = SpaceMap.Build(GduExport.Read(Export)!, 1.6, minShare: 0.01);

        // tiny.txt (5 of 1000) is under 1 %: it goes into "Small items" in the root
        Assert.Equal(new[] { "Users", "pagefile.sys", SpaceMap.SmallItemsName }, map.Children.Select(c => c.Name));
        Assert.Equal(1.0, map.Children.Sum(c => c.Rect.W * c.Rect.H), 9);

        // the lump gdu already made is not listed by name either, and Users still opens down to anna's files
        var anna = map.Children[0].Children.Single();
        Assert.Equal(new[] { "big.iso", SpaceMap.SmallItemsName }, anna.Children.Select(c => c.Name));
        Assert.Equal(1.0, anna.Children.Sum(c => c.Rect.W * c.Rect.H), 9);
    }
}
