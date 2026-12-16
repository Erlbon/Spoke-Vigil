namespace Spoke.Vigil;

public readonly record struct MapRect(double X, double Y, double W, double H);

/// <summary>One box of the space map. X, Y, W and H are shares (0 to 1) of the folder it lies in, so the map scales to any window.</summary>
public sealed class MapNode
{
    public required string Name { get; init; }
    public long Size { get; init; }
    public SpaceKind Kind { get; init; }
    public MapRect Rect { get; init; }
    /// <summary>Empty for files, small items, and folders too small to open on the map.</summary>
    public List<MapNode> Children { get; } = new();
}

/// <summary>The space map: a squarified treemap (Bruls, Huizing and van Wijk, 2000) of a folder tree.</summary>
public static class SpaceMap
{
    public const string SmallItemsName = "Small items";

    /// <summary>Lays out the tree. Anything under <paramref name="minShare"/> of the whole is put together as one
    /// "Small items" box in its folder, so the map stays a few hundred boxes on a disk of millions of files.
    /// <paramref name="aspect"/> is the map's width over its height, so the boxes come out square on screen.</summary>
    public static MapNode Build(SpaceItem root, double aspect, double minShare = 0.001)
    {
        double floor = root.Size * minShare;
        return Layout(root, new MapRect(0, 0, 1, 1), aspect, floor);
    }

    private static MapNode Layout(SpaceItem item, MapRect rect, double aspect, double floor)
    {
        var node = new MapNode { Name = item.Name, Size = item.Size, Kind = item.Kind, Rect = rect };
        if (item.Kind != SpaceKind.Folder) return node;

        var shown = new List<SpaceItem>();
        long rest = 0;
        foreach (var c in item.Children)
        {
            if (c.Size <= 0) continue;
            if (c.Kind != SpaceKind.SmallFiles && c.Size >= floor) shown.Add(c);
            else rest += c.Size;
        }
        if (rest > 0) shown.Add(new SpaceItem { Name = SmallItemsName, Size = rest, Kind = SpaceKind.SmallFiles });
        if (shown.Count == 0) return node;
        shown.Sort((a, b) => b.Size.CompareTo(a.Size));

        var boxes = Treemap.Squarify(shown.Select(s => (double)s.Size).ToList(), aspect, 1);
        for (int i = 0; i < shown.Count; i++)
        {
            var b = boxes[i];
            var rel = new MapRect(b.X / aspect, b.Y, b.W / aspect, b.H);
            double childAspect = rel.H > 0 ? aspect * rel.W / rel.H : aspect;
            node.Children.Add(Layout(shown[i], rel, childAspect, floor));
        }
        return node;
    }
}

public static class Treemap
{
    /// <summary>Boxes filling a width x height rectangle, one per size (biggest first, all above 0), each with an area
    /// in proportion to its size and as close to square as the order allows.</summary>
    public static MapRect[] Squarify(IReadOnlyList<double> sizes, double width, double height)
    {
        int n = sizes.Count;
        var boxes = new MapRect[n];
        double total = sizes.Sum();
        if (n == 0 || total <= 0) return boxes;
        double scale = width * height / total;
        double x = 0, y = 0, w = width, h = height;
        int i = 0;
        while (i < n)
        {
            double side = Math.Min(w, h);
            int j = i;
            double sum = 0, worst = double.MaxValue;
            while (j < n)
            {
                double s = sum + sizes[j] * scale;
                double next = Math.Max(side * side * sizes[i] * scale / (s * s), s * s / (side * side * sizes[j] * scale));
                if (j > i && next > worst) break;
                worst = next;
                sum = s;
                j++;
            }
            if (w >= h)
            {
                double stripW = sum / h, top = y;
                for (int k = i; k < j; k++)
                {
                    double boxH = sizes[k] * scale / stripW;
                    boxes[k] = new MapRect(x, top, stripW, boxH);
                    top += boxH;
                }
                x += stripW;
                w -= stripW;
            }
            else
            {
                double stripH = sum / w, left = x;
                for (int k = i; k < j; k++)
                {
                    double boxW = sizes[k] * scale / stripH;
                    boxes[k] = new MapRect(left, y, boxW, stripH);
                    left += boxW;
                }
                y += stripH;
                h -= stripH;
            }
            i = j;
        }
        return boxes;
    }
}
