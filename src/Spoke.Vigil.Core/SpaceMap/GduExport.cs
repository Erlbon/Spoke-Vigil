using System.Text.Json;

namespace Spoke.Vigil;

public enum SpaceKind { Folder, File, SmallFiles }

/// <summary>A folder or file on a disk, with what it takes up. <see cref="SpaceKind.SmallFiles"/> stands for files too small to list one by one.</summary>
public sealed class SpaceItem
{
    public required string Name { get; init; }
    public long Size { get; init; }
    public SpaceKind Kind { get; init; }
    /// <summary>Biggest first.</summary>
    public List<SpaceItem> Children { get; } = new();
}

/// <summary>Reads the lean export of gdu (Erlbon/gdu, docs/lean-export.md): [1, 2, {meta}, [{root}, entries...]], where a
/// folder is [ {its line}, entries... ] and a file is {its line}.</summary>
public static class GduExport
{
    /// <summary>Null when the text is not such an export.</summary>
    public static SpaceItem? Read(string json)
    {
        try
        {
            using var doc = JsonDocument.Parse(json, new JsonDocumentOptions { MaxDepth = 1024 });
            var r = doc.RootElement;
            if (r.ValueKind != JsonValueKind.Array || r.GetArrayLength() < 4) return null;
            var root = r[3];
            if (root.ValueKind != JsonValueKind.Array || root.GetArrayLength() == 0) return null;
            return ReadFolder(root);
        }
        catch (JsonException)
        {
            return null;
        }
    }

    private static SpaceItem ReadFolder(JsonElement folder)
    {
        var line = folder[0];
        var item = new SpaceItem { Name = Str(line, "name") ?? "", Kind = SpaceKind.Folder, Size = Num(line, "gdu_dsize") ?? Num(line, "dsize") ?? 0 };
        for (int i = 1; i < folder.GetArrayLength(); i++)
        {
            var child = folder[i];
            if (child.ValueKind == JsonValueKind.Array && child.GetArrayLength() > 0)
                item.Children.Add(ReadFolder(child));
            else if (child.ValueKind == JsonValueKind.Object)
            {
                bool lump = child.TryGetProperty("ianitor_lump", out var l) && l.ValueKind == JsonValueKind.True;
                item.Children.Add(new SpaceItem { Name = Str(child, "name") ?? "", Size = Num(child, "dsize") ?? 0, Kind = lump ? SpaceKind.SmallFiles : SpaceKind.File });
            }
        }
        item.Children.Sort((a, b) => b.Size.CompareTo(a.Size));
        return item;
    }

    private static string? Str(JsonElement e, string name) =>
        e.ValueKind == JsonValueKind.Object && e.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() : null;

    private static long? Num(JsonElement e, string name) =>
        e.ValueKind == JsonValueKind.Object && e.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.Number && v.TryGetInt64(out long n) ? n : null;
}
