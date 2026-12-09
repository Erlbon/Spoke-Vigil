namespace Spoke.Vigil;

/// <summary>Finds a list entry on a target by folder, file and service names. Shared by 2500A and 2501B.</summary>
internal static class ProgramMatcher
{
    /// <summary>What was seen (target-relative paths and service names), empty when the entry is not there.</summary>
    public static List<string> Seen(CheckContext ctx, IEnumerable<string> folderNames, IEnumerable<string> exeNames,
        IEnumerable<string> serviceNames)
    {
        var seen = new List<string>();
        foreach (var (folder, why) in ctx.Index.Find(folderNames, exeNames))
            seen.Add(folder.RelativePath + " (" + why + ")");
        foreach (var s in serviceNames)
            if (ctx.Services.Contains(s)) seen.Add("service " + s);
        return seen;
    }
}
