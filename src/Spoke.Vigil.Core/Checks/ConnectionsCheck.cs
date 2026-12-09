using System.Buffers.Binary;
using System.ComponentModel;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace Spoke.Vigil;

/// <summary>An open TCP connection to another computer.</summary>
public sealed record Connection(int Pid, IPAddress Remote, int RemotePort);

public enum Signed { Yes, No, Unknown }

public interface IConnectionSource
{
    IReadOnlyList<Connection> Established(List<string> notes);
    /// <summary>The program file behind a process id, or null when it cannot be read (protected process, no rights).</summary>
    string? ProgramPath(int pid);
}

public interface ISignatureChecker
{
    /// <summary>Whether the file carries a valid digital signature, and the publisher's name when it can be read.</summary>
    (Signed Signed, string? Publisher) Check(string path);
}

/// <summary>
/// 2505A: the programs with internet connections open now: program, where to, signed or not. Live only.
/// One finding per program file. A signed program "Looks fine"; an unsigned one is "Look at this".
/// Country of the other end is not given: Vigil has no address-to-country list ("not found").
/// </summary>
public sealed class ConnectionsCheck : ICheck, ILiveCheck
{
    private const string Area = "Internet connections";
    private readonly IConnectionSource _source;
    private readonly ISignatureChecker _sig;
    private readonly Func<IPAddress, string?>? _names;

    public ConnectionsCheck() : this(new WindowsConnectionSource(), new WinTrustChecker(), null) { }
    public ConnectionsCheck(IConnectionSource source, ISignatureChecker sig, Func<IPAddress, string?>? names)
    { _source = source; _sig = sig; _names = names; }

    public string Name => Area;

    public static bool IsLocal(IPAddress a)
        => IPAddress.IsLoopback(a) || a.Equals(IPAddress.Any) || a.Equals(IPAddress.IPv6Any);

    public IEnumerable<Finding> Run(IWindowsTarget target, CheckContext ctx)
    {
        var conns = _source.Established(ctx.Notes).Where(c => !IsLocal(c.Remote)).ToList();
        if (conns.Count == 0) yield break;
        ctx.Notes.Add("Internet connections: the country of each address is not found (Vigil has no address-to-country list).");

        var unreadable = 0;
        var byPath = new Dictionary<string, List<Connection>>(StringComparer.OrdinalIgnoreCase);
        foreach (var c in conns)
        {
            if (c.Pid is 0 or 4) continue; // the Windows kernel itself (System)
            var path = _source.ProgramPath(c.Pid);
            if (path == null) { unreadable++; continue; }
            if (!byPath.TryGetValue(path, out var l)) byPath[path] = l = new List<Connection>();
            l.Add(c);
        }
        if (unreadable > 0)
            ctx.Notes.Add($"Internet connections: {unreadable} connection{(unreadable == 1 ? "" : "s")} belong to programs Vigil could not read (try again as administrator).");

        foreach (var (path, list) in byPath.OrderBy(p => p.Key, StringComparer.OrdinalIgnoreCase))
        {
            var (signed, publisher) = _sig.Check(path);
            var file = Path.GetFileName(path);
            var where = string.Join(", ", list.Select(c => Describe(c)).Distinct().Take(5))
                        + (list.Select(c => Describe(c)).Distinct().Count() > 5 ? ", and more" : "");
            var n = list.Count;
            var calls = $"{n} open connection{(n == 1 ? "" : "s")}: {where}.";
            var id = "net.conn." + file.ToLowerInvariant();
            yield return signed switch
            {
                Signed.Yes => new Finding(id, Area, Mark.LooksFine, file + " is connected",
                    calls + (publisher != null ? $" Signed by {publisher.TrimEnd('.')}." : " It has a valid digital signature."), path, null),
                Signed.No => new Finding(id, Area, Mark.LookAtThis, file + " is connected and is not signed",
                    calls + " The program has no valid digital signature, so Windows cannot say who made it. Fine if you know it; look it up if you do not.", path, null),
                _ => new Finding(id, Area, Mark.LookAtThis, file + " is connected and could not be checked",
                    calls + " Vigil could not read the program's signature.", path, null),
            };
        }
    }

    private string Describe(Connection c)
    {
        var name = _names?.Invoke(c.Remote);
        return (name != null ? name + " " : "") + $"({c.Remote}:{c.RemotePort})";
    }
}

/// <summary>Open TCP connections with their process ids (iphlpapi GetExtendedTcpTable), read-only.</summary>
public sealed class WindowsConnectionSource : IConnectionSource
{
    private const int TcpTableOwnerPidAll = 5;
    private const uint StateEstablished = 5;

    [DllImport("iphlpapi.dll", SetLastError = true)]
    private static extern uint GetExtendedTcpTable(IntPtr table, ref int size, bool sort, int family, int tableClass, uint reserved);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr OpenProcess(uint access, bool inherit, int pid);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool CloseHandle(IntPtr h);
    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool QueryFullProcessImageNameW(IntPtr h, uint flags, StringBuilder name, ref int size);

    public IReadOnlyList<Connection> Established(List<string> notes)
    {
        var list = new List<Connection>();
        Read(AddressFamily.InterNetwork, 24, 4, notes, list);
        Read(AddressFamily.InterNetworkV6, 56, 16, notes, list);
        return list;
    }

    // IPv4 row: state, localAddr, localPort, remoteAddr, remotePort, pid (6 x uint32 = 24 bytes).
    // IPv6 row: localAddr[16], scope, localPort, remoteAddr[16], scope, remotePort, state, pid (56 bytes).
    private static void Read(AddressFamily fam, int rowSize, int addrLen, List<string> notes, List<Connection> into)
    {
        var af = fam == AddressFamily.InterNetwork ? 2 : 23;
        var size = 0;
        GetExtendedTcpTable(IntPtr.Zero, ref size, false, af, TcpTableOwnerPidAll, 0);
        for (var attempt = 0; attempt < 5; attempt++)
        {
            var buf = Marshal.AllocHGlobal(size);
            try
            {
                var rc = GetExtendedTcpTable(buf, ref size, false, af, TcpTableOwnerPidAll, 0);
                if (rc == 122) continue; // buffer too small: the table grew, size now holds the new size
                if (rc != 0) { notes.Add($"Internet connections: the {fam} connection table could not be read (error {rc})."); return; }
                var bytes = new byte[size];
                Marshal.Copy(buf, bytes, 0, size);
                var count = BinaryPrimitives.ReadInt32LittleEndian(bytes);
                for (var i = 0; i < count; i++)
                {
                    var row = bytes.AsSpan(4 + i * rowSize, rowSize);
                    uint state, pid; int remotePort; IPAddress remote;
                    if (addrLen == 4)
                    {
                        state = BinaryPrimitives.ReadUInt32LittleEndian(row);
                        remote = new IPAddress(row.Slice(12, 4));
                        remotePort = Port(row.Slice(16, 4));
                        pid = BinaryPrimitives.ReadUInt32LittleEndian(row.Slice(20));
                    }
                    else
                    {
                        remote = new IPAddress(row.Slice(24, 16));
                        remotePort = Port(row.Slice(44, 4));
                        state = BinaryPrimitives.ReadUInt32LittleEndian(row.Slice(48));
                        pid = BinaryPrimitives.ReadUInt32LittleEndian(row.Slice(52));
                    }
                    if (state == StateEstablished) into.Add(new Connection((int)pid, remote, remotePort));
                }
                return;
            }
            finally { Marshal.FreeHGlobal(buf); }
        }
        notes.Add($"Internet connections: the {fam} connection table kept changing and could not be read.");
    }

    private static int Port(ReadOnlySpan<byte> four) => (four[0] << 8) | four[1]; // network byte order in the low 16 bits

    public string? ProgramPath(int pid)
    {
        var h = OpenProcess(0x1000 /* PROCESS_QUERY_LIMITED_INFORMATION */, false, pid);
        if (h == IntPtr.Zero) return null;
        try
        {
            var sb = new StringBuilder(1024);
            var n = sb.Capacity;
            return QueryFullProcessImageNameW(h, 0, sb, ref n) ? sb.ToString() : null;
        }
        finally { CloseHandle(h); }
    }
}

/// <summary>
/// Checks a file's digital signature with WinVerifyTrust: first the signature inside the file, then Windows' catalogs
/// (most Windows programs are signed that way). Revocation is not checked online: Vigil does not ask the internet.
/// </summary>
public sealed class WinTrustChecker : ISignatureChecker
{
    private static readonly Guid ActionGenericVerifyV2 = new("00AAC56B-CD44-11d0-8CC2-00C04FC295EE");

    [StructLayout(LayoutKind.Sequential)]
    private struct WinTrustFileInfo
    {
        public int cbStruct; public IntPtr pcwszFilePath; public IntPtr hFile; public IntPtr pgKnownSubject;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct WinTrustCatalogInfo
    {
        public int cbStruct; public int dwCatalogVersion; public IntPtr pcwszCatalogFilePath; public IntPtr pcwszMemberTag;
        public IntPtr pcwszMemberFilePath; public IntPtr hMemberFile; public IntPtr pbCalculatedFileHash;
        public int cbCalculatedFileHash; public IntPtr pcCatalogContext; public IntPtr hCatAdmin;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct WinTrustData
    {
        public int cbStruct; public IntPtr pPolicyCallbackData; public IntPtr pSIPClientData;
        public int dwUIChoice; public int fdwRevocationChecks; public int dwUnionChoice;
        public IntPtr pUnion; public int dwStateAction; public IntPtr hWVTStateData; public IntPtr pwszURLReference;
        public int dwProvFlags; public int dwUIContext; public IntPtr pSignatureSettings;
    }

    [DllImport("wintrust.dll", CharSet = CharSet.Unicode)]
    private static extern int WinVerifyTrust(IntPtr hwnd, ref Guid action, ref WinTrustData data);

    [DllImport("wintrust.dll", SetLastError = true)]
    private static extern bool CryptCATAdminAcquireContext(out IntPtr ctx, IntPtr subsystem, int flags);
    [DllImport("wintrust.dll", SetLastError = true)]
    private static extern bool CryptCATAdminReleaseContext(IntPtr ctx, int flags);
    [DllImport("wintrust.dll", SetLastError = true)]
    private static extern bool CryptCATAdminCalcHashFromFileHandle(IntPtr file, ref int hashSize, byte[]? hash, int flags);
    [DllImport("wintrust.dll", SetLastError = true)]
    private static extern IntPtr CryptCATAdminEnumCatalogFromHash(IntPtr ctx, byte[] hash, int hashSize, int flags, ref IntPtr prev);
    [DllImport("wintrust.dll", SetLastError = true)]
    private static extern bool CryptCATAdminReleaseCatalogContext(IntPtr ctx, IntPtr cat, int flags);
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct CatalogInfo { public int cbStruct; [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)] public string path; }
    [DllImport("wintrust.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool CryptCATCatalogInfoFromContext(IntPtr cat, ref CatalogInfo info, int flags);

    public (Signed Signed, string? Publisher) Check(string path)
    {
        try
        {
            if (!File.Exists(path)) return (Signed.Unknown, null);
            if (VerifyEmbedded(path) == 0)
                return (Signed.Yes, Publisher(path));
            if (VerifyCatalog(path)) return (Signed.Yes, null);
            return (Signed.No, null);
        }
        catch { return (Signed.Unknown, null); }
    }

    private static string? Publisher(string path)
    {
        try
        {
#pragma warning disable SYSLIB0057 // CreateFromSignedFile is the call that returns the signer's own certificate
            using var c = new X509Certificate2(X509Certificate.CreateFromSignedFile(path));
#pragma warning restore SYSLIB0057
            return c.GetNameInfo(X509NameType.SimpleName, false);
        }
        catch { return null; }
    }

    private static int VerifyEmbedded(string path)
    {
        var p = Marshal.StringToHGlobalUni(path);
        var fi = Marshal.AllocHGlobal(Marshal.SizeOf<WinTrustFileInfo>());
        try
        {
            Marshal.StructureToPtr(new WinTrustFileInfo { cbStruct = Marshal.SizeOf<WinTrustFileInfo>(), pcwszFilePath = p }, fi, false);
            return Verify(fi, 1 /* WTD_CHOICE_FILE */);
        }
        finally { Marshal.FreeHGlobal(fi); Marshal.FreeHGlobal(p); }
    }

    private static int Verify(IntPtr union, int choice)
    {
        var data = new WinTrustData
        {
            cbStruct = Marshal.SizeOf<WinTrustData>(),
            dwUIChoice = 2,               // WTD_UI_NONE
            fdwRevocationChecks = 0,      // WTD_REVOKE_NONE: no internet lookups
            dwUnionChoice = choice,
            pUnion = union,
            dwStateAction = 0,
            dwProvFlags = 0x00000010,     // WTD_CACHE_ONLY_URL_RETRIEVAL
        };
        var action = ActionGenericVerifyV2;
        return WinVerifyTrust(new IntPtr(-1), ref action, ref data);
    }

    private static bool VerifyCatalog(string path)
    {
        using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
        if (!CryptCATAdminAcquireContext(out var admin, IntPtr.Zero, 0)) return false;
        try
        {
            var size = 0;
            CryptCATAdminCalcHashFromFileHandle(fs.SafeFileHandle.DangerousGetHandle(), ref size, null, 0);
            if (size == 0) return false;
            var hash = new byte[size];
            if (!CryptCATAdminCalcHashFromFileHandle(fs.SafeFileHandle.DangerousGetHandle(), ref size, hash, 0)) return false;
            var prev = IntPtr.Zero;
            var cat = CryptCATAdminEnumCatalogFromHash(admin, hash, size, 0, ref prev);
            if (cat == IntPtr.Zero) return false;
            try
            {
                var info = new CatalogInfo { cbStruct = Marshal.SizeOf<CatalogInfo>(), path = "" };
                if (!CryptCATCatalogInfoFromContext(cat, ref info, 0)) return false;
                var tag = BitConverter.ToString(hash).Replace("-", "");
                var pCat = Marshal.StringToHGlobalUni(info.path);
                var pTag = Marshal.StringToHGlobalUni(tag);
                var pFile = Marshal.StringToHGlobalUni(path);
                var pHash = Marshal.AllocHGlobal(size);
                var ci = Marshal.AllocHGlobal(Marshal.SizeOf<WinTrustCatalogInfo>());
                try
                {
                    Marshal.Copy(hash, 0, pHash, size);
                    Marshal.StructureToPtr(new WinTrustCatalogInfo
                    {
                        cbStruct = Marshal.SizeOf<WinTrustCatalogInfo>(), pcwszCatalogFilePath = pCat, pcwszMemberTag = pTag,
                        pcwszMemberFilePath = pFile, hMemberFile = fs.SafeFileHandle.DangerousGetHandle(),
                        pbCalculatedFileHash = pHash, cbCalculatedFileHash = size, hCatAdmin = admin,
                    }, ci, false);
                    return Verify(ci, 2 /* WTD_CHOICE_CATALOG */) == 0;
                }
                finally { Marshal.FreeHGlobal(ci); Marshal.FreeHGlobal(pHash); Marshal.FreeHGlobal(pFile); Marshal.FreeHGlobal(pTag); Marshal.FreeHGlobal(pCat); }
            }
            finally { CryptCATAdminReleaseCatalogContext(admin, cat, 0); }
        }
        finally { CryptCATAdminReleaseContext(admin, 0); }
    }
}

/// <summary>Reverse-DNS names for addresses, with a short wait. Optional (the CLI's --names): it asks the internet.</summary>
public static class DnsNames
{
    public static Func<IPAddress, string?> Create(TimeSpan wait)
    {
        var cache = new Dictionary<IPAddress, string?>();
        return a =>
        {
            lock (cache)
            {
                if (cache.TryGetValue(a, out var v)) return v;
                string? name = null;
                try
                {
                    var t = Dns.GetHostEntryAsync(a);
                    if (t.Wait(wait)) name = t.Result.HostName;
                }
                catch { }
                cache[a] = name;
                return name;
            }
        };
    }
}
