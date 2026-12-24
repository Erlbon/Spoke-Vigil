using System.Security.Cryptography.X509Certificates;

namespace Spoke.Vigil;

/// <summary>
/// 2502A: trusted root certificates that are not in Windows' own set, for the PC and for each user.
/// "Windows' own set" is Microsoft's list of trusted roots (data files windows-roots.json and
/// windows-required-roots.json). Roots that companies add on purpose are marked "Look at this",
/// not "Suspicious": the person decides.
/// </summary>
public sealed class RootCertificateCheck : ICheck
{
    private const uint CertCertPropId = 32; // CERT_CERT_PROP_ID in a registry certificate blob

    private readonly HashSet<string> _windowsRoots;

    public RootCertificateCheck() : this(DataFiles.WindowsRootList().Thumbprints) { }
    public RootCertificateCheck(IEnumerable<string> windowsRootThumbprints)
        => _windowsRoots = new HashSet<string>(windowsRootThumbprints.Select(Norm), StringComparer.OrdinalIgnoreCase);

    public string Name => "Added root certificates";

    private static readonly string[] MachineStores =
    {
        @"Microsoft\SystemCertificates\ROOT\Certificates",
        @"Microsoft\EnterpriseCertificates\Root\Certificates",
        @"Policies\Microsoft\SystemCertificates\Root\Certificates",
    };

    public IEnumerable<Finding> Run(IWindowsTarget target, CheckContext ctx)
    {
        if (_windowsRoots.Count == 0)
        {
            ctx.Notes.Add("Added root certificates: the list of Windows' own roots is empty, so the check was not run.");
            yield break;
        }
        if (target.Software == null) ctx.Notes.Add("Added root certificates: the SOFTWARE hive could not be read, so the PC's roots were not checked.");
        else
            foreach (var store in MachineStores)
                foreach (var f in ReadStore(target.Software, store, "this PC", "SOFTWARE\\", ctx))
                    yield return f;

        foreach (var u in target.Users)
        {
            if (u.Hive == null) { ctx.Notes.Add($"Added root certificates: the registry of user {u.Name} could not be read."); continue; }
            foreach (var f in ReadStore(u.Hive, @"Software\Microsoft\SystemCertificates\Root\Certificates", "user " + u.Name, "NTUSER.DAT\\", ctx))
                yield return f;
        }
    }

    private IEnumerable<Finding> ReadStore(IRegistryView reg, string store, string who, string hivePrefix, CheckContext ctx)
    {
        foreach (var thumb in reg.SubKeyNames(store))
        {
            if (_windowsRoots.Contains(Norm(thumb))) continue;
            var keyPath = store + "\\" + thumb;
            var written = reg.LastWriteUtc(keyPath);
            string subject = "(certificate could not be read)", issuer = "?", valid = "?";
            if (reg.GetValue(keyPath, "Blob") is byte[] blob && TryCert(blob, out var cert))
            {
                using (cert)
                {
                    subject = cert!.Subject; issuer = cert.Issuer;
                    valid = cert.NotBefore.ToString("yyyy-MM-dd") + " to " + cert.NotAfter.ToString("yyyy-MM-dd");
                }
            }
            var reasons = new List<string>
            {
                $"This PC trusts this certificate as a root ({who}), but it is not on Microsoft's list of roots.",
                "Whoever holds its key can make this PC trust a fake website or a fake program.",
                $"Issued by {issuer}; valid {valid}.",
            };
            if (written.HasValue) reasons.Add($"Last changed on {written.Value:yyyy-MM-dd}.");
            reasons.Add("Companies add their own roots on purpose. If you did not expect this one, search the web for its name.");
            yield return Finding.Of(
                "cert.added-root", "Certificates", Mark.LookAtThis,
                "An added root certificate: " + ShortName(subject),
                reasons,
                hivePrefix + keyPath + " (thumbprint " + thumb + ")",
                null);
        }
    }

    private static string ShortName(string subject)
    {
        foreach (var part in subject.Split(','))
        {
            var p = part.Trim();
            if (p.StartsWith("CN=", StringComparison.OrdinalIgnoreCase)) return p.Substring(3);
        }
        return subject;
    }

    private static string Norm(string s) => s.Replace(" ", "").ToUpperInvariant();

    /// <summary>A registry certificate blob is a list of properties: id, 1, size, data. Property 32 is the certificate.</summary>
    public static bool TryCert(byte[] blob, out X509Certificate2? cert)
    {
        cert = null;
        try
        {
            var o = 0;
            while (o + 12 <= blob.Length)
            {
                var id = BitConverter.ToUInt32(blob, o);
                var size = BitConverter.ToUInt32(blob, o + 8);
                o += 12;
                if (size > blob.Length - o) return false;
                if (id == CertCertPropId)
                {
                    cert = X509CertificateLoader.LoadCertificate(blob.AsSpan(o, (int)size));
                    return true;
                }
                o += (int)size;
            }
        }
        catch (Exception e) when (e is System.Security.Cryptography.CryptographicException or ArgumentException) { }
        return false;
    }
}
