using System.Diagnostics;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace Spoke.Vigil.Tests;

/// <summary>
/// A fake offline Windows in a fresh temp folder (Path.GetTempPath), built by TestData\Build-VigilTree.ps1 with real
/// registry hive files. Deleted on Dispose. Nothing of this PC's own registry or files is read.
/// </summary>
public sealed class FakeWindows : IDisposable
{
    public string Folder { get; }
    public string Root { get; }
    public string AddedThumbprint { get; private set; } = "";
    public string WindowsThumbprint { get; private set; } = "";

    public FakeWindows(bool sample)
    {
        Folder = Path.Combine(Path.GetTempPath(), "VigilTest-" + Guid.NewGuid().ToString("N").Substring(0, 10));
        Root = Path.Combine(Folder, "D");
        Directory.CreateDirectory(Root);
        var certs = Path.Combine(Folder, "certs");
        Directory.CreateDirectory(certs);
        if (sample)
        {
            WindowsThumbprint = WriteCert(certs, "windows", "CN=Test Windows Root");
            AddedThumbprint = WriteCert(certs, "added", "CN=Acme Corp Proxy Root");
        }

        var script = Path.Combine(AppContext.BaseDirectory, "TestData", "Build-VigilTree.ps1");
        var args = new StringBuilder($"-NoProfile -ExecutionPolicy Bypass -File \"{script}\" -Root \"{Root}\" -CertB64Dir \"{certs}\"");
        if (sample) args.Append(" -Sample");
        var psi = new ProcessStartInfo("powershell.exe", args.ToString())
        {
            RedirectStandardOutput = true, RedirectStandardError = true, UseShellExecute = false, CreateNoWindow = true,
        };
        using var p = Process.Start(psi)!;
        var err = p.StandardError.ReadToEnd();
        p.StandardOutput.ReadToEnd();
        p.WaitForExit();
        if (p.ExitCode != 0) throw new InvalidOperationException("Build-VigilTree.ps1 failed: " + err);
    }

    /// <summary>A self-signed root certificate in the registry blob format (property 32 = the certificate).</summary>
    private static string WriteCert(string dir, string name, string subject)
    {
        using var key = RSA.Create(2048);
        var req = new CertificateRequest(subject, key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        req.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        using var cert = req.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-30), DateTimeOffset.UtcNow.AddYears(5));
        var der = cert.RawData;
        var blob = new byte[12 + der.Length];
        BitConverter.GetBytes(32u).CopyTo(blob, 0);
        BitConverter.GetBytes(1u).CopyTo(blob, 4);
        BitConverter.GetBytes((uint)der.Length).CopyTo(blob, 8);
        der.CopyTo(blob, 12);
        File.WriteAllText(Path.Combine(dir, name + ".b64"), Convert.ToBase64String(blob));
        File.WriteAllText(Path.Combine(dir, name + ".thumb"), cert.Thumbprint);
        return cert.Thumbprint;
    }

    /// <summary>Hash of every file under the tree (name + bytes), to prove a run changed nothing.</summary>
    public string Fingerprint()
    {
        using var sha = SHA256.Create();
        var sb = new StringBuilder();
        foreach (var f in Directory.EnumerateFiles(Root, "*", SearchOption.AllDirectories).OrderBy(x => x, StringComparer.Ordinal))
            sb.Append(Path.GetRelativePath(Root, f)).Append(':').Append(Convert.ToHexString(sha.ComputeHash(File.ReadAllBytes(f)))).Append('\n');
        return sb.ToString();
    }

    public void Dispose()
    {
        try { Directory.Delete(Folder, true); } catch (IOException) { } catch (UnauthorizedAccessException) { }
    }
}
