using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using Microsoft.Win32.SafeHandles;
using Vault.Core;

namespace Vault.Win;

public static class PipeTools
{
    [DllImport("kernel32.dll", SetLastError = true)] private static extern bool GetNamedPipeClientProcessId(SafePipeHandle h, out uint pid);
    [DllImport("kernel32.dll", SetLastError = true)] private static extern bool GetNamedPipeServerProcessId(SafePipeHandle h, out uint pid);

    public static int ClientPid(NamedPipeServerStream s) => GetNamedPipeClientProcessId(s.SafePipeHandle, out uint p) ? (int)p : 0;
    public static int ServerPid(NamedPipeClientStream s) => GetNamedPipeServerProcessId(s.SafePipeHandle, out uint p) ? (int)p : 0;

    /// <summary>本机登录的用户能连，从网络来的一律拒绝。first 保证没有别人抢先占了这个名字。</summary>
    public static NamedPipeServerStream NewServer(string name, bool first)
    {
        var sec = new PipeSecurity();
        sec.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.NetworkSid, null), PipeAccessRights.FullControl, AccessControlType.Deny));
        sec.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.AuthenticatedUserSid, null), PipeAccessRights.ReadWrite | PipeAccessRights.Synchronize, AccessControlType.Allow));
        sec.AddAccessRule(new PipeAccessRule(WindowsIdentity.GetCurrent().User!, PipeAccessRights.FullControl, AccessControlType.Allow));
        var opt = PipeOptions.Asynchronous | PipeOptions.WriteThrough | (first ? PipeOptions.FirstPipeInstance : 0);
        return NamedPipeServerStreamAcl.Create(name, PipeDirection.InOut, NamedPipeServerStream.MaxAllowedServerInstances, PipeTransmissionMode.Byte, opt, 1 << 18, 1 << 18, sec);
    }

    public static string FileHash(string path)
    {
        using var f = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        return Convert.ToHexStringLower(SHA256.HashData(f));
    }
}

/// <summary>
/// 管家核对来说话的是不是真的小窗口：程序必须就在安装文件夹里，而且几个关键文件的指纹和管家启动时记下的一样。
/// </summary>
public sealed class ClientCheck
{
    private readonly string _dir;
    private readonly IProcessProbe _procs;
    private readonly HashSet<string> _allowedExe;
    private readonly Dictionary<string, string> _hashes = new(StringComparer.OrdinalIgnoreCase);

    public ClientCheck(string installDir, IProcessProbe procs, bool allowTest)
    {
        _dir = installDir; _procs = procs;
        _allowedExe = new(StringComparer.OrdinalIgnoreCase) { Path.Combine(installDir, Install.AppExe) };
        if (allowTest) _allowedExe.Add(Path.Combine(installDir, Install.TestExe));
        foreach (var f in Watched()) _hashes[f] = PipeTools.FileHash(f);
    }

    private IEnumerable<string> Watched() => new[] { "FolderVault.exe", "FolderVault.dll", "FolderVault.runtimeconfig.json", "FolderVault.deps.json", "Vault.Core.dll", "Vault.Win.dll", "VaultVmTest.exe", "VaultVmTest.dll", "Age.dll", "coreclr.dll", "hostfxr.dll", "hostpolicy.dll" }
        .Select(n => Path.Combine(_dir, n)).Where(File.Exists);

    /// <summary>小窗口程序的总指纹，写进日志。程序被换过，下次启动就看得出来。</summary>
    public string Fingerprint() => Convert.ToHexString(SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(string.Join("\n", _hashes.OrderBy(k => k.Key, StringComparer.OrdinalIgnoreCase).Select(k => Path.GetFileName(k.Key).ToLowerInvariant() + k.Value)))))[..16];

    public (bool Ok, string Who) Check(int pid)
    {
        if (pid <= 0 || !_procs.TryGet(pid, out var path, out _)) return (false, "查不到的程序");
        path = WinPath.Normalize(path);
        if (!_allowedExe.Contains(path)) return (false, path);
        foreach (var (f, h) in _hashes)
        {
            try { if (PipeTools.FileHash(f) != h) return (false, path + "（文件被改过）"); }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException) { return (false, path + "（文件读不出来）"); }
        }
        return (true, path);
    }
}
