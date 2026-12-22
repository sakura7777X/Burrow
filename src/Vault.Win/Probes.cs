using System.Runtime.InteropServices;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Microsoft.Win32.SafeHandles;
using Vault.Core;

namespace Vault.Win;

/// <summary>按进程号查程序位置和启动时间。</summary>
public sealed class ProcessProbe : IProcessProbe
{
    public bool TryGet(int pid, out string path, out long startTime)
    {
        path = ""; startTime = 0;
        using var h = OpenProcess(0x1000 /* PROCESS_QUERY_LIMITED_INFORMATION */, false, (uint)pid);
        if (h.IsInvalid) return false;
        if (!GetProcessTimes(h, out startTime, out _, out _, out _)) return false;
        var sb = new StringBuilder(32768);
        uint n = (uint)sb.Capacity;
        if (!QueryFullProcessImageNameW(h, 0, sb, ref n)) return false;
        path = sb.ToString();
        return path.Length > 0;
    }

    [DllImport("kernel32.dll", SetLastError = true)] private static extern SafeProcessHandle OpenProcess(uint access, bool inherit, uint pid);
    [DllImport("kernel32.dll", SetLastError = true)] private static extern bool GetProcessTimes(SafeProcessHandle h, out long create, out long exit, out long kernel, out long user);
    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)] private static extern bool QueryFullProcessImageNameW(SafeProcessHandle h, uint flags, StringBuilder name, ref uint size);
}

/// <summary>
/// 核对程序自带的官方数字签名（Authenticode），并从“刚刚验过的那张证书”里取发布者。
/// 不能另外再读一遍证书，否则验的和读的可能不是同一张。
/// </summary>
public sealed class SignatureProbe : ISignatureProbe
{
    public string? Stamp(string path)
    {
        try { var f = new FileInfo(path); return f.Exists ? $"{f.Length}:{f.LastWriteTimeUtc.Ticks}" : null; }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { return null; }
    }

    public string? VerifiedPublisher(string path)
    {
        // 先只用本机已有的资料验，快而且不联网；缺证书时再允许 Windows 自己去补
        int r = Verify(path, CacheOnly, out var pub);
        if (r is unchecked((int)0x800B0109) or unchecked((int)0x800B010A) or unchecked((int)0x800B0112)) r = Verify(path, 0, out pub);
        return r == 0 ? pub : null;
    }

    private const uint CacheOnly = 0x1000, DisableMd2Md4 = 0x2000;

    private static int Verify(string path, uint flags, out string? publisher)
    {
        publisher = null;
        var action = new Guid("00AAC56B-CD44-11d0-8CC2-00C04FC295EE"); // WINTRUST_ACTION_GENERIC_VERIFY_V2
        IntPtr pPath = Marshal.StringToCoTaskMemUni(path);
        IntPtr pFile = Marshal.AllocCoTaskMem(Marshal.SizeOf<WINTRUST_FILE_INFO>());
        try
        {
            Marshal.StructureToPtr(new WINTRUST_FILE_INFO { cbStruct = (uint)Marshal.SizeOf<WINTRUST_FILE_INFO>(), pcwszFilePath = pPath }, pFile, false);
            var data = new WINTRUST_DATA
            {
                cbStruct = (uint)Marshal.SizeOf<WINTRUST_DATA>(),
                dwUIChoice = 2 /* 不弹窗 */, fdwRevocationChecks = 0, dwUnionChoice = 1 /* 文件 */, pFile = pFile,
                dwStateAction = 1 /* VERIFY */, dwProvFlags = flags | DisableMd2Md4,
            };
            int result = WinVerifyTrust(new IntPtr(-1), ref action, ref data);
            try { if (result == 0) publisher = PublisherFrom(data.hWVTStateData); }
            finally { data.dwStateAction = 2 /* CLOSE */; WinVerifyTrust(new IntPtr(-1), ref action, ref data); }
            return result == 0 && publisher == null ? -1 : result;
        }
        finally { Marshal.FreeCoTaskMem(pFile); Marshal.FreeCoTaskMem(pPath); }
    }

    private static string? PublisherFrom(IntPtr state)
    {
        var prov = WTHelperProvDataFromStateData(state);
        if (prov == IntPtr.Zero) return null;
        var signer = WTHelperGetProvSignerFromChain(prov, 0, false, 0);
        if (signer == IntPtr.Zero) return null;
        var cert = WTHelperGetProvCertFromChain(signer, 0);
        if (cert == IntPtr.Zero) return null;
        var ctx = Marshal.ReadIntPtr(cert, IntPtr.Size); // CRYPT_PROVIDER_CERT.pCert，前面是 4 字节大小加对齐
        if (ctx == IntPtr.Zero) return null;
        using var c = new X509Certificate2(ctx);
        foreach (var rdn in c.SubjectName.EnumerateRelativeDistinguishedNames())
            if (!rdn.HasMultipleElements && rdn.GetSingleElementType().Value == "2.5.4.10") return rdn.GetSingleElementValue();
        return null;
    }

    [StructLayout(LayoutKind.Sequential)] private struct WINTRUST_FILE_INFO { public uint cbStruct; public IntPtr pcwszFilePath, hFile, pgKnownSubject; }
    [StructLayout(LayoutKind.Sequential)]
    private struct WINTRUST_DATA
    {
        public uint cbStruct; public IntPtr pPolicyCallbackData, pSIPClientData; public uint dwUIChoice, fdwRevocationChecks, dwUnionChoice; public IntPtr pFile;
        public uint dwStateAction; public IntPtr hWVTStateData, pwszURLReference; public uint dwProvFlags, dwUIContext; public IntPtr pSignatureSettings;
    }
    [DllImport("wintrust.dll", ExactSpelling = true)] private static extern int WinVerifyTrust(IntPtr hwnd, ref Guid action, ref WINTRUST_DATA data);
    [DllImport("wintrust.dll")] private static extern IntPtr WTHelperProvDataFromStateData(IntPtr state);
    [DllImport("wintrust.dll")] private static extern IntPtr WTHelperGetProvSignerFromChain(IntPtr prov, uint idx, bool counter, uint idxCounter);
    [DllImport("wintrust.dll")] private static extern IntPtr WTHelperGetProvCertFromChain(IntPtr signer, uint idx);
}

/// <summary>用 Windows 的 DPAPI 锁令牌。管家以 SYSTEM 身份运行，所以只有本机 SYSTEM 解得开。</summary>
public sealed class DpapiBox : ISecretBox
{
    private static readonly byte[] Salt = "FolderVault/telegram"u8.ToArray();
    public string Protect(string plain) =>
        Convert.ToBase64String(System.Security.Cryptography.ProtectedData.Protect(Encoding.UTF8.GetBytes(plain), Salt, System.Security.Cryptography.DataProtectionScope.CurrentUser));
    public string? Unprotect(string p)
    {
        try { return Encoding.UTF8.GetString(System.Security.Cryptography.ProtectedData.Unprotect(Convert.FromBase64String(p), Salt, System.Security.Cryptography.DataProtectionScope.CurrentUser)); }
        catch (Exception e) when (e is System.Security.Cryptography.CryptographicException or FormatException) { return null; }
    }
}
