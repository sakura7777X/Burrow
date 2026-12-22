using System.IO.Pipes;
using System.Runtime.InteropServices;
using Vault.Core;

namespace Vault.Win;

/// <summary>小窗口连管家。连上后先核对对面真是系统里登记的那个服务，再说话。</summary>
public static class Connector
{
    public static VaultClient Open(bool checkService = true)
    {
        var p = new NamedPipeClientStream(".", Environment.GetEnvironmentVariable("FOLDERVAULT_PIPE") is { Length: > 0 } dev && !checkService ? dev : Wire.PipeName, PipeDirection.InOut, PipeOptions.None);
        try
        {
            p.Connect(3000);
            if (checkService && (ServicePid(Install.ServiceName) is not { } pid || pid == 0 || pid != PipeTools.ServerPid(p)))
                throw new VaultException("对面不是真的管家，已经断开。请不要输入密钥，先查一查电脑");
            return new VaultClient(p);
        }
        catch (Exception e)
        {
            p.Dispose();
            if (e is VaultException) throw;
            throw new VaultException("连不上管家。它可能正在启动，请等几秒；一直不行就重启电脑");
        }
    }

    public static int? ServicePid(string name)
    {
        var scm = OpenSCManagerW(null, null, 1);
        if (scm == IntPtr.Zero) return null;
        try
        {
            var svc = OpenServiceW(scm, name, 4 /* SERVICE_QUERY_STATUS */);
            if (svc == IntPtr.Zero) return null;
            try
            {
                var st = new SERVICE_STATUS_PROCESS();
                return QueryServiceStatusEx(svc, 0, ref st, Marshal.SizeOf(st), out _) ? (int)st.dwProcessId : null;
            }
            finally { CloseServiceHandle(svc); }
        }
        finally { CloseServiceHandle(scm); }
    }

    [StructLayout(LayoutKind.Sequential)] private struct SERVICE_STATUS_PROCESS { public uint dwServiceType, dwCurrentState, dwControlsAccepted, dwWin32ExitCode, dwServiceSpecificExitCode, dwCheckPoint, dwWaitHint, dwProcessId, dwServiceFlags; }
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)] private static extern IntPtr OpenSCManagerW(string? machine, string? db, uint access);
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)] private static extern IntPtr OpenServiceW(IntPtr scm, string name, uint access);
    [DllImport("advapi32.dll", SetLastError = true)] private static extern bool QueryServiceStatusEx(IntPtr svc, int level, ref SERVICE_STATUS_PROCESS s, int size, out int needed);
    [DllImport("advapi32.dll")] private static extern bool CloseServiceHandle(IntPtr h);
}
