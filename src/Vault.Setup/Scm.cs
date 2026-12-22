using System.ComponentModel;
using System.Runtime.InteropServices;

namespace Vault.Setup;

/// <summary>直接用 Windows 的接口登记服务，不靠 sc.exe 的文字参数。</summary>
internal static class Scm
{
    public static void CreateOrUpdate(string name, string display, string exe, string description)
    {
        var scm = Check(OpenSCManagerW(null, null, 0xF003F), "打开服务管理");
        try
        {
            var path = $"\"{exe}\"";
            var svc = OpenServiceW(scm, name, 0xF01FF);
            if (svc == IntPtr.Zero)
                svc = Check(CreateServiceW(scm, name, display, 0xF01FF, 0x10 /* 独立进程 */, 2 /* 自动启动 */, 1, path, null, IntPtr.Zero, null, null, null), "登记服务");
            else if (!ChangeServiceConfigW(svc, 0x10, 2, 1, path, null, IntPtr.Zero, null, "LocalSystem", null, display)) { int e = Marshal.GetLastPInvokeError(); CloseServiceHandle(svc); throw new Win32Exception(e, "更新服务时出错：" + e); }
            try
            {
                var d = Marshal.StringToHGlobalUni(description);
                try { var info = new DESCRIPTION { Text = d }; ChangeServiceConfig2W(svc, 1, ref info); } finally { Marshal.FreeHGlobal(d); }
                // 被强行结束后自动重启：1 秒、1 秒、以后每次 5 秒。一小时没再出事就重新数
                var acts = new[] { 1, 1000, 1, 1000, 1, 5000 };
                var pin = GCHandle.Alloc(acts, GCHandleType.Pinned);
                try
                {
                    var f = new FAILURE { ResetSeconds = 3600, Count = 3, Actions = pin.AddrOfPinnedObject() };
                    if (!ChangeServiceConfig2W(svc, 2, ref f)) throw new Win32Exception(Marshal.GetLastPInvokeError(), "设置自动重启时出错");
                }
                finally { pin.Free(); }
                var flag = new FLAG { On = 1 };
                ChangeServiceConfig2W(svc, 4, ref flag); // 自己报错退出时也重启；设不上也不要紧
            }
            finally { CloseServiceHandle(svc); }
        }
        finally { CloseServiceHandle(scm); }
    }

    public static void Delete(string name)
    {
        var scm = Check(OpenSCManagerW(null, null, 0xF003F), "打开服务管理");
        try
        {
            var svc = OpenServiceW(scm, name, 0x10000);
            if (svc == IntPtr.Zero) return;
            bool ok = DeleteService(svc); int e = Marshal.GetLastPInvokeError();
            CloseServiceHandle(svc);
            if (!ok && e != 1072 /* 已经标记要删 */) throw new Win32Exception(e, "取消登记时出错：" + e);
        }
        finally { CloseServiceHandle(scm); }
    }

    private static IntPtr Check(IntPtr h, string what) => h != IntPtr.Zero ? h : throw new Win32Exception(Marshal.GetLastPInvokeError(), $"{what}时出错（{Marshal.GetLastPInvokeError()}）");

    [StructLayout(LayoutKind.Sequential)] private struct DESCRIPTION { public IntPtr Text; }
    [StructLayout(LayoutKind.Sequential)] private struct FAILURE { public int ResetSeconds; public IntPtr RebootMsg, Command; public int Count; public IntPtr Actions; }
    [StructLayout(LayoutKind.Sequential)] private struct FLAG { public int On; }
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)] private static extern IntPtr OpenSCManagerW(string? m, string? d, uint a);
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)] private static extern IntPtr OpenServiceW(IntPtr scm, string n, uint a);
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)] private static extern IntPtr CreateServiceW(IntPtr scm, string n, string d, uint access, uint type, uint start, uint err, string path, string? group, IntPtr tag, string? deps, string? user, string? pwd);
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)] private static extern bool ChangeServiceConfigW(IntPtr s, uint type, uint start, uint err, string path, string? group, IntPtr tag, string? deps, string? user, string? pwd, string? display);
    [DllImport("advapi32.dll", SetLastError = true)] private static extern bool ChangeServiceConfig2W(IntPtr s, int level, ref DESCRIPTION i);
    [DllImport("advapi32.dll", SetLastError = true)] private static extern bool ChangeServiceConfig2W(IntPtr s, int level, ref FAILURE i);
    [DllImport("advapi32.dll", SetLastError = true)] private static extern bool ChangeServiceConfig2W(IntPtr s, int level, ref FLAG i);
    [DllImport("advapi32.dll", SetLastError = true)] private static extern bool DeleteService(IntPtr s);
    [DllImport("advapi32.dll")] private static extern bool CloseServiceHandle(IntPtr h);
}
