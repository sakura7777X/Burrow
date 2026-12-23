using System.Runtime.InteropServices;
using System.Runtime.InteropServices.ComTypes;

namespace Vault.Setup;

/// <summary>做快捷方式。用能写任何文字的接口：系统自带的脚本接口在日文、英文 Windows 上写不了中文文件名。</summary>
internal static class ShellLink
{
    public static void Save(string lnk, string target, string dir, string about)
    {
        var o = (IShellLinkW)new CShellLink();
        try { o.SetPath(target); o.SetWorkingDirectory(dir); o.SetDescription(about); ((IPersistFile)o).Save(lnk, true); }
        finally { Marshal.FinalReleaseComObject(o); }
    }

    [ComImport, Guid("00021401-0000-0000-C000-000000000046")] private class CShellLink;

    [ComImport, Guid("000214F9-0000-0000-C000-000000000046"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    private interface IShellLinkW // 顺序不能动，没用到的也要占位
    {
        void GetPath(IntPtr f, int n, IntPtr d, uint flags); void GetIDList(out IntPtr p); void SetIDList(IntPtr p);
        void GetDescription(IntPtr s, int n); void SetDescription([MarshalAs(UnmanagedType.LPWStr)] string s);
        void GetWorkingDirectory(IntPtr s, int n); void SetWorkingDirectory([MarshalAs(UnmanagedType.LPWStr)] string s);
        void GetArguments(IntPtr s, int n); void SetArguments([MarshalAs(UnmanagedType.LPWStr)] string s);
        void GetHotkey(out short k); void SetHotkey(short k); void GetShowCmd(out int c); void SetShowCmd(int c);
        void GetIconLocation(IntPtr s, int n, out int i); void SetIconLocation([MarshalAs(UnmanagedType.LPWStr)] string s, int i);
        void SetRelativePath([MarshalAs(UnmanagedType.LPWStr)] string s, uint r); void Resolve(IntPtr w, uint f); void SetPath([MarshalAs(UnmanagedType.LPWStr)] string s);
    }
}
