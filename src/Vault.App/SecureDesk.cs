using System.Runtime.InteropServices;

namespace Vault.App;

/// <summary>
/// 单独的干净桌面：输密钥时整个屏幕切过去，别的程序的窗口、键盘钩子和截屏都不在这张桌面上。
/// 有管理员权限的软件仍然可能想办法跟过来，挡不住全部。
/// </summary>
internal static class SecureDesk
{
    private static readonly SemaphoreSlim One = new(1);

    /// <summary>在干净桌面上显示一个窗口，等它关掉。make 会在新线程、新桌面上被叫到。</summary>
    /// <returns>false 表示干净桌面打不开，窗口根本没显示。</returns>
    public static bool Show(Func<Form> make)
    {
        One.Wait();
        IntPtr desk = IntPtr.Zero;
        try
        {
            var old = OpenInputDesktop(0, false, 0x0100 /* DESKTOP_SWITCHDESKTOP */);
            if (old == IntPtr.Zero) return false;
            desk = CreateDesktopW("FolderVault-" + Guid.NewGuid().ToString("N"), null, IntPtr.Zero, 0, 0x01FF, IntPtr.Zero);
            if (desk == IntPtr.Zero) { CloseDesktop(old); return false; }
            bool shown = false;
            Exception? error = null;
            var t = new Thread(() =>
            {
                try
                {
                    if (!SetThreadDesktop(desk)) return; // 必须在建任何窗口之前
                    using var f = make();
                    // 忘了关、或者卡住：一段时间没动静就（输密钥 3 分钟，抄新密钥 30 分钟）自动退回原来的桌面，不把人困在这里
                    using var idle = new System.Windows.Forms.Timer { Interval = 1000 };
                    idle.Tick += (_, _) => { if (IdleSeconds() > (f is DeskForm d ? d.IdleLimit : 180)) f.Close(); };
                    f.Shown += (_, _) => { shown = SwitchDesktop(desk); if (!shown) f.Close(); else { f.Activate(); idle.Start(); } };
                    Application.Run(f);
                }
                catch (Exception e) { error = e; }
                finally { SwitchDesktop(old); }
            }) { IsBackground = false, Name = "干净桌面" };
            t.SetApartmentState(ApartmentState.STA);
            t.Start();
            t.Join();
            SwitchDesktop(old);
            CloseDesktop(old);
            if (error != null) throw new InvalidOperationException("输密钥的窗口出错：" + error.Message, error);
            return shown;
        }
        finally
        {
            if (desk != IntPtr.Zero) CloseDesktop(desk);
            One.Release();
        }
    }

    private static double IdleSeconds()
    {
        var li = new LASTINPUTINFO { cbSize = 8 };
        return GetLastInputInfo(ref li) ? unchecked((uint)Environment.TickCount - li.dwTime) / 1000.0 : 0;
    }

    [StructLayout(LayoutKind.Sequential)] private struct LASTINPUTINFO { public uint cbSize, dwTime; }
    [DllImport("user32.dll")] private static extern bool GetLastInputInfo(ref LASTINPUTINFO p);
    [DllImport("user32.dll", CharSet = CharSet.Unicode, SetLastError = true)] private static extern IntPtr CreateDesktopW(string name, string? device, IntPtr devmode, uint flags, uint access, IntPtr sa);
    [DllImport("user32.dll", SetLastError = true)] private static extern IntPtr OpenInputDesktop(uint flags, bool inherit, uint access);
    [DllImport("user32.dll", SetLastError = true)] private static extern bool SetThreadDesktop(IntPtr h);
    [DllImport("user32.dll", SetLastError = true)] private static extern bool SwitchDesktop(IntPtr h);
    [DllImport("user32.dll", SetLastError = true)] private static extern bool CloseDesktop(IntPtr h);
}
