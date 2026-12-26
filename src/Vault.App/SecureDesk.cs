using System.Diagnostics;
using System.Runtime.InteropServices;

namespace Vault.App;

/// <summary>
/// 单独的干净桌面：输密钥时整个屏幕切过去，别的程序的窗口、键盘钩子和截屏都不在这张桌面上。
/// 有管理员权限的软件仍然可能想办法跟过来，挡不住全部。
///
/// 过去容易，回来要紧：万一回不来，人就困在一张空桌面上。所以“回来”有三道保险：
/// 一、窗口一关，另一条线立刻切回，不等窗口收拾完（输入法等东西可能让收拾卡住）；
/// 二、切换前先请一个独立的小帮手进程在旁边盯着，窗口关了、程序卡死或崩溃，它都会把桌面切回来；
/// 三、每次都核对屏幕上真的是原来那张桌面，还要等你又点了小窗口，才算真的回来（系统说回来了、眼睛却看不见，也算没回来）。
///     没等到就留着记号，下次先问要不要改在普通桌面上输。
/// </summary>
internal static class SecureDesk
{
    private static readonly SemaphoreSlim One = new(1);
    private static readonly string Home = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "FolderVault");
    private static string AwayMark => Path.Combine(Home, "桌面还没回来.txt");

    /// <summary>上一次切过去以后，没有等到人回来接着用。</summary>
    public static bool LastTimeStuck => File.Exists(AwayMark);
    public static void ForgetStuck() { try { File.Delete(AwayMark); } catch (Exception e) when (e is IOException or UnauthorizedAccessException) { } }

    /// <summary>在干净桌面上显示一个窗口，等它关掉。make 会在新线程、新桌面上被叫到。</summary>
    /// <returns>false 表示干净桌面打不开，窗口根本没显示。</returns>
    public static bool Show(Func<Form> make)
    {
        One.Wait();
        try
        {
            var home = Current();
            var old = OpenInputDesktop(0, false, 0x0100 | 0x0001 /* 能切换、能看名字 */);
            if (old == IntPtr.Zero) { Note("打不开现在的桌面 " + Marshal.GetLastWin32Error()); return false; }
            var name = "FolderVault-" + Guid.NewGuid().ToString("N");
            var desk = CreateDesktopW(name, null, IntPtr.Zero, 0, 0x01FF, IntPtr.Zero);
            if (desk == IntPtr.Zero) { Note("建不出干净桌面 " + Marshal.GetLastWin32Error()); CloseDesktop(old); return false; }

            using var back = new EventWaitHandle(false, EventResetMode.ManualReset, @"Local\" + name + "-back");
            using var beat = new EventWaitHandle(false, EventResetMode.AutoReset, @"Local\" + name + "-beat");
            Note("桌面建好了，叫小帮手"); using var helper = StartHelper(name, home); Note("小帮手叫完了");
            bool shown = false; Exception? error = null;
            var t = new Thread(() =>
            {
                try
                {
                    if (!SetThreadDesktop(desk)) { Note("进不了干净桌面 " + Marshal.GetLastWin32Error()); return; } // 必须在建任何窗口之前
                    ImmDisableIME(0); // 密钥只有数字和字母，用不着输入法。有的输入法在单独的桌面上会卡住
                    using var f = make(); Note("窗口做好了");
                    f.FormClosed += (_, _) => { Note("窗口关了"); Set(back); };
                    // 忘了关、或者卡住：一段时间没动静就（输密钥 3 分钟，抄新密钥 30 分钟）自动退回原来的桌面，不把人困在这里
                    long since = Environment.TickCount64;
                    using var idle = new System.Windows.Forms.Timer { Interval = 1000 };
                    idle.Tick += (_, _) => { Set(beat); if (IsSet(back) || Math.Min(IdleSeconds(), (Environment.TickCount64 - since) / 1000.0) > (f is DeskForm d ? d.TestIdleLimit ?? d.IdleLimit : 180)) f.Close(); };
                    f.Shown += (_, _) =>
                    {
                        Note("窗口摆好了，要切过去"); MarkAway(); shown = SwitchDesktop(desk); Note($"过去：{shown}"); since = Environment.TickCount64;
                        if (!shown) { ForgetStuck(); f.Close(); } else { f.Activate(); idle.Start(); }
                    };
                    Application.Run(f);
                    Note("窗口收拾完了");
                }
                catch (Exception e) { error = e; Note("窗口出错：" + e.GetType().Name); }
                finally { Set(back); }
            }) { IsBackground = true, Name = "干净桌面" };
            t.SetApartmentState(ApartmentState.STA);
            t.Start();
            back.WaitOne();
            bool ok = !shown || BringBack(old, home, TimeSpan.FromSeconds(12));
            if (ok) Application.AddMessageFilter(new Touched());
            // 窗口还没收拾完就不等了，留给它自己慢慢收；桌面的把手也留着，等它收完再关
            if (t.Join(3000)) { CloseDesktop(desk); CloseDesktop(old); } else Note("窗口 3 秒还没收拾完，先不等它");
            if (error != null) throw new InvalidOperationException("输密钥的窗口出错：" + error.Message, error);
            return shown;
        }
        finally { One.Release(); }
    }

    /// <summary>你又在小窗口里点了一下或按了键，说明真的看得见桌面了，把记号擦掉。</summary>
    private sealed class Touched : IMessageFilter
    {
        public bool PreFilterMessage(ref Message m)
        {
            if (m.Msg is 0x0100 or 0x0104 or 0x0201 or 0x0204 or 0x00A1) { ForgetStuck(); Application.RemoveMessageFilter(this); }
            return false;
        }
    }

    private static bool IsSet(EventWaitHandle e) { try { return e.WaitOne(0); } catch (ObjectDisposedException) { return true; } }
    private static void Set(EventWaitHandle e) { try { e.Set(); } catch (ObjectDisposedException) { } }

    /// <summary>切回原来的桌面，直到亲眼核对到为止。</summary>
    private static bool BringBack(IntPtr old, string home, TimeSpan limit)
    {
        var w = Stopwatch.StartNew(); string last = "";
        for (int i = 1; ; i++)
        {
            // 切换这一下放在别的线上做，它自己卡住也不会拖住我们
            var once = new Thread(() => { bool k = SwitchDesktop(old); int e = Marshal.GetLastWin32Error(); if (i <= 3 || !k) Note($"切回第 {i} 次：{k} {e}"); }) { IsBackground = true, Name = "切回桌面" };
            once.Start(); if (!once.Join(1000)) Note($"切回第 {i} 次：1 秒没有回音");
            var now = Current(); if (now != last) Note($"屏幕上是「{last = now}」");
            if (now == home) { RedrawWindow(IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, 0x0001 | 0x0004 | 0x0080); return true; }
            if (w.Elapsed > limit) { Note("没能切回来"); return false; }
            Thread.Sleep(250);
        }
    }

    // ───────────── 独立的小帮手 ─────────────

    private static Process? StartHelper(string name, string home)
    {
        try
        {
            using var ready = new EventWaitHandle(false, EventResetMode.ManualReset, @"Local\" + name + "-ready");
            var p = Process.Start(new ProcessStartInfo(Environment.ProcessPath!, ["--desk-back", Environment.ProcessId.ToString(), name, home]) { UseShellExecute = false });
            if (!ready.WaitOne(8000)) Note("小帮手没有报到");
            return p;
        }
        catch (Exception e) when (e is System.ComponentModel.Win32Exception or InvalidOperationException) { Note("小帮手开不了：" + e.Message); return null; }
    }

    /// <summary>小帮手：守在原来的桌面上。主程序说“好了”、卡死 20 秒、或者没了，就把桌面切回来。它自己不显示任何东西，也不碰密钥。</summary>
    public static void HelperMain(string[] a)
    {
        if (a.Length < 4 || !int.TryParse(a[1], out int pid) || !a[2].StartsWith("FolderVault-") || a[3].StartsWith("FolderVault-")) return;
        string name = a[2], home = a[3];
        var old = OpenDesktopW(home, 0, false, 0x0100 | 0x0001);
        if (old == IntPtr.Zero) { Note("小帮手：打不开原来的桌面 " + Marshal.GetLastWin32Error()); return; }
        using var back = new EventWaitHandle(false, EventResetMode.ManualReset, @"Local\" + name + "-back");
        using var beat = new EventWaitHandle(false, EventResetMode.AutoReset, @"Local\" + name + "-beat");
        using var parent = Process.GetProcessById(pid);
        using (var ready = new EventWaitHandle(false, EventResetMode.ManualReset, @"Local\" + name + "-ready")) ready.Set();
        int silent = 0; string why; // 数次数，不看钟：电脑睡一觉醒来不算卡住
        while (true)
        {
            if (back.WaitOne(200)) { why = ""; Thread.Sleep(700); break; } // 先让主程序自己切
            if (parent.HasExited) { why = "主程序没了"; break; }
            if (beat.WaitOne(0) || Current() != name) silent = 0; // 屏幕不在干净桌面上（锁屏、Ctrl+Alt+Del）时不算卡住
            else if (++silent > 100) { why = "主程序 20 秒没动静"; back.Set(); break; }
        }
        if (why != "") Note("小帮手：" + why);
        // Ctrl+Alt+Del 的画面开着时切不了，而且它关掉后会退回到那张空桌面，所以要一直盯到真的回来
        var w = Stopwatch.StartNew(); int tries = 0;
        while (w.Elapsed < TimeSpan.FromMinutes(10))
        {
            var now = Current();
            if (now == home) { if (tries > 0) { Note($"小帮手：切回来了，试了 {tries} 次"); RedrawWindow(IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, 0x0001 | 0x0004 | 0x0080); } return; }
            bool k = SwitchDesktop(old); if (++tries <= 3) Note($"小帮手：屏幕上是「{now}」，去切：{k} {Marshal.GetLastWin32Error()}");
            Thread.Sleep(300);
        }
        Note("小帮手：10 分钟也没切回来");
    }

    // ───────────── 记录 ─────────────

    private static void MarkAway() { try { Directory.CreateDirectory(Home); File.WriteAllText(AwayMark, "正在输密钥的画面上。看到这个文件，说明输完以后还没有人再点过小窗口。"); } catch (Exception e) when (e is IOException or UnauthorizedAccessException) { } }

    /// <summary>记下每次“过去、回来”走到哪一步，出毛病时好查。只记步骤和时间，不记密钥，也不记文件名。</summary>
    internal static void Note(string what)
    {
        for (int i = 0; i < 5; i++)
            try
            {
                Directory.CreateDirectory(Home);
                var f = Path.Combine(Home, "桌面来回记录.txt"); if (File.Exists(f) && new FileInfo(f).Length > 300_000) File.Delete(f);
                File.AppendAllText(f, $"{DateTime.Now:MM-dd HH:mm:ss.fff}　{what}\r\n"); return;
            }
            catch (IOException) { Thread.Sleep(20); } // 小帮手也在写，等一下
            catch (UnauthorizedAccessException) { return; }
    }

    /// <summary>现在屏幕上是哪张桌面。平常是 Default；锁屏或 Ctrl+Alt+Del 时看不到名字。</summary>
    internal static string Current()
    {
        var h = OpenInputDesktop(0, false, 0x0001); if (h == IntPtr.Zero) return "看不到（" + Marshal.GetLastWin32Error() + "）";
        try { var b = new char[256]; return GetUserObjectInformationW(h, 2, b, 512, out int n) ? new string(b, 0, Math.Max(0, n / 2 - 1)) : "不知道"; } finally { CloseDesktop(h); }
    }

    private static double IdleSeconds()
    {
        var li = new LASTINPUTINFO { cbSize = 8 };
        return GetLastInputInfo(ref li) ? unchecked((uint)Environment.TickCount - li.dwTime) / 1000.0 : 0;
    }

    [StructLayout(LayoutKind.Sequential)] private struct LASTINPUTINFO { public uint cbSize, dwTime; }
    [DllImport("user32.dll")] private static extern bool GetLastInputInfo(ref LASTINPUTINFO p);
    [DllImport("user32.dll", CharSet = CharSet.Unicode, SetLastError = true)] private static extern IntPtr CreateDesktopW(string name, string? device, IntPtr devmode, uint flags, uint access, IntPtr sa);
    [DllImport("user32.dll", CharSet = CharSet.Unicode, SetLastError = true)] private static extern IntPtr OpenDesktopW(string name, uint flags, bool inherit, uint access);
    [DllImport("user32.dll", CharSet = CharSet.Unicode, SetLastError = true)] private static extern bool GetUserObjectInformationW(IntPtr h, int i, [Out] char[] b, int len, out int need);
    [DllImport("user32.dll", SetLastError = true)] private static extern IntPtr OpenInputDesktop(uint flags, bool inherit, uint access);
    [DllImport("user32.dll", SetLastError = true)] private static extern bool SetThreadDesktop(IntPtr h);
    [DllImport("user32.dll", SetLastError = true)] private static extern bool SwitchDesktop(IntPtr h);
    [DllImport("user32.dll", SetLastError = true)] private static extern bool CloseDesktop(IntPtr h);
    [DllImport("user32.dll")] private static extern bool RedrawWindow(IntPtr h, IntPtr rect, IntPtr rgn, uint flags);
    [DllImport("imm32.dll")] private static extern bool ImmDisableIME(uint thread);
}
