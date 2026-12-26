using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using Vault.Core;

namespace Vault.App;

/// <summary>
/// 自己检查“去干净桌面、再回来”好不好用。只用当场编的假密钥，不连管家，也碰不到任何文件。
/// 用法：FolderVault.exe --desk-check 结果文件 [cancel ok paste idle new …]
/// 另开一个自己在旁边看着：屏幕上现在是哪张桌面，原来的窗口是不是真的又看得见了。
/// </summary>
internal static class DeskCheck
{
    private const string Title = "文件夹保险柜 桌面检查";

    public static bool Run(string[] a)
    {
        if (a.Length >= 3 && a[0] == "--desk-watch") { Watch(a[1], int.Parse(a[2])); return true; }
        if (a.Length < 2 || a[0] != "--desk-check") return false;
        var report = a[1]; File.WriteAllText(report, "");
        void Say(string s) { File.AppendAllText(report, s + "\r\n", new UTF8Encoding(false)); SecureDesk.Note("检查：" + s); }
        using var watcher = Process.Start(new ProcessStartInfo(Environment.ProcessPath!, ["--desk-watch", report + ".watch", Environment.ProcessId.ToString()]) { UseShellExecute = false });
        var main = new Form { Text = Title, Size = new Size(700, 420), StartPosition = FormStartPosition.CenterScreen, TopMost = true, BackColor = Color.FromArgb(0, 200, 83) };
        main.Controls.Add(Ui.Lbl("正在检查桌面切换，请先别动鼠标键盘", 16, true));
        int bad = 0;
        main.Shown += async (_, _) =>
        {
            await Task.Delay(1500);
            Say($"开始前：原来的窗口{(Seen(main) ? "看得见" : "看不见")}　{Thumb()}");
            foreach (var how in a.Length > 2 ? a[2..] : ["cancel", "ok", "paste", "idle", "new"])
            {
                Say($"{how}：开始，屏幕上是「{SecureDesk.Current()}」");
                var w = Stopwatch.StartNew(); string got = "";
                try { got = Round(main, how); } catch (Exception e) { got = "出错 " + e.GetType().Name + "：" + e.Message; }
                Say($"{how}：回到程序，用了 {w.Elapsed.TotalSeconds:0.0} 秒，{got}");
                await Task.Delay(2500);
                var d = SecureDesk.Current(); bool seen = Seen(main);
                if (d != "Default" || !seen || !got.StartsWith("好")) bad++;
                Say($"{how}：{(d == "Default" ? "对" : "不对")}，屏幕上是「{d}」；{(seen ? "对" : "不对")}，原来的窗口{(seen ? "看得见" : "看不见")}　{Thumb()}");
            }
            SecureDesk.ForgetStuck(); Say($"检查完，不对 {bad} 项");
            main.Close();
        };
        Application.Run(main);
        Environment.ExitCode = bad;
        return true;
    }

    private static string Round(Form main, string how)
    {
        if (how == "fetch") return Fetch(main);
        var key = KeyCodec.NewKey(); using var id = KeyCodec.ToIdentity(key);
        var q = new AuthQuestion(AgeBox.SealBytes(RandomNumberGenerator.GetBytes(32), id.Recipient.ToString()), []);
        var hex = new string(KeyCodec.ToHex(key)); bool right = false; DeskForm? shown = null;
        Form Make()
        {
            DeskForm f = how == "new" ? new NewKeyForm((_, _) => { }) : new AskKeyForm("检查桌面", "这是假密钥，不会用到你的文件。", q, () => { });
            f.TestIdleLimit = how == "idle" ? 5 : null; shown = f;
            f.FormClosed += (_, _) => right = f is AskKeyForm { Result: not null };
            f.Shown += async (_, _) =>
            {
                await Task.Delay(2500);
                if (how == "ok") { foreach (var c in hex) { Type(c); await Task.Delay(15); } await Task.Delay(700); Press(f, "确定"); }
                else if (how == "paste") { Clipboard.SetText(hex); Press(f, "粘贴"); await Task.Delay(700); Press(f, "确定"); }
                else if (how == "cancel") Press(f, "取消");
                else if (how == "hang") { f.HandleDestroyed += (_, _) => Thread.Sleep(20_000); Press(f, "取消"); } // 装作窗口收拾到一半卡住
                else if (how == "freeze") Thread.Sleep(45_000); // 装作整个程序卡死，等小帮手来救
                else if (how == "crash") Process.GetCurrentProcess().Kill(); // 装作程序崩溃，等小帮手来救
                else if (how == "new") Press(f, "先不弄了");
            };
            return f;
        }
        if (!Ops.ShowSafely(main, Make, ask: false)) return "干净桌面打不开";
        if (how is "ok" or "paste" && !right) return "密钥没认出来";
        return how == "paste" ? Wiped(hex) : "好";
    }

    /// <summary>粘贴过密钥 10 秒后，剪贴板里应该没有它了。</summary>
    private static string Wiped(string hex)
    {
        for (int i = 0; i < 15; i++) { if (Clipboard.GetText() != hex) return i >= 1 ? $"好，剪贴板大约 {i} 秒后清掉了" : "剪贴板马上就没有了，没测准"; Thread.Sleep(1000); }
        return "剪贴板 15 秒了还贴得出密钥";
    }

    /// <summary>真的取一个文件出来：连管家、切桌面、粘贴测试密钥、确定、放到临时文件夹。只在测试模式的保险柜上做，用的是测试密钥。</summary>
    private static string Fetch(Form main)
    {
        SecureDesk.Note("检查：连管家"); using var c = Ops.Open(); SecureDesk.Note("检查：连上了");
        if (!c.Call("status")["testMode"]!.GetValue<bool>()) return "这个保险柜不是测试模式，不做";
        var file = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "FolderVaultTest", "测试密钥-不是真的.txt");
        var hex = File.ReadAllText(file).Trim(); var row = c.List(out _).First(x => x.State == "sealed" && x.Name == "诱饵.txt");
        SecureDesk.Note("检查：找到文件了"); var to = Directory.CreateTempSubdirectory("桌面检查-").FullName;
        DeskForm.TestDrive = async f => { await Task.Delay(1500); Clipboard.SetText(hex); Press(f, "粘贴"); await Task.Delay(700); Press(f, "确定"); };
        try
        {
            SecureDesk.ForgetStuck(); // 自检时没有人来点小窗口，前几轮的记号要自己擦，不然会停下来问人
            using var u = Ops.Unlock(main, c, "fetch", [row.Id], $"取出「{row.Name}」", "自动测试");
            if (u == null) return "没有拿到许可";
            var got = Ops.TakeOut(c, row, u.FileKeys[row.Id], to, _ => { }, default);
            long n = new FileInfo(got).Length; if (n != row.Size) return $"取出来的大小不对：{n}";
        }
        finally { DeskForm.TestDrive = null; Directory.Delete(to, true); }
        var w = Wiped(hex); return w.StartsWith("好") ? "好，文件取出来了；" + w[2..] : w;
    }

    private static void Press(Control root, string text)
    {
        foreach (Control c in root.Controls) { if (c is Button b && b.Text == text) { b.PerformClick(); return; } Press(c, text); }
    }

    private static void Type(char c)
    {
        ushort vk = (ushort)char.ToUpperInvariant(c);
        var i = new INPUT[2]; i[0].type = i[1].type = 1; i[0].vk = i[1].vk = vk; i[1].flags = 2;
        SendInput(2, i, Marshal.SizeOf<INPUT>());
    }
    [StructLayout(LayoutKind.Explicit, Size = 40)] private struct INPUT { [FieldOffset(0)] public uint type; [FieldOffset(8)] public ushort vk; [FieldOffset(10)] public ushort scan; [FieldOffset(12)] public uint flags; }
    [DllImport("user32.dll", SetLastError = true)] private static extern uint SendInput(uint n, INPUT[] i, int size);

    /// <summary>真的从屏幕上取一点颜色：绿色的窗口底看得见，才算桌面回来了。</summary>
    private static bool Seen(Form f)
    {
        try { var p = f.PointToScreen(new Point(f.ClientSize.Width / 2, f.ClientSize.Height - 30)); using var b = new Bitmap(1, 1); using (var g = Graphics.FromImage(b)) g.CopyFromScreen(p, Point.Empty, new Size(1, 1)); var c = b.GetPixel(0, 0); return c.G > 150 && c.R < 80; }
        catch (System.ComponentModel.Win32Exception) { return false; }
    }

    private static string Thumb()
    {
        try
        {
            var r = Screen.PrimaryScreen!.Bounds; using var b = new Bitmap(r.Width, r.Height); using (var g = Graphics.FromImage(b)) g.CopyFromScreen(r.Location, Point.Empty, r.Size);
            return $"四角和中间的颜色：{string.Join(" ", new[] { b.GetPixel(20, 20), b.GetPixel(r.Width - 20, 20), b.GetPixel(r.Width / 2, r.Height / 2), b.GetPixel(20, r.Height - 90) }.Select(c => $"#{c.R:X2}{c.G:X2}{c.B:X2}"))}";
        }
        catch (Exception e) { return "截不了屏：" + e.GetType().Name; }
    }

    /// <summary>旁观者：半秒看一次屏幕上是哪张桌面，变了就记。被看的程序没了就停。</summary>
    private static void Watch(string file, int pid)
    {
        string last = ""; using var p = Process.GetProcessById(pid);
        while (!p.HasExited) { var d = SecureDesk.Current(); if (d != last) File.AppendAllText(file, $"{DateTime.Now:HH:mm:ss.fff} {last = d}\r\n"); Thread.Sleep(200); }
    }
}
