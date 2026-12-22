using System.Diagnostics;
using Vault.App;
using Vault.Win;

namespace Vault.Setup;

internal static class Program
{
    [STAThread]
    private static int Main(string[] a)
    {
        int code = Go(a);
        if (Worker.CleanWhenLeaving) Worker.RemoveInstallDirLater();
        return code;
    }

    private static int Go(string[] a)
    {
        ApplicationConfiguration.Initialize();
        bool quiet = a.Contains("/quiet"), test = a.Contains("/test-machine"), un = a.Contains("/uninstall");
        if (quiet)
        {
            var log = Path.Combine(Path.GetTempPath(), "FolderVault-安装记录.txt");
            void Say(string s) => File.AppendAllText(log, $"{DateTime.Now:HH:mm:ss} {s}\r\n");
            try { if (un) Worker.DoUninstall(Say); else Worker.DoInstall(null, test, Say); return 0; }
            catch (Exception e) { Say("失败：" + e); return 1; }
        }
        Application.Run(new Wizard(un, test));
        return 0;
    }
}

internal sealed class Wizard : Form
{
    private readonly FlowLayoutPanel _p = new() { Dock = DockStyle.Fill, FlowDirection = FlowDirection.TopDown, WrapContents = false, Padding = new Padding(32, 26, 32, 20), AutoScroll = true };
    private readonly bool _test;
    private int Wrap => LogicalToDeviceUnits(520);

    public Wizard(bool uninstall, bool test)
    {
        _test = test;
        Text = uninstall ? "卸载文件夹保险柜" : "安装文件夹保险柜"; Icon = Ui.AppIcon; Font = Ui.F(10); BackColor = Ui.Paper; AutoScaleMode = AutoScaleMode.Dpi; AutoScaleDimensions = new SizeF(96, 96);
        FormBorderStyle = FormBorderStyle.FixedDialog; MaximizeBox = false; StartPosition = FormStartPosition.CenterScreen; ClientSize = new Size(600, 470);
        Controls.Add(_p);
        if (uninstall) AskUninstall(); else Check();
    }

    private void Page(string title, params Control[] c)
    {
        _p.SuspendLayout(); _p.Controls.Clear();
        _p.Controls.Add(Ui.Lbl(title, 16, true));
        _p.Controls.AddRange(c);
        _p.ResumeLayout();
    }
    private Label L(string t, Color? c = null, bool b = false) => Ui.Lbl(t, 10.5f, b, c, Wrap);
    private static FlowLayoutPanel Row(params Control[] c) { var f = new FlowLayoutPanel { AutoSize = true, AutoSizeMode = AutoSizeMode.GrowAndShrink, WrapContents = false, Margin = new Padding(0, 14, 0, 0) }; f.Controls.AddRange(c); return f; }

    private void Check()
    {
        if (Worker.WinFspProblem() is { } bad)
        {
            Page("先装 WinFsp", L(bad), L($"1. 点下面的按钮，打开它的官方下载页。\n2. 找到版本号是 {Install.MinWinFsp} 或更大的，下载名字以 .msi 结尾的那个文件。\n3. 双击它，一路点“Next”和“Install”装完。\n4. 回到这里，点“装好了，再检查一遍”。"),
                L("只从官方页面下载，别用别处找来的。", Ui.Red),
                Row(Ui.Btn("打开官方下载页", () => Process.Start(new ProcessStartInfo(Install.WinFspPage) { UseShellExecute = true }), main: true), Ui.Btn("装好了，再检查一遍", Check)));
            return;
        }
        bool again = Worker.AlreadyInstalled;
        var v = Install.FindWinFsp()!.Value.Version;
        var drives = DriveInfo.GetDrives().Where(d => d.DriveType == DriveType.Fixed && d.IsReady && d.DriveFormat == "NTFS").ToList();
        var pick = new ComboBox { DropDownStyle = ComboBoxStyle.DropDownList, Width = 320, Font = Ui.F(10) };
        foreach (var d in drives) pick.Items.Add($"{d.Name[..2]} 盘，还剩 {Ui.Size(d.AvailableFreeSpace)}");
        if (pick.Items.Count > 0) pick.SelectedIndex = Math.Max(0, drives.FindIndex(d => Install.DefaultData.StartsWith(d.Name, StringComparison.OrdinalIgnoreCase)));
        var list = new List<Control> { L($"WinFsp {v} 已经装好，可以继续。", Ui.Green) };
        if (_test) list.Add(L("这是自动测试模式，只能用在虚拟机里，不能放真文件。", Ui.Red, true));
        if (again) list.Add(L("这台电脑上已经装过了。继续会换成这一版，里面的文件和密钥都不变。"));
        else { list.Add(L("锁好的文件放在哪个盘？剩余空间大一点的好。装好以后就不能改了。")); list.Add(pick); }
        list.Add(L("提醒：这一版还没在真电脑上长期用过。先放不重要的文件试一周，再放真的。", Ui.Amber));
        list.Add(Row(Ui.Btn(again ? "更新" : "安装", () => Run(again || pick.SelectedIndex < 0 ? null : DataOn(drives[pick.SelectedIndex])), main: true), Ui.Btn("取消", Close)));
        Page(again ? "更新文件夹保险柜" : "安装文件夹保险柜", [.. list]);
    }
    private static string DataOn(DriveInfo d) => Install.DefaultData.StartsWith(d.Name, StringComparison.OrdinalIgnoreCase) ? Install.DefaultData : Path.Combine(d.Name, "FolderVaultData");

    private async void Run(string? data)
    {
        var steps = L("");
        Page("正在安装……", steps);
        ControlBox = false;
        void Say(string s) => BeginInvoke(() => steps.Text += "• " + s + "\n");
        try
        {
            await Task.Run(() => Worker.DoInstall(data, _test, Say));
            Page("装好了", L("管家已经在后台工作，以后开机会自动启动。"), L("下一步：打开小窗口，按提示设一把密钥。请先准备好纸和笔。"),
                Row(Ui.Btn("打开小窗口", () => { Worker.OpenApp(); Close(); }, main: true), Ui.Btn("以后再说", Close)));
        }
        catch (Exception e) { Page("没装成", L(e.Message, Ui.Red), L("可以重启电脑后再试一次。还是不行，就把这个窗口拍下来发给帮你做它的人。"), Row(Ui.Btn("再试一次", Check, main: true), Ui.Btn("关闭", Close))); }
        ControlBox = true;
    }

    private void AskUninstall()
    {
        var ok = new CheckBox { Text = "我已经把要的文件都取出来，并且确认能打开", AutoSize = true, Font = Ui.F(10.5f), Margin = new Padding(0, 8, 0, 0) };
        var go = Ui.Btn("卸载", DoIt, danger: true); go.Enabled = false; ok.CheckedChanged += (_, _) => go.Enabled = ok.Checked;
        Page("卸载之前", L("请先打开小窗口，用密钥把文件都取出来。"), L("如果柜子里还有文件，卸载不会删它们：它们继续锁在金库里，以后重装、或者用“钥匙工具”加密钥，都能取出来。"),
            L("柜子是空的，就连金库文件夹一起清掉。"), L("WinFsp 不会被一起卸掉，不想要它可以自己去“已安装的应用”里卸。", Ui.Soft), ok, Row(go, Ui.Btn("先不卸", Close)));
    }

    private async void DoIt()
    {
        var steps = L(""); Page("正在卸载……", steps); ControlBox = false;
        void Say(string s) => BeginInvoke(() => steps.Text += "• " + s + "\n");
        try
        {
            var data = Install.DataDir();
            bool clean = await Task.Run(() => Worker.DoUninstall(Say));
            Page("卸载好了", L(clean ? "程序和空的金库都清掉了。" : $"程序卸掉了。金库里还有文件，原样锁在：\n{data}\n\n以后想取，重新安装，或者用“钥匙工具”加密钥就行。"), Row(Ui.Btn("关闭", Close, main: true)));
        }
        catch (Exception e) { Page("卸载时出错", L(e.Message, Ui.Red), Row(Ui.Btn("关闭", Close))); }
        ControlBox = true;
    }
}
