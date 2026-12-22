using System.Text.Json.Nodes;
using Vault.Core;
using Vault.Win;

namespace Vault.App;

internal sealed class SettingsPage : TabPage
{
    private readonly MainForm _m;
    private readonly NumericUpDown _seal = Num(10, 3600), _grant = Num(1, 60), _days = Num(1, 365);
    private readonly ComboBox _drive = new() { DropDownStyle = ComboBoxStyle.DropDownList, Width = 70, Font = Ui.F(10) };
    private readonly ListBox _extra = new() { Width = 560, Height = 66, Font = Ui.F(9.5f), BorderStyle = BorderStyle.FixedSingle };
    private readonly CheckBox _hide = new() { Text = "发到 Telegram 时隐藏文件名", AutoSize = true, Font = Ui.F(10) };
    private readonly Label _tg = Ui.Lbl("", 10, false, Ui.Soft), _about = Ui.Lbl("", 9.5f, false, Ui.Soft);
    private readonly Button _pair, _off;

    private static NumericUpDown Num(int a, int b) => new() { Minimum = a, Maximum = b, Width = 80, Font = Ui.F(10) };

    public SettingsPage(MainForm m) : base("设置")
    {
        _m = m; BackColor = Ui.Paper;
        for (char c = 'D'; c <= 'Z'; c++) _drive.Items.Add(c.ToString());
        _pair = Ui.Btn("接上 Telegram……", m.PairTelegram);
        _off = Ui.Btn("关掉", () => m.Try(() => { using var c = Ops.Open(); using var u = Ops.Unlock(m, c, "settings", [], "关掉 Telegram 日志副本", ""); if (u != null) c.Call("telegram.off"); LoadNow(); }));
        var p = new FlowLayoutPanel { Dock = DockStyle.Fill, FlowDirection = FlowDirection.TopDown, WrapContents = false, AutoScroll = true, Padding = new Padding(22, 16, 22, 16) };
        p.Controls.AddRange([
            Ui.Lbl("时间", 12, true),
            Row("浏览器下载完，过", _seal, "秒自动上锁"), Row("上传授权，过", _grant, "分钟自动收回"), Row("删掉的文件，在回收站留", _days, "天"),
            Gap(), Ui.Lbl("盘符和浏览器", 12, true),
            Row("保险柜用", _drive, "盘（换了以后，浏览器的下载位置也要跟着改）"),
            Ui.Lbl("火狐和谷歌浏览器装在普通位置时会自动认出来。装在别处的，在这里加上：", 10, false, null, 760),
            _extra, Row("", Ui.Btn("加一个……", AddBrowser), Ui.Btn("去掉选中的", () => { if (_extra.SelectedItem != null) _extra.Items.Remove(_extra.SelectedItem); })),
            Gap(), Ui.Lbl("Telegram 日志副本（可以不设）", 12, true), _tg, _hide, Row("", _pair, _off),
            Gap(), Row("", Ui.Btn("保存设置（要密钥）", Save, main: true), Ui.Btn("还原", LoadNow)),
            Gap(), Ui.Lbl("想退出不用了？先在“文件”里按 Ctrl+A 全选，点“取出”把文件都拿出来，确认能打开，再去 Windows 的“已安装的应用”里卸载。", 9.5f, false, Ui.Soft, 760),
            _about,
        ]);
        Controls.Add(p);
    }

    private static Control Gap() => new Panel { Height = 12, Width = 1, Margin = new Padding(0) };
    private static FlowLayoutPanel Row(string a, params object[] rest)
    {
        var f = new FlowLayoutPanel { AutoSize = true, AutoSizeMode = AutoSizeMode.GrowAndShrink, WrapContents = false, Margin = new Padding(0, 0, 0, 8) };
        if (a.Length > 0) { var l = Ui.Lbl(a); l.Margin = new Padding(0, 5, 6, 0); f.Controls.Add(l); }
        foreach (var x in rest) { if (x is string s) { var l = Ui.Lbl(s); l.Margin = new Padding(6, 5, 0, 0); f.Controls.Add(l); } else f.Controls.Add((Control)x); }
        return f;
    }

    public void LoadNow()
    {
        try
        {
            var s = _m.Client.Call("settings.get");
            _seal.Value = Math.Clamp(s["sealDelay"]!.GetValue<int>(), (int)_seal.Minimum, (int)_seal.Maximum); _grant.Value = s["grantMinutes"]!.GetValue<int>(); _days.Value = s["trashDays"]!.GetValue<int>();
            _drive.SelectedItem = s["drive"]!.GetValue<string>(); _hide.Checked = s["hideNames"]!.GetValue<bool>();
            _extra.Items.Clear(); foreach (var x in s["extra"]!.AsArray()) _extra.Items.Add(x!.GetValue<string>());
            var name = s["tgName"]?.GetValue<string>();
            _tg.Text = name == null ? "没有设置。不设也完全不影响使用，也不会联网。" : $"已接上，发给“{name}”。";
            _pair.Text = name == null ? "接上 Telegram……" : "换一个机器人……"; _off.Visible = name != null;
            var st = _m.Status;
            _about.Text = $"保险柜 {st?["version"]}    WinFsp {st?["winfsp"]}    投信口指纹 {st?["fingerprint"]}";
        }
        catch (Exception e) when (e is VaultException or IOException) { }
    }

    private void AddBrowser()
    {
        using var d = new OpenFileDialog { Title = "找到 firefox.exe 或 chrome.exe", Filter = "浏览器|firefox.exe;chrome.exe" };
        if (d.ShowDialog(_m) != DialogResult.OK) return;
        if (TrustedPrograms.KindByName(d.FileName) == CallerKind.Other) { MessageBox.Show(_m, "只能加 firefox.exe 或 chrome.exe。", "文件夹保险柜"); return; }
        var kind = TrustedPrograms.KindByName(d.FileName);
        if (new SignatureProbe().VerifiedPublisher(d.FileName) != TrustedPrograms.Publisher(kind)) { MessageBox.Show(_m, "这个程序没有官方的数字签名，可能是假的，不能加。", "文件夹保险柜", MessageBoxButtons.OK, MessageBoxIcon.Warning); return; }
        if (!_extra.Items.Contains(d.FileName)) _extra.Items.Add(d.FileName);
    }

    private void Save() => _m.Try(() =>
    {
        using var c = Ops.Open();
        using var u = Ops.Unlock(_m, c, "settings", [], "保存设置", "");
        if (u == null) return;
        c.Call("settings.set", new()
        {
            ["sealDelay"] = (int)_seal.Value, ["grantMinutes"] = (int)_grant.Value, ["trashDays"] = (int)_days.Value, ["drive"] = (string)_drive.SelectedItem!, ["hideNames"] = _hide.Checked,
            ["extra"] = new JsonArray(_extra.Items.Cast<string>().Select(x => (JsonNode)x!).ToArray()),
        });
        MessageBox.Show(_m, "设置保存好了。", "文件夹保险柜");
        LoadNow();
    });
}
