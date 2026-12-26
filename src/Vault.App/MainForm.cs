using System.Diagnostics;
using System.Text.Json.Nodes;
using Vault.Core;
using Vault.Win;

namespace Vault.App;

internal sealed class MainForm : Form
{
    private readonly Label _head = Ui.Lbl("正在找管家……", 13, true), _sub = Ui.Lbl("", 9.5f, false, Ui.Soft);
    private readonly Panel _top = new() { Dock = DockStyle.Top, BackColor = Ui.BluePale };
    private readonly Label _strip = new() { Dock = DockStyle.Top, AutoSize = false, Visible = false, BackColor = Ui.AmberPale, ForeColor = Ui.Amber, TextAlign = ContentAlignment.MiddleLeft, UseMnemonic = false };
    private readonly TabControl _tabs = new() { Dock = DockStyle.Fill, Visible = false };
    private readonly Panel _setup = new() { Dock = DockStyle.Fill, Visible = false, BackColor = Ui.Paper };
    private readonly ListView _files = NewList(("名字", 360), ("大小", 90), ("状态", 220), ("存入时间", 140)), _trash = NewList(("名字", 380), ("大小", 90), ("还能放回来", 180), ("删除时间", 140)), _log = NewList(("时间", 140), ("发生了什么", 660));
    private readonly TextBox _find = new() { PlaceholderText = "找文件名", BorderStyle = BorderStyle.FixedSingle };
    private readonly Label _empty = Ui.Lbl("把文件拖到这里，就能存进保险柜。\n用浏览器下载时，选 V 盘也行。", 12, false, Ui.Soft);
    private Button _take = null!, _grant = null!, _rename = null!, _delete = null!, _seal = null!, _restore = null!;
    private readonly Panel _busy = new() { Dock = DockStyle.Bottom, Visible = false, BackColor = Ui.BluePale };
    private readonly ProgressBar _bar = new() { Maximum = 1000 };
    private readonly Label _busyText = Ui.Lbl("");
    private readonly Button _busyStop;
    private readonly SettingsPage _settings;
    private readonly System.Windows.Forms.Timer _timer = new() { Interval = 1500 };

    private VaultClient? _c;
    private JsonObject? _status;
    private List<FileRow> _rows = [];
    private long _rev = -1, _logSeen = -1;
    private bool _polling, _working;
    private CancellationTokenSource? _cancel;

    public MainForm()
    {
        SuspendLayout();
        Text = "文件夹保险柜"; Icon = Ui.AppIcon; Font = Ui.F(10); BackColor = Ui.Ground; AutoScaleMode = AutoScaleMode.Dpi; AutoScaleDimensions = new SizeF(96, 96);
        ClientSize = new Size(900, 620); MinimumSize = new Size(720, 480); StartPosition = FormStartPosition.CenterScreen; AllowDrop = true;

        _top.Height = 74; _head.Location = new Point(18, 14); _sub.Location = new Point(20, 44); _top.Controls.Add(_head); _top.Controls.Add(_sub);
        _strip.Height = 32; _strip.Padding = new Padding(18, 0, 0, 0); _strip.Font = Ui.F(9.5f);
        _tabs.Padding = new Point(18, 7); _tabs.Font = Ui.F(10);
        _settings = new SettingsPage(this);
        _tabs.TabPages.Add(FilesPage()); _tabs.TabPages.Add(TrashPage()); _tabs.TabPages.Add(LogPage()); _tabs.TabPages.Add(_settings);
        _tabs.SelectedIndexChanged += (_, _) => { if (_tabs.SelectedIndex == 2) LoadLog(); if (_tabs.SelectedIndex == 3) _settings.LoadNow(); };

        _busy.Height = 46; _busyText.Location = new Point(18, 13); _bar.SetBounds(480, 14, 280, 18); _bar.Anchor = AnchorStyles.Top | AnchorStyles.Right;
        _busyStop = Ui.Btn("停下", () => _cancel?.Cancel()); _busyStop.Location = new Point(780, 6); _busyStop.Anchor = AnchorStyles.Top | AnchorStyles.Right;
        _bar.Left = 900 - 280 - 110; _busyStop.Left = 900 - 90;
        _busy.Width = 900;
        _busy.Controls.AddRange([_busyText, _bar, _busyStop]);

        var body = new Panel { Dock = DockStyle.Fill };
        body.Controls.Add(_tabs); body.Controls.Add(_setup);
        Controls.Add(body); Controls.Add(_strip); Controls.Add(_top); Controls.Add(_busy);
        _strip.VisibleChanged += (_, _) => PerformLayout();
        BuildSetup();
        ResumeLayout();

        DragEnter += (_, e) => e.Effect = CanDrop(e) ? DragDropEffects.Copy : DragDropEffects.None;
        DragDrop += (_, e) => { if (CanDrop(e) && e.Data!.GetData(DataFormats.FileDrop) is string[] p) BeginInvoke(() => Store(p)); };
        _timer.Tick += (_, _) => Poll();
        Shown += (_, _) => { Poll(); _timer.Start(); if (Ops.IsElevated()) Strip("你是用管理员身份打开的，从文件夹往这里拖文件会没反应。关掉后直接双击打开就好。"); };
        FormClosing += (_, e) => { if (_working && MessageBox.Show(this, "还有文件没弄完，真的要关吗？", Text, MessageBoxButtons.YesNo, MessageBoxIcon.Question) != DialogResult.Yes) e.Cancel = true; else { _cancel?.Cancel(); _c?.Dispose(); if (e.CloseReason == CloseReason.UserClosing) SecureDesk.ForgetStuck(); } };
    }

    private bool CanDrop(DragEventArgs e) => !_working && _tabs.Visible && e.Data?.GetDataPresent(DataFormats.FileDrop) == true;
    private void Strip(string? text) { _strip.Text = text; _strip.Visible = text != null; }

    // ───────────── 几个页面 ─────────────

    private static ListView NewList(params (string, int)[] cols)
    {
        var l = new BufferedList { Dock = DockStyle.Fill, View = View.Details, FullRowSelect = true, HideSelection = false, BorderStyle = BorderStyle.None, Font = Ui.F(10), ShowItemToolTips = true, SmallImageList = new ImageList { ImageSize = new Size(1, 28) } };
        foreach (var (t, w) in cols) l.Columns.Add(t, w);
        return l;
    }
    private sealed class BufferedList : ListView { public BufferedList() => DoubleBuffered = true; }

    private static FlowLayoutPanel Bar(params Control[] c)
    {
        var p = new FlowLayoutPanel { Dock = DockStyle.Top, AutoSize = true, AutoSizeMode = AutoSizeMode.GrowAndShrink, Padding = new Padding(12, 12, 12, 10), BackColor = Ui.Paper, WrapContents = true };
        p.Controls.AddRange(c);
        return p;
    }

    private TabPage FilesPage()
    {
        var page = new TabPage("文件") { BackColor = Ui.Paper };
        _take = Ui.Btn("取出", TakeOut); _grant = Ui.Btn("给浏览器上传", Grant); _rename = Ui.Btn("改名", Rename); _delete = Ui.Btn("删除", Delete, danger: true); _seal = Ui.Btn("马上上锁", SealNow);
        _find.Width = 150; _find.Margin = new Padding(8, 5, 0, 0); _find.TextChanged += (_, _) => FillFiles();
        page.Controls.Add(_empty); page.Controls.Add(_files);
        page.Controls.Add(Bar(Ui.Btn("存入文件", PickAndStore, main: true), _take, _grant, _rename, _delete, _seal, _find));
        _empty.TextAlign = ContentAlignment.MiddleCenter; _empty.BackColor = Ui.Paper; _empty.BringToFront();
        page.Layout += (_, _) => _empty.Location = new Point((page.Width - _empty.Width) / 2, page.Height / 2);
        _files.SelectedIndexChanged += (_, _) => Buttons();
        _files.DoubleClick += (_, _) => { if (_take.Enabled) TakeOut(); };
        _files.KeyDown += (_, e) => { if (e.Control && e.KeyCode == Keys.A) { foreach (ListViewItem i in _files.Items) i.Selected = true; e.SuppressKeyPress = true; } };
        var m = new ContextMenuStrip();
        m.Items.Add("全选", null, (_, _) => { foreach (ListViewItem i in _files.Items) i.Selected = true; });
        m.Items.Add("收回上传授权", null, (_, _) => Try(() => { foreach (var r in Picked(_files)) if (r.GrantBrowser != null) _c!.Call("revoke", new() { ["id"] = r.Id }); }));
        _files.ContextMenuStrip = m;
        Buttons();
        return page;
    }

    private TabPage TrashPage()
    {
        var page = new TabPage("回收站") { BackColor = Ui.Paper };
        _restore = Ui.Btn("放回去", () => Try(() => { foreach (var r in Picked(_trash)) _c!.Call("restore", new() { ["id"] = r.Id }); }));
        page.Controls.Add(_trash);
        page.Controls.Add(Bar(_restore, Ui.Lbl("删掉的文件先放在这里，到期自动彻底清掉。这里面也都是锁着的。", 9.5f, false, Ui.Soft)));
        _trash.SelectedIndexChanged += (_, _) => _restore.Enabled = _trash.SelectedItems.Count > 0;
        _restore.Enabled = false;
        return page;
    }

    private TabPage LogPage()
    {
        var page = new TabPage("日志") { BackColor = Ui.Paper };
        page.Controls.Add(_log);
        page.Controls.Add(Bar(Ui.Btn("检查日志有没有被改过", () => Try(() =>
        {
            var r = _c!.Call("log.verify");
            bool good = r["good"]!.GetValue<bool>();
            MessageBox.Show(this, r["message"]!.GetValue<string>(), good ? "日志完整" : "日志有问题", MessageBoxButtons.OK, good ? MessageBoxIcon.Information : MessageBoxIcon.Warning);
        })), Ui.Lbl("最新的在最上面，最多显示 500 条。", 9.5f, false, Ui.Soft)));
        return page;
    }

    private void BuildSetup()
    {
        var p = new FlowLayoutPanel { Dock = DockStyle.Fill, FlowDirection = FlowDirection.TopDown, WrapContents = false, Padding = new Padding(40, 34, 40, 20), AutoScroll = true };
        p.Controls.Add(Ui.Lbl("第一次使用，先配一把钥匙", 18, true));
        p.Controls.Add(Ui.Lbl("请先准备好纸和笔。接下来屏幕会切到一张单独的桌面：", 11));
        p.Controls.Add(Ui.Lbl("1. 屏幕上会出现 64 位密钥，你把它抄两份。\n2. 看着纸重新输一遍，确认没抄错。\n3. 保险柜用它打开一个测试文件，成功了才正式启用。", 11, false, null, 760));
        p.Controls.Add(Ui.Lbl("密钥丢了，里面的文件就永远打不开，谁也救不回来。", 11, true, Ui.Red, 760));
        var b = Ui.Btn("纸笔准备好了，开始", Setup, main: true); b.Margin = new Padding(0, 14, 0, 0);
        p.Controls.Add(b);
        _setup.Controls.Add(p);
    }

    // ───────────── 跟管家保持联系 ─────────────

    private async void Poll()
    {
        if (_polling || _working) return;
        _polling = true;
        try
        {
            var (st, rows, rev) = await Task.Run(() =>
            {
                _c ??= Ops.Open();
                var s = _c.Call("status");
                long r = s["rev"]!.GetValue<long>();
                List<FileRow>? l = null;
                if (r != _rev || _rows.Any(x => x.GrantBrowser != null || x.State is "waiting" or "sealing" or "partial")) l = _c.List(out r);
                return (s, l, r);
            });
            _status = st;
            ShowStatus();
            if (rows != null) { _rows = rows; _rev = rev; FillFiles(); FillTrash(); }
            if (_tabs.SelectedIndex == 2 && st["lastLog"]!.GetValue<long>() != _logSeen) LoadLog();
        }
        catch (Exception e) when (e is VaultException or IOException or ObjectDisposedException or InvalidOperationException)
        {
            _c?.Dispose(); _c = null; _rev = -1;
            _head.Text = e is VaultException ? e.Message : "和管家断开了，正在重新连"; _sub.Text = "管家没在工作时，V 盘会消失，文件都锁在金库里，不会丢。";
            Tint(false);
        }
        finally { _polling = false; }
    }

    private void Tint(bool good) { _top.BackColor = good ? Ui.GreenPale : Ui.RedPale; _head.ForeColor = good ? Ui.Green : Ui.Red; }

    private void ShowStatus()
    {
        var s = _status!;
        bool enabled = s["enabled"]!.GetValue<bool>(), mounted = s["mounted"]!.GetValue<bool>();
        _setup.Visible = !enabled; _tabs.Visible = enabled;
        if (s["testMode"]!.GetValue<bool>()) Strip("现在是自动测试模式，不能放真文件！测试完请卸载，再正常安装一遍。");
        if (!enabled) { _head.Text = "还没有设密钥"; _sub.Text = "设好之前，保险柜什么都不收。"; _top.BackColor = Ui.AmberPale; _head.ForeColor = Ui.Amber; return; }
        _head.Text = mounted ? $"保险柜正常，{s["drive"]} 盘开着" : "V 盘没有打开"; Tint(mounted);
        if (!mounted) _sub.Text = s["driveProblem"]?.GetValue<string>() ?? "正在打开……";
        else
        {
            var b = s["browsers"]!.AsArray().Select(x => x!.GetValue<string>() == "firefox" ? "火狐" : "谷歌浏览器").ToList();
            var tg = !s["tgConfigured"]!.GetValue<bool>() ? "" : s["tgOk"]!.GetValue<bool>() ? "    Telegram 副本：正常" : "    Telegram 副本：" + s["tgMessage"];
            _sub.Text = $"锁好 {s["sealed"]} 个文件    能存文件的浏览器：{(b.Count == 0 ? "没找到，请看“设置”" : string.Join("、", b))}{tg}";
        }
    }

    private void FillFiles()
    {
        var keep = Picked(_files).Select(r => r.Id).ToHashSet();
        var q = _find.Text.Trim();
        var show = _rows.Where(r => r.State != "trashed" && (q.Length == 0 || r.Name.Contains(q, StringComparison.CurrentCultureIgnoreCase))).ToList();
        _files.BeginUpdate();
        int top = _files.TopItem?.Index ?? 0;
        _files.Items.Clear();
        foreach (var r in show)
        {
            var (text, color) = r.Problem != null ? (r.Problem, Ui.Red) : r.GrantBrowser != null ? ($"{(r.GrantBrowser == "firefox" ? "火狐" : "谷歌")}可以上传，还剩 {r.GrantSecondsLeft / 60}:{r.GrantSecondsLeft % 60:00}", Ui.Blue)
                : r.State switch { "sealed" => ("已上锁", Ui.Green), "sealing" => ("正在上锁……", Ui.Amber), "waiting" => ("刚下好，等着上锁", Ui.Amber), _ => ("还没下完，没上锁", Ui.Amber) };
            var i = new ListViewItem([r.Name, Ui.Size(r.Size), text, (r.SealedUtc ?? r.CreatedUtc).ToLocalTime().ToString("yyyy-MM-dd HH:mm")]) { Tag = r, UseItemStyleForSubItems = false, Selected = keep.Contains(r.Id) };
            i.SubItems[1].ForeColor = i.SubItems[3].ForeColor = Ui.Soft; i.SubItems[2].ForeColor = color;
            _files.Items.Add(i);
        }
        if (top > 0 && top < _files.Items.Count) _files.TopItem = _files.Items[top];
        _files.EndUpdate();
        _empty.Visible = show.Count == 0 && q.Length == 0;
        Buttons();
    }

    private void FillTrash()
    {
        int days = _status?["trashDays"]?.GetValue<int>() ?? 30;
        _trash.BeginUpdate(); _trash.Items.Clear();
        foreach (var r in _rows.Where(r => r.State == "trashed").OrderByDescending(r => r.TrashedUtc))
        {
            int left = (int)Math.Ceiling((r.TrashedUtc!.Value.AddDays(days) - DateTime.UtcNow).TotalDays);
            _trash.Items.Add(new ListViewItem([r.Name, Ui.Size(r.Size), left > 0 ? $"还剩 {left} 天" : "马上清掉", r.TrashedUtc.Value.ToLocalTime().ToString("yyyy-MM-dd HH:mm")]) { Tag = r });
        }
        _trash.EndUpdate();
        _restore.Enabled = false;
    }

    private async void LoadLog()
    {
        if (_c == null) return;
        try
        {
            var r = await Task.Run(() => _c.Call("log", new() { ["max"] = 500 }));
            _log.BeginUpdate(); _log.Items.Clear();
            foreach (var l in r["lines"]!.AsArray())
            {
                bool? ok = l!["ok"]?.GetValue<bool>();
                _log.Items.Add(new ListViewItem([l["t"]!.GetValue<DateTimeOffset>().ToLocalTime().ToString("MM-dd HH:mm:ss"), l["text"]!.GetValue<string>()])
                { ForeColor = l["kind"]!.GetValue<string>() == "alarm" ? Ui.Red : ok == false ? Ui.Amber : Ui.Ink, ToolTipText = l["path"]?.GetValue<string>() ?? "" });
            }
            _log.EndUpdate();
            _logSeen = r["lines"]!.AsArray() is { Count: > 0 } a ? a[0]!["n"]!.GetValue<long>() : 0;
        }
        catch (Exception e) when (e is VaultException or IOException or ObjectDisposedException) { }
    }

    private static List<FileRow> Picked(ListView l) => l.SelectedItems.Cast<ListViewItem>().Select(i => (FileRow)i.Tag!).ToList();

    private void Buttons()
    {
        var p = Picked(_files);
        bool sealedAll = p.Count > 0 && p.All(r => r.State == "sealed" && r.Problem == null);
        _take.Enabled = sealedAll && !_working; _grant.Enabled = _rename.Enabled = sealedAll && p.Count == 1 && !_working;
        _delete.Enabled = p.Count > 0 && !_working;
        _seal.Visible = p.Any(r => r.State is "partial" or "waiting");
    }

    // ───────────── 办事 ─────────────

    public void Try(Action a)
    {
        try { a(); }
        catch (Exception e) when (e is VaultException or IOException or UnauthorizedAccessException or ObjectDisposedException or InvalidOperationException or OperationCanceledException or NullReferenceException)
        {
            if (e is not VaultException) { _c?.Dispose(); _c = null; }
            MessageBox.Show(this, _c == null && e is NullReferenceException ? "还没连上管家，请稍等" : Ops.Explain(e), Text, MessageBoxButtons.OK, MessageBoxIcon.Warning);
        }
        _rev = -1; Poll();
    }
    public VaultClient Client => _c ?? throw new VaultException("还没连上管家，请稍等");

    /// <summary>在后台干活，底下显示进度，可以停。</summary>
    private async Task Work(string title, Func<Action<string, double>, CancellationToken, string?> job)
    {
        _working = true; _cancel = new(); Buttons();
        _busyText.Text = title; _bar.Value = 0; _busy.Visible = true;
        long last = 0;
        void Report(string t, double f) { long now = Environment.TickCount64; if (now - last < 100 && f < 1) return; last = now; try { BeginInvoke(() => { _busyText.Text = t; _bar.Value = (int)(Math.Clamp(f, 0, 1) * 1000); }); } catch (InvalidOperationException) { } }
        string? done = null; Exception? bad = null;
        try { done = await Task.Run(() => job(Report, _cancel.Token)); } catch (Exception e) { bad = e; }
        _busy.Visible = false; _working = false; _cancel.Dispose(); _cancel = null; Buttons();
        if (bad is OperationCanceledException) { } else if (bad != null) MessageBox.Show(this, Ops.Explain(bad), Text, MessageBoxButtons.OK, MessageBoxIcon.Warning); else if (done != null) MessageBox.Show(this, done, Text, MessageBoxButtons.OK, MessageBoxIcon.Information);
        _rev = -1; Poll();
    }

    private void Setup()
    {
        Try(() =>
        {
            bool ok = false;
            Form Make() { var f = new NewKeyForm((r, open) => Client.Setup(r, open)); f.FormClosed += (_, _) => ok = f.Done; return f; }
            if (!Ops.ShowSafely(this, Make)) return;
            if (ok) MessageBox.Show(this, "密钥设好了，保险柜正式启用。\n\n先放几个不重要的文件试用一周，确认取得出来，再放真的。", Text, MessageBoxButtons.OK, MessageBoxIcon.Information);
        });
    }

    private void PickAndStore()
    {
        using var d = new OpenFileDialog { Multiselect = true, Title = "选要存进保险柜的文件", CheckFileExists = true };
        if (d.ShowDialog(this) == DialogResult.OK) Store(d.FileNames);
    }

    private async void Store(string[] paths)
    {
        var files = paths.Where(File.Exists).ToList(); int folders = paths.Count(Directory.Exists);
        if (files.Count == 0) { MessageBox.Show(this, "保险柜只收文件，不收文件夹。可以先把文件夹压缩成一个文件再存。", Text); return; }
        await Work("正在存入……", (rep, ct) =>
        {
            int n = 0; var bad = new List<string>();
            foreach (var f in files)
            {
                ct.ThrowIfCancellationRequested();
                var nm = Path.GetFileName(f); n++;
                try { Ops.StoreOne(f, (a, b) => rep($"正在存入 {n}/{files.Count}：{Short(nm)}", b == 0 ? 1 : a / (double)b), ct); }
                catch (Exception e) when (e is VaultException or IOException or UnauthorizedAccessException) { bad.Add($"{nm}：{Ops.Explain(e)}"); }
            }
            var ok = files.Count - bad.Count;
            return (ok > 0 ? $"存好了 {ok} 个文件，已经上锁。\n\n原来的位置还留着没上锁的那份。先试着取出来看看，确认没问题，再自己决定要不要删掉原件。" : "") + (bad.Count > 0 ? $"\n\n没存成的：\n{string.Join("\n", bad.Take(10))}" : "") + (folders > 0 ? "\n\n文件夹没有存，保险柜只收文件。" : "");
        });
    }
    private static string Short(string s) => s.Length <= 24 ? s : s[..12] + "……" + s[^9..];

    private async void TakeOut()
    {
        var rows = Picked(_files);
        using var d = new FolderBrowserDialog { Description = "取出来放到哪里？", UseDescriptionForTitle = true, ShowNewFolderButton = true };
        if (d.ShowDialog(this) != DialogResult.OK) return;
        var drive = _status?["drive"]?.GetValue<string>() ?? "V";
        if (d.SelectedPath.StartsWith(drive + ":", StringComparison.OrdinalIgnoreCase)) { MessageBox.Show(this, "不能取到保险柜自己里面，请选别的地方。", Text); return; }
        VaultClient? c = null; Unlocked? u = null;
        Try(() =>
        {
            c = Ops.Open();
            u = Ops.Unlock(this, c, "fetch", rows.Select(r => r.Id).ToList(), rows.Count == 1 ? $"取出「{rows[0].Name}」" : $"取出 {rows.Count} 个文件", "取出来的那份就不受保护了，用完记得删。");
        });
        if (c == null || u == null) { c?.Dispose(); return; }
        await Work("正在取出……", (rep, ct) =>
        {
            using (c) using (u)
            {
                int n = 0;
                foreach (var r in rows) { ct.ThrowIfCancellationRequested(); n++; Ops.TakeOut(c, r, u.FileKeys[r.Id], d.SelectedPath, a => rep($"正在取出 {n}/{rows.Count}：{Short(r.Name)}", r.Size == 0 ? 1 : a / (double)r.Size), ct); }
                return $"取出来了，放在：\n{d.SelectedPath}\n\n这一份没有上锁，用完记得删。";
            }
        });
    }

    private void Grant()
    {
        var r = Picked(_files).Single();
        var found = _status?["browsers"]?.AsArray().Select(x => x!.GetValue<string>()).ToList() ?? [];
        string? b = found.Count == 1 ? found[0] : Choose("用哪个浏览器上传？", ("火狐", "firefox"), ("谷歌浏览器", "chrome"));
        if (b == null) return;
        var bn = b == "firefox" ? "火狐" : "谷歌浏览器";
        Try(() =>
        {
            using var c = Ops.Open();
            using var u = Ops.Unlock(this, c, "grant", [r.Id], $"让{bn}读「{r.Name}」", "只限这一个文件，到时间自动收回。这段时间里，有管理员权限的坏软件也可能读到它。");
            if (u == null) return;
            c.Call("grant", new() { ["id"] = r.Id, ["browser"] = b, ["fileKey"] = Convert.ToBase64String(u.FileKeys[r.Id]) });
            var path = $"{_status?["drive"]}:\\{r.Name}";
            try { Clipboard.SetText(path); } catch (System.Runtime.InteropServices.ExternalException) { }
            MessageBox.Show(this, $"可以上传了。\n\n在{bn}里点“上传”，弹出选文件的窗口后，在“文件名”那里按 Ctrl+V 再回车就行。\n（文件位置已经帮你复制好了：{path}）", Text, MessageBoxButtons.OK, MessageBoxIcon.Information);
        });
    }

    private void Rename()
    {
        var r = Picked(_files).Single();
        var name = Ask("新名字", "把名字改成：", r.Name);
        if (name == null || name == r.Name) return;
        if (!Names.IsValid(name)) { MessageBox.Show(this, "这个名字不能用，请去掉 \\ / : * ? \" < > | 这些符号。", Text); return; }
        Try(() =>
        {
            using var c = Ops.Open();
            using var u = Ops.Unlock(this, c, "rename", [r.Id], $"把「{r.Name}」改名为「{name}」", "");
            if (u != null) c.Call("rename", new() { ["id"] = r.Id, ["name"] = name });
        });
    }

    private void Delete()
    {
        var rows = Picked(_files);
        var what = rows.Count == 1 ? $"「{rows[0].Name}」" : $"这 {rows.Count} 个文件";
        if (MessageBox.Show(this, $"要删除{what}吗？\n\n会先放进回收站留一段时间，到期才彻底清掉。", Text, MessageBoxButtons.OKCancel, MessageBoxIcon.Question) != DialogResult.OK) return;
        Try(() =>
        {
            using var c = Ops.Open();
            using var u = Ops.Unlock(this, c, "delete", rows.Select(r => r.Id).ToList(), $"删除{what}", "");
            if (u != null) c.Call("delete", new() { ["ids"] = new JsonArray(rows.Select(r => (JsonNode)r.Id!).ToArray()) });
        });
    }

    private async void SealNow()
    {
        var rows = Picked(_files).Where(r => r.State is "partial" or "waiting").ToList();
        if (rows.Any(r => r.State == "partial") && MessageBox.Show(this, "没下完的文件上锁后，就不能接着下载了。要继续吗？", Text, MessageBoxButtons.OKCancel, MessageBoxIcon.Question) != DialogResult.OK) return;
        await Work("正在上锁……", (rep, ct) => { using var c = Ops.Open(); int n = 0; foreach (var r in rows) { ct.ThrowIfCancellationRequested(); rep($"正在上锁：{Short(r.Name)}", n++ / (double)rows.Count); c.Call("seal", new() { ["id"] = r.Id }); } return null; });
    }

    // ───────────── 小对话框 ─────────────

    private Form Small(string title, int w)
    {
        return new Form { Text = title, Icon = Icon, Font = Font, FormBorderStyle = FormBorderStyle.FixedDialog, MinimizeBox = false, MaximizeBox = false, StartPosition = FormStartPosition.CenterParent, ShowInTaskbar = false, BackColor = Ui.Paper, AutoSize = true, AutoSizeMode = AutoSizeMode.GrowAndShrink, Padding = new Padding(20), MinimumSize = new Size(w, 0) };
    }
    private static FlowLayoutPanel Stack(params Control[] c) { var p = new FlowLayoutPanel { FlowDirection = FlowDirection.TopDown, WrapContents = false, AutoSize = true, AutoSizeMode = AutoSizeMode.GrowAndShrink, Dock = DockStyle.Fill }; p.Controls.AddRange(c); return p; }
    private static FlowLayoutPanel Line(params Control[] c) { var p = new FlowLayoutPanel { WrapContents = false, AutoSize = true, AutoSizeMode = AutoSizeMode.GrowAndShrink, Margin = new Padding(0, 10, 0, 0) }; p.Controls.AddRange(c); return p; }

    public string? Ask(string title, string label, string value)
    {
        using var f = Small(title, 460);
        var t = new TextBox { Text = value, Width = LogicalToDeviceUnits(400), Font = Ui.F(11) };
        string? r = null;
        var ok = Ui.Btn("确定", () => { r = t.Text.Trim(); f.Close(); }, main: true);
        var no = Ui.Btn("取消", f.Close);
        f.Controls.Add(Stack(Ui.Lbl(label, 10.5f), t, Line(ok, no)));
        f.AcceptButton = ok; f.CancelButton = no;
        f.Shown += (_, _) => { t.Focus(); int dot = Names.Ext(value).Length; t.Select(0, value.Length - dot); };
        f.ShowDialog(this);
        return string.IsNullOrEmpty(r) ? null : r;
    }

    private string? Choose(string title, params (string Text, string Value)[] opts)
    {
        using var f = Small("文件夹保险柜", 360);
        string? r = null;
        var b = opts.Select(o => (Control)Ui.Btn(o.Text, () => { r = o.Value; f.Close(); }, main: o == opts[0])).Append(Ui.Btn("取消", f.Close)).ToArray();
        f.Controls.Add(Stack(Ui.Lbl(title, 11), Line(b)));
        f.ShowDialog(this);
        return r;
    }

    /// <summary>接 Telegram：填令牌 → 给机器人发一个配对数字 → 认出是你。</summary>
    public void PairTelegram()
    {
        Try(() =>
        {
            using var c = Ops.Open();
            using (var u = Ops.Unlock(this, c, "settings", [], "接上 Telegram 日志副本", "")) if (u == null) return;
            using var f = Small("接上 Telegram", 560);
            int wrap = LogicalToDeviceUnits(520);
            var token = new TextBox { Width = wrap, Font = new Font("Consolas", 11), PlaceholderText = "粘贴机器人的令牌，像 123456789:ABC……" };
            var tip = Ui.Lbl("在 Telegram 里找 @BotFather，发 /newbot，照它说的起个名字，它会给你一串令牌。请给保险柜单独建一个新机器人。", 10, false, Ui.Soft, wrap);
            var msg = Ui.Lbl("", 11, true, Ui.Blue, wrap);
            var t = new System.Windows.Forms.Timer { Interval = 3000 };
            bool busy = false;
            Button next = null!;
            next = Ui.Btn("下一步", async () =>
            {
                if (busy) return; busy = true; next.Enabled = false; msg.ForeColor = Ui.Soft; msg.Text = "正在问 Telegram……";
                try
                {
                    var tk = token.Text;
                    var r = await Task.Run(() => c.Call("telegram.token", new() { ["token"] = tk }));
                    token.Clear(); token.Enabled = false; next.Visible = false;
                    msg.ForeColor = Ui.Blue; msg.Text = $"令牌没问题。现在打开 Telegram，找到机器人 @{r["bot"]}，点“开始”，再把这 6 个数字发给它：\n\n        {r["code"]}\n\n发完等几秒，这里会自动认出你。";
                    t.Start();
                }
                catch (Exception e) when (e is VaultException or IOException) { msg.ForeColor = Ui.Red; msg.Text = Ops.Explain(e); next.Enabled = true; next.Text = "再试一次"; if (e.Message.Contains("先输入密钥")) f.Close(); }
                finally { busy = false; }
            }, main: true);
            t.Tick += async (_, _) =>
            {
                if (busy) return; busy = true;
                try
                {
                    var r = await Task.Run(() => c.Call("telegram.pair"));
                    if (r["found"]!.GetValue<bool>()) { t.Stop(); MessageBox.Show(f, $"接上了，对方是“{r["name"]}”。以后日志会另发一份到 Telegram。", Text); f.Close(); }
                }
                catch (Exception e) when (e is VaultException or IOException) { msg.ForeColor = Ui.Red; msg.Text = Ops.Explain(e); t.Stop(); }
                finally { busy = false; }
            };
            f.Controls.Add(Stack(tip, token, msg, Line(next, Ui.Btn("取消", f.Close))));
            f.FormClosed += (_, _) => t.Dispose();
            f.ShowDialog(this);
        });
        _settings.LoadNow();
    }

    public JsonObject? Status => _status;
}
