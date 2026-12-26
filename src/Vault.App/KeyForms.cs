using System.Drawing.Drawing2D;
using System.Security.Cryptography;
using Vault.Core;

namespace Vault.App;

/// <summary>铺满整张干净桌面的底，中间一张卡片。</summary>
internal class DeskForm : Form
{
    protected readonly FlowLayoutPanel Card = new()
    {
        FlowDirection = FlowDirection.TopDown, WrapContents = false, AutoSize = true, AutoSizeMode = AutoSizeMode.GrowAndShrink, Padding = new Padding(32, 28, 32, 24), BackColor = Ui.Paper,
    };
    protected const int CardWidth = 640;

    protected DeskForm()
    {
        Text = "文件夹保险柜"; Icon = Ui.AppIcon; Font = Ui.F(10); AutoScaleMode = AutoScaleMode.Dpi; AutoScaleDimensions = new SizeF(96, 96);
        FormBorderStyle = FormBorderStyle.None; StartPosition = FormStartPosition.Manual; AutoScroll = true; BackColor = Color.FromArgb(24, 34, 52);
        KeyPreview = true; ImeMode = ImeMode.Disable; ShowInTaskbar = true;
        Controls.Add(Card);
        Load += (_, _) => Bounds = Screen.PrimaryScreen?.Bounds ?? new Rectangle(0, 0, 1024, 768); // 干净桌面上没有任务栏，直接铺满
        Layout += (_, _) => Card.Location = new Point(Math.Max(0, (ClientSize.Width - Card.Width) / 2), Math.Max(0, (ClientSize.Height - Card.Height) / 2));
        Card.SizeChanged += (_, _) => PerformLayout();
        Shown += (_, _) => { Ui.HideFromCapture(this); Activate(); TestDrive?.Invoke(this); };
        KeyDown += (_, e) => { if (e.KeyCode == Keys.Escape) { e.Handled = true; OnCancel(); } };
    }
    /// <summary>多少秒没动静就自动关掉、退回原来的桌面。</summary>
    public virtual int IdleLimit => 180;
    public int? TestIdleLimit; // 只有自检时用
    public static Action<DeskForm>? TestDrive; // 只有自检时用：代替人去按按钮
    protected virtual void OnCancel() => Close();
    protected int W => LogicalToDeviceUnits(CardWidth);

    protected FlowLayoutPanel Row(params Control[] c)
    {
        var p = new FlowLayoutPanel { AutoSize = true, AutoSizeMode = AutoSizeMode.GrowAndShrink, WrapContents = false, Margin = new Padding(0, 10, 0, 0), BackColor = Ui.Paper };
        p.Controls.AddRange(c);
        return p;
    }
}

/// <summary>“请输入密钥”。对了就只留下证明和选中文件的钥匙，主密钥当场清零。</summary>
internal sealed class AskKeyForm : DeskForm
{
    public Unlocked? Result { get; private set; }
    private readonly KeyBox _box = new();
    private readonly Label _count, _error;
    private readonly AuthQuestion _q;
    private readonly Action _wrong;

    public AskKeyForm(string what, string detail, AuthQuestion q, Action wrong)
    {
        _q = q; _wrong = wrong;
        SuspendLayout();
        Card.Controls.Add(Ui.Lbl("请输入密钥", 17, true));
        Card.Controls.Add(Ui.Lbl(what, 11, false, null, W));
        if (detail.Length > 0) Card.Controls.Add(Ui.Lbl(detail, 10, false, Ui.Soft, W));
        _box.Width = W; _box.Height = LogicalToDeviceUnits(76); _box.Margin = new Padding(0, 8, 0, 6);
        Card.Controls.Add(_box);
        _count = Ui.Lbl("已输入 0 / 64 位", 10, false, Ui.Soft);
        _error = Ui.Lbl("", 10, true, Ui.Red, W);
        Card.Controls.Add(_count); Card.Controls.Add(_error);
        Card.Controls.Add(Row(Ui.Btn("确定", Submit, main: true), Ui.Btn("粘贴", () => { _box.Focus(); _box.Paste(); }), Ui.Btn("取消", Close)));
        Card.Controls.Add(new Panel { Height = 10, Width = 1, Margin = new Padding(0) });
        Card.Controls.Add(Ui.Lbl("这是一张单独的桌面，别的窗口暂时看不到，输完会自动回去。3 分钟没动静也会自动回去。", 9, false, Ui.Soft, W));
        _box.TextChanged += (_, _) => { var (n, bad) = _box.CountDigits(); _count.Text = $"已输入 {n} / 64 位" + (bad ? "，里面有不该有的字（只能是 0-9 和 a-f）" : ""); _count.ForeColor = bad ? Ui.Red : n == 64 ? Ui.Green : Ui.Soft; _error.Text = ""; };
        _box.Pasted += ClipboardWiper.Schedule;
        _box.KeyDown += (_, e) => { if (e.KeyCode == Keys.Enter) { e.SuppressKeyPress = true; Submit(); } };
        Shown += (_, _) => _box.Focus();
        FormClosing += (_, _) => _box.Wipe();
        ResumeLayout();
    }

    private void Submit()
    {
        var key = _box.ReadKey();
        if (key == null) { _error.Text = "密钥应该正好是 64 位，只有数字和字母 a 到 f。空格不算。"; return; }
        try
        {
            Result = Unlocked.Try(key, _q.Challenge, _q.Headers);
            if (Result == null) { _error.Text = "密钥不对。请照着纸再核对一遍，常见的是 b 和 6、8 和 b、1 和 7 看错，或者漏了一位又多打一位。"; _wrong(); return; }
        }
        catch (Exception e) when (e is VaultException or Age.AgeException) { _error.Text = e.Message; return; }
        finally { CryptographicOperations.ZeroMemory(key); }
        Close();
    }
}

/// <summary>第一次：给你看新密钥 → 你抄下来 → 重新输一遍 → 真的用它打开一个测试文件，才算设好。</summary>
internal sealed class NewKeyForm : DeskForm
{
    public bool Done { get; private set; }
    public override int IdleLimit => 1800; // 用手抄两份要好几分钟，这期间不碰鼠标键盘是正常的
    private byte[] _key = KeyCodec.NewKey();
    private readonly string _recipient;
    private readonly Action<string, Func<byte[], byte[]?>> _enroll;
    private readonly KeyBox _box = new();
    private readonly Label _error = Ui.Lbl("", 10, true, Ui.Red, 600);

    public NewKeyForm(Action<string, Func<byte[], byte[]?>> enroll)
    {
        _enroll = enroll;
        using (var id = KeyCodec.ToIdentity(_key)) _recipient = id.Recipient.ToString();
        FormClosed += (_, _) => { CryptographicOperations.ZeroMemory(_key); _box.Wipe(); };
        _box.Pasted += ClipboardWiper.Schedule;
        _box.KeyDown += (_, e) => { if (e.KeyCode == Keys.Enter) { e.SuppressKeyPress = true; Verify(); } };
        ShowKey();
    }

    private void Fill(params Control[] c)
    {
        SuspendLayout();
        Card.SuspendLayout();
        Card.Controls.Clear();
        Card.Controls.AddRange(c);
        Card.ResumeLayout();
        ResumeLayout();
        PerformLayout();
    }

    private void ShowKey()
    {
        var paper = new KeyPaper(_key) { Size = new Size(W, LogicalToDeviceUnits(178)), Margin = new Padding(0, 6, 0, 10) };
        var tick = new CheckBox { Text = "我已经抄了两份，并且对着屏幕核对过一遍", AutoSize = true, Font = Ui.F(10.5f), Margin = new Padding(0, 6, 0, 0) };
        var next = Ui.Btn("下一步：重新输一遍", AskAgain, main: true);
        next.Enabled = false;
        tick.CheckedChanged += (_, _) => next.Enabled = tick.Checked;
        Fill(Ui.Lbl("这是你的密钥，现在就抄下来", 17, true),
            Ui.Lbl("它就像保险柜唯一的一把钥匙。电脑里不会留底，这个窗口关掉就再也看不到了。", 10.5f, false, null, W),
            Ui.Lbl("钥匙丢了，柜子里的文件就永远打不开，谁也救不回来。", 10.5f, true, Ui.Red, W),
            paper,
            Ui.Lbl("• 抄两份在纸上，分开放。再存一份在手机的密码管理器里。\n• 不要存在这台电脑上，也不要拍照发给别人。\n• 从左到右、从上到下，每行 4 组，每组 4 个。只会有 0-9 和 a-f。\n• 慢慢抄，不用赶。30 分钟没动静才会自动关掉，那样就要从头换一把新的。", 10, false, Ui.Soft, W),
            tick, Row(next, Ui.Btn("先不弄了", Close)));
    }

    private void AskAgain()
    {
        _box.Width = W; _box.Height = LogicalToDeviceUnits(76);
        _error.Text = "";
        var count = Ui.Lbl("已输入 0 / 64 位", 10, false, Ui.Soft);
        _box.TextChanged += (_, _) => { var (n, bad) = _box.CountDigits(); count.Text = $"已输入 {n} / 64 位" + (bad ? "，里面有不该有的字" : ""); count.ForeColor = bad ? Ui.Red : n == 64 ? Ui.Green : Ui.Soft; };
        Fill(Ui.Lbl("看着你抄的纸，把密钥输一遍", 17, true),
            Ui.Lbl("这一步是为了确认纸上抄的没有错。空格打不打都行，大小写都行。", 10.5f, false, null, W),
            _box, count, _error,
            Row(Ui.Btn("确定", Verify, main: true), Ui.Btn("回去再看一眼", () => { _box.Wipe(); ShowKey(); }), Ui.Btn("先不弄了", Close)));
        _box.Focus();
    }

    private void Verify()
    {
        var typed = _box.ReadKey();
        if (typed == null) { _error.Text = "应该正好是 64 位，只有数字和字母 a 到 f。请看看有没有漏掉或多出来的。"; return; }
        try
        {
            if (!CryptographicOperations.FixedTimeEquals(typed, _key)) { _error.Text = "和刚才的密钥不一样，纸上可能抄错了。点“回去再看一眼”核对。"; return; }
            // 真的走一遍：管家用投信口锁一个测试文件，这里用刚输入的密钥打开它
            using var id = KeyCodec.ToIdentity(typed);
            _enroll(_recipient, test => AgeBox.OpenBytes(test, id));
            Done = true;
            Close();
        }
        catch (Exception e) when (e is VaultException or IOException) { _error.Text = e.Message; }
        finally { CryptographicOperations.ZeroMemory(typed); }
    }

    protected override void OnCancel() { } // 按 Esc 不关，免得误碰

    /// <summary>直接画出密钥，不生成字符串。</summary>
    private sealed class KeyPaper : Control
    {
        private readonly byte[] _k;
        private readonly Font _f = new("Consolas", 21f, FontStyle.Bold);
        public KeyPaper(byte[] k) { _k = k; DoubleBuffered = true; BackColor = Ui.Paper; }
        protected override void OnPaint(PaintEventArgs e)
        {
            var g = e.Graphics;
            g.SmoothingMode = SmoothingMode.AntiAlias;
            using var pale = new SolidBrush(Ui.BluePale);
            g.FillRectangle(pale, ClientRectangle);
            var hex = KeyCodec.ToHex(_k);
            float cw = Width / 4f, rh = Height / 4f;
            for (int i = 0; i < 16; i++)
            {
                var r = Rectangle.Round(new RectangleF(i % 4 * cw, i / 4 * rh, cw, rh));
                TextRenderer.DrawText(g, hex.AsSpan(i * 4, 4), _f, r, Ui.Ink, TextFormatFlags.HorizontalCenter | TextFormatFlags.VerticalCenter | TextFormatFlags.NoPadding);
            }
            CryptographicOperations.ZeroMemory(System.Runtime.InteropServices.MemoryMarshal.AsBytes(hex.AsSpan()));
        }
        protected override void Dispose(bool d) { if (d) _f.Dispose(); base.Dispose(d); }
    }
}
