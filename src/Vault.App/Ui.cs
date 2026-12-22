using System.Runtime.InteropServices;

namespace Vault.App;

/// <summary>颜色、字体、按钮的统一样子。</summary>
internal static class Ui
{
    public static readonly Color Blue = Color.FromArgb(31, 95, 191), BluePale = Color.FromArgb(234, 241, 252), Ink = Color.FromArgb(32, 36, 44), Soft = Color.FromArgb(104, 112, 126),
        Line = Color.FromArgb(224, 228, 235), Paper = Color.White, Ground = Color.FromArgb(246, 248, 251), Red = Color.FromArgb(192, 40, 40), RedPale = Color.FromArgb(253, 236, 236),
        Green = Color.FromArgb(28, 125, 70), GreenPale = Color.FromArgb(232, 246, 238), Amber = Color.FromArgb(150, 92, 0), AmberPale = Color.FromArgb(255, 246, 225);
    public const string Face = "Microsoft YaHei UI";
    public static Font F(float size, bool bold = false) => new(Face, size, bold ? FontStyle.Bold : FontStyle.Regular);

    public static Button Btn(string text, Action click, bool main = false, bool danger = false)
    {
        var b = new Button
        {
            Text = text, AutoSize = true, AutoSizeMode = AutoSizeMode.GrowAndShrink, Padding = new Padding(12, 5, 12, 5), Margin = new Padding(0, 0, 8, 0),
            FlatStyle = FlatStyle.Flat, Font = F(10), UseVisualStyleBackColor = false, Cursor = Cursors.Hand,
            BackColor = main ? Blue : Paper, ForeColor = main ? Color.White : danger ? Red : Ink,
        };
        b.FlatAppearance.BorderColor = main ? Blue : Line;
        b.FlatAppearance.MouseOverBackColor = main ? Color.FromArgb(24, 80, 165) : BluePale;
        b.EnabledChanged += (_, _) => b.BackColor = b.Enabled ? main ? Blue : Paper : Ground;
        b.Click += (_, _) => click();
        return b;
    }

    public static Label Lbl(string text, float size = 10, bool bold = false, Color? color = null, int wrap = 0) => new()
    {
        Text = text, AutoSize = true, Font = F(size, bold), ForeColor = color ?? Ink, MaximumSize = new Size(wrap, 0), Margin = new Padding(0, 0, 0, 8), UseMnemonic = false,
    };

    public static string Size(long n) => n < 1024 ? $"{n} 字节" : n < 1024 * 1024 ? $"{n / 1024.0:0.#} KB" : n < 1024L * 1024 * 1024 ? $"{n / 1048576.0:0.#} MB" : $"{n / 1073741824.0:0.##} GB";

    /// <summary>不让这个窗口出现在截图和录屏里（Windows 10 2004 以后才有）。</summary>
    public static void HideFromCapture(Form f) { if (!SetWindowDisplayAffinity(f.Handle, 0x11)) SetWindowDisplayAffinity(f.Handle, 0x1); }
    [DllImport("user32.dll")] private static extern bool SetWindowDisplayAffinity(IntPtr h, uint a);

    public static Icon AppIcon { get; } = new(typeof(Ui).Assembly.GetManifestResourceStream("vault.ico")!);
}
