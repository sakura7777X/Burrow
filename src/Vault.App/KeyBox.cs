using System.Runtime.InteropServices;
using System.Security.Cryptography;
using Vault.Core;

namespace Vault.App;

/// <summary>
/// 输密钥的框。直接从系统控件里把字读进一块能清零的内存，不经过 .Text，
/// 因为字符串在 .NET 里抹不掉。
/// </summary>
internal sealed class KeyBox : TextBox
{
    public event Action? Pasted;
    public KeyBox()
    {
        Multiline = true;
        ImeMode = ImeMode.Disable;          // 不走输入法，免得被输入法记住
        Font = new Font("Consolas", 15f);
        MaxLength = 200;
        BorderStyle = BorderStyle.FixedSingle;
        ShortcutsEnabled = true;
        AccessibleName = "密钥";
    }

    /// <summary>读出当前内容，交给 use 用完立刻清零。</summary>
    public T Use<T>(Reader<T> use)
    {
        int n = (int)SendMessageW(Handle, 0x000E /* WM_GETTEXTLENGTH */, 0, IntPtr.Zero);
        var buf = GC.AllocateArray<char>(n + 1, pinned: true);
        try
        {
            int got = (int)SendMessageW(Handle, 0x000D /* WM_GETTEXT */, buf.Length, Marshal.UnsafeAddrOfPinnedArrayElement(buf, 0));
            return use(buf.AsSpan(0, Math.Min(got, n)));
        }
        finally { CryptographicOperations.ZeroMemory(MemoryMarshal.AsBytes(buf.AsSpan())); }
    }
    public delegate T Reader<T>(ReadOnlySpan<char> text);

    public byte[]? ReadKey() => Use(t => KeyCodec.ParseHex(t));
    public (int Digits, bool HasBad) CountDigits() => Use(t => KeyCodec.Count(t));

    /// <summary>先用别的字盖住再清空。</summary>
    public void Wipe()
    {
        if (!IsHandleCreated) return;
        int n = (int)SendMessageW(Handle, 0x000E, 0, IntPtr.Zero);
        var zeros = Marshal.StringToHGlobalUni(new string('0', n));
        SendMessageW(Handle, 0x000C /* WM_SETTEXT */, 0, zeros);
        Marshal.FreeHGlobal(zeros);
        Clear();
        ClearUndo();
    }

    protected override void WndProc(ref Message m)
    {
        base.WndProc(ref m);
        if (m.Msg == 0x0302 /* WM_PASTE */) Pasted?.Invoke();
    }

    [DllImport("user32.dll", CharSet = CharSet.Unicode)] private static extern IntPtr SendMessageW(IntPtr h, int msg, IntPtr w, IntPtr l);
}

/// <summary>粘贴过密钥后 10 秒清空剪贴板；这期间剪贴板换成了别的内容就不动它。</summary>
internal static class ClipboardWiper
{
    [DllImport("user32.dll")] private static extern uint GetClipboardSequenceNumber();
    [DllImport("user32.dll")] private static extern bool OpenClipboard(IntPtr h);
    [DllImport("user32.dll")] private static extern bool EmptyClipboard();
    [DllImport("user32.dll")] private static extern bool CloseClipboard();

    public static void Schedule()
    {
        uint seq = GetClipboardSequenceNumber();
        // 前台线程：就算小窗口马上被关掉，也要等清完再退出
        new Thread(() =>
        {
            Thread.Sleep(10_000);
            for (int i = 0; i < 20 && GetClipboardSequenceNumber() == seq; i++)
            {
                if (OpenClipboard(IntPtr.Zero)) { EmptyClipboard(); CloseClipboard(); return; }
                Thread.Sleep(100);
            }
        }) { IsBackground = false, Name = "清剪贴板" }.Start();
    }
}
