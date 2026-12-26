using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text.Json.Nodes;
using Microsoft.Win32.SafeHandles;
using Vault.Core;
using Vault.Win;

namespace Vault.VmTest;

/// <summary>测试用的工具箱：连管家、用测试密钥开锁、跑别的程序、记成绩。</summary>
internal sealed class Rig
{
    public static readonly string Home = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "FolderVaultTest");
    public static readonly string ReportFile = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonDesktopDirectory), "保险柜测试报告.txt");
    public byte[] Key = [];
    public string Drive = "V:";
    public int Pass, Fail, Skip;

    // ── 成绩 ──
    public void Say(string s) { Console.WriteLine(s); Directory.CreateDirectory(Home); File.AppendAllText(ReportFile, s + "\r\n"); }
    public void Title(string s) => Say($"\r\n【{s}】 {DateTime.Now:MM-dd HH:mm:ss}");
    public void Check(bool ok, string what, string? evidence = null)
    {
        if (ok) Pass++; else Fail++;
        Say($"  {(ok ? "通过" : "没过 ←←←")}  {what}{(evidence is { Length: > 0 } ? "　［" + evidence.Replace("\r", " ").Replace("\n", " ").Trim() + "］" : "")}");
    }
    public void Skipped(string what, string why) { Skip++; Say($"  跳过  {what}　［{why}］"); }
    public void Section(string title, Action a)
    {
        Title(title);
        try { a(); } catch (Exception e) { Check(false, "这一段中途出错，后面的没做", e.GetType().Name + "：" + e.Message); }
    }

    // ── 管家 ──
    public VaultClient Open() => Connector.Open();
    public JsonObject Status() { using var c = Open(); return c.Call("status"); }
    public List<FileRow> Rows() { using var c = Open(); return c.List(out _); }
    public T With<T>(string purpose, string[] ids, Func<VaultClient, Unlocked, T> work, byte[]? key = null)
    {
        using var c = Open();
        var q = c.AskAuth(purpose, ids);
        using var u = Unlocked.Try(key ?? Key, q.Challenge, q.Headers) ?? throw new VaultException("密钥不对");
        c.AnswerAuth(u);
        return work(c, u);
    }
    public void Set(JsonObject o) => With("settings", [], (c, _) => c.Call("settings.set", o));
    public void Grant(string id, bool fox) => With("grant", [id], (c, u) => c.Call("grant", new() { ["id"] = id, ["browser"] = fox ? "firefox" : "chrome", ["fileKey"] = Convert.ToBase64String(u.FileKeys[id]) }));
    public string FetchSha(string id)
    {
        using var h = new HashSink();
        With("fetch", [id], (c, u) => c.Fetch(id, u.FileKeys[id], h));
        return h.Done();
    }
    public void Trash(string id) => With("delete", [id], (c, _) => c.Call("delete", new() { ["ids"] = new JsonArray(id) }));

    public static bool Wait(double seconds, Func<bool> ok)
    {
        var w = Stopwatch.StartNew();
        while (true)
        {
            try { if (ok()) return true; } catch (Exception e) when (e is VaultException or IOException or UnauthorizedAccessException) { }
            if (w.Elapsed.TotalSeconds > seconds) return false;
            Thread.Sleep(300);
        }
    }
    /// <summary>V 盘在不在。陌生程序连门都进不去，所以“拒绝访问”说明它在；“找不到”才是不在。</summary>
    public bool DriveUp { get { try { File.GetAttributes(Drive + "\\"); return true; } catch (UnauthorizedAccessException) { return true; } catch (Exception) { return false; } } }
    public FileRow? Row(string name) => Rows().FirstOrDefault(r => r.Name == name && r.State != "trashed");
    public bool WaitSealed(string name, double seconds) => Wait(seconds, () => Row(name)?.State == "sealed");
    public string LogText(int max = 300) { using var c = Open(); return string.Join("\n", c.Call("log", new() { ["max"] = max })["lines"]!.AsArray().Select(l => l!["text"]!.GetValue<string>())); }

    /// <summary>没过时留下现场：V 盘里有什么、日志最近几条、屏幕的样子。</summary>
    public void Scene(string name)
    {
        try { Say("    V 盘里有：" + string.Join("、", Rows().Where(x => x.State != "trashed").Select(x => $"{x.Name}（{x.State}，{x.Size}）"))); Say("    最近的日志：\r\n      " + LogText(20).Replace("\n", "\r\n      ")); } catch (Exception e) { Say("    现场没记全：" + e.Message); }
        var png = Path.Combine(Path.GetDirectoryName(ReportFile)!, $"现场-{name}.png");
        Run("powershell.exe", $"-NoProfile -Command \"Add-Type -A System.Windows.Forms,System.Drawing; $b=[Windows.Forms.SystemInformation]::VirtualScreen; $i=New-Object Drawing.Bitmap $b.Width,$b.Height; [Drawing.Graphics]::FromImage($i).CopyFromScreen($b.Location,[Drawing.Point]::Empty,$b.Size); $i.Save('{png}')\"", 30);
    }

    // ── 别的程序 ──
    /// <summary>Windows 自带的命令行工具按系统自己的老编码说话（中文版是 GBK），照 UTF-8 读会变成乱码。</summary>
    private static readonly System.Text.Encoding Oem = OemEncoding();
    private static System.Text.Encoding OemEncoding()
    {
        System.Text.Encoding.RegisterProvider(System.Text.CodePagesEncodingProvider.Instance);
        try { return System.Text.Encoding.GetEncoding((int)GetOEMCP()); } catch (Exception e) when (e is ArgumentException or NotSupportedException) { return System.Text.Encoding.UTF8; }
    }
    [System.Runtime.InteropServices.DllImport("kernel32.dll")] private static extern uint GetOEMCP();

    public static (int Code, string Out) Run(string exe, string args, int seconds = 60)
    {
        using var p = new Process { StartInfo = new ProcessStartInfo(exe, args) { UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true, RedirectStandardError = true, StandardOutputEncoding = Oem, StandardErrorEncoding = Oem, WorkingDirectory = Path.GetTempPath() } };
        var sb = new System.Text.StringBuilder();
        DataReceivedEventHandler add = (_, e) => { if (e.Data != null) lock (sb) sb.AppendLine(e.Data); };
        p.OutputDataReceived += add; p.ErrorDataReceived += add;
        try { p.Start(); } catch (System.ComponentModel.Win32Exception e) { return (-998, "运行不了 " + exe + "：" + e.Message); }
        p.BeginOutputReadLine(); p.BeginErrorReadLine();
        if (!p.WaitForExit(seconds * 1000)) { p.Kill(true); return (-999, sb + "（超时）"); }
        p.WaitForExit();
        lock (sb) return (p.ExitCode, sb.ToString());
    }
    public static string? Exe(bool fox)
    {
        foreach (var root in new[] { Environment.SpecialFolder.ProgramFiles, Environment.SpecialFolder.ProgramFilesX86 })
        {
            var p = Path.Combine(Environment.GetFolderPath(root), fox ? @"Mozilla Firefox\firefox.exe" : @"Google\Chrome\Application\chrome.exe");
            if (File.Exists(p)) return p;
        }
        return null;
    }
    public Browser OpenBrowser(bool fox, Site s, string? profile = null) => Browser.Start(fox, Exe(fox)!, profile ?? Path.Combine(Home, (fox ? "ff-" : "ch-") + Guid.NewGuid().ToString("N")[..8]), Drive + "\\", s.PageUrl);

    // ── 管理员的“强行打开”本领：备份权限能绕过文件夹权限 ──
    public static byte[] ForceRead(string path, int max)
    {
        EnableBackup();
        var h = CreateFileW(path, 0x80000000, 7, IntPtr.Zero, 3, 0x02000000, IntPtr.Zero); int why = Marshal.GetLastPInvokeError();
        EnableBackup(false);
        if (h.IsInvalid) throw new IOException($"强行打开失败：{why}");
        using var f = new FileStream(h, FileAccess.Read);
        var b = new byte[(int)Math.Min(max, f.Length)]; f.ReadExactly(b); return b;
    }
    public static string[] ForceList(string dir)
    {
        EnableBackup();
        var h = FindFirstFileExW(Path.Combine(dir, "*"), 1, out var d, 0, IntPtr.Zero, 0);
        if (h == -1)
        {
            // 列目录不认备份权限时，用系统自带的 robocopy /B 列
            var (_, o) = Run("robocopy.exe", $"\"{dir}\" \"{Path.Combine(Path.GetTempPath(), "none")}\" /L /B /NJH /NJS /NS /NC /NDL /FP"); EnableBackup(false);
            return o.Split('\n').Select(x => x.Trim()).Where(x => x.Length > 3 && x.Contains('\\')).ToArray();
        }
        var l = new List<string>();
        do { if ((d.Attr & 16) == 0) l.Add(Path.Combine(dir, d.Name)); } while (FindNextFileW(h, out d));
        FindClose(h); EnableBackup(false);
        return [.. l];
    }
    /// <summary>直接叫系统改名（.NET 自己的改名会先问“在不在”，问不到就不试了，测不出真相）。</summary>
    public static void RawMove(string a, string b) { if (!MoveFileExW(a, b, 1)) { int e = Marshal.GetLastPInvokeError(); throw e == 5 ? new UnauthorizedAccessException() : new IOException("错误 " + e); } }
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)] private static extern bool MoveFileExW(string a, string b, int f);
    /// <summary>用完就关，不然后面开的命令行也会继承到这个本领，测出来就不是普通管理员的样子了。</summary>
    private static void EnableBackup(bool on = true)
    {
        OpenProcessToken(Process.GetCurrentProcess().Handle, 0x28, out var t);
        LookupPrivilegeValueW(null, "SeBackupPrivilege", out long luid);
        var tp = new TP { Count = 1, Luid = luid, Attr = on ? 2 : 0 };
        AdjustTokenPrivileges(t, false, ref tp, 0, IntPtr.Zero, IntPtr.Zero);
        CloseHandle(t);
    }
    [StructLayout(LayoutKind.Sequential, Pack = 4)] private struct TP { public int Count; public long Luid; public int Attr; }
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode, Pack = 4)] private struct FD { public int Attr; public long a, b, c; public int d, e, f, g; [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)] public string Name; [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 14)] public string Alt; }
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)] private static extern SafeFileHandle CreateFileW(string n, uint a, uint s, IntPtr x, uint c, uint f, IntPtr t);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)] private static extern nint FindFirstFileExW(string n, int lvl, out FD d, int op, IntPtr x, int f);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode)] private static extern bool FindNextFileW(nint h, out FD d);
    [DllImport("kernel32.dll")] private static extern bool FindClose(nint h);
    [DllImport("kernel32.dll")] private static extern bool CloseHandle(IntPtr h);
    [DllImport("advapi32.dll", SetLastError = true)] private static extern bool OpenProcessToken(IntPtr p, int a, out IntPtr t);
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)] private static extern bool LookupPrivilegeValueW(string? s, string n, out long l);
    [DllImport("advapi32.dll", SetLastError = true)] private static extern bool AdjustTokenPrivileges(IntPtr t, bool d, ref TP n, int l, IntPtr a, IntPtr b);

    public sealed class HashSink : Stream
    {
        private readonly IncrementalHash _h = IncrementalHash.CreateHash(HashAlgorithmName.SHA256); private long _n;
        public string Done() => Convert.ToHexStringLower(_h.GetHashAndReset());
        public override void Write(ReadOnlySpan<byte> b) { _h.AppendData(b); _n += b.Length; }
        public override void Write(byte[] b, int o, int c) => Write(b.AsSpan(o, c));
        public override bool CanRead => false; public override bool CanSeek => false; public override bool CanWrite => true; public override long Length => _n;
        public override long Position { get => _n; set => throw new NotSupportedException(); }
        public override void Flush() { }
        public override int Read(byte[] b, int o, int c) => throw new NotSupportedException(); public override long Seek(long o, SeekOrigin s) => throw new NotSupportedException(); public override void SetLength(long v) => throw new NotSupportedException();
    }
}
