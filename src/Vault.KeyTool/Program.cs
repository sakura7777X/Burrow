using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Age;
using Microsoft.Win32.SafeHandles;
using Vault.Core;

// 离线小工具：不联网，也不依赖管家。管家坏了、卸载了、换了电脑，都能用它把文件救出来。
Console.OutputEncoding = Encoding.UTF8;
if (!Console.IsInputRedirected) try { Console.InputEncoding = Encoding.Unicode; } catch (IOException) { } // 不这样的话，中文路径会读成乱码

if (args is ["--rescue", var from, var to]) return Rescue(from, to, ReadKey());
if (args is ["--convert"]) return Convert(ReadKey());

Console.WriteLine("""

  文件夹保险柜 · 钥匙工具（不联网）
  ────────────────────────────────
  1  应急开锁：管家坏了或卸载了，用密钥把金库里的文件全部取出来
  2  换算密钥：变成官方 age 工具认识的写法
  其他键  退出

""");
Console.Write("  请输入数字再按回车：");
int code = 0;
switch (Console.ReadLine()?.Trim())
{
    case "1":
        var def = OperatingSystem.IsWindows() ? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "FolderVault", "vault") : "vault";
        Console.WriteLine($"\n  金库在哪个文件夹？直接按回车就用：{def}");
        Console.Write("  金库：");
        var src = Clean(Console.ReadLine()); if (src.Length == 0) src = def;
        Console.Write("  取出来放到哪个文件夹？（可以把文件夹拖进来）：");
        var dst = Clean(Console.ReadLine());
        if (dst.Length == 0) { Console.WriteLine("  没有填，先不做了。"); break; }
        code = Rescue(src, dst, ReadKey());
        break;
    case "2":
        code = Convert(ReadKey());
        break;
}
Console.Write("\n  按回车关闭窗口。");
Console.ReadLine();
return code;

static string Clean(string? s) => (s ?? "").Trim().Trim('"');

static byte[]? ReadKey()
{
    if (!Console.IsInputRedirected) Console.WriteLine("\n  请输入 64 位密钥（空格可有可无，打字时不显示）：");
    var buf = new char[400]; int n = 0;
    try
    {
        if (Console.IsInputRedirected) { int c; while ((c = Console.Read()) is not (-1 or '\n') && n < buf.Length) buf[n++] = (char)c; }
        else
        {
            while (true)
            {
                var k = Console.ReadKey(true);
                if (k.Key == ConsoleKey.Enter) break;
                if (k.Key == ConsoleKey.Backspace) { if (n > 0) n--; }
                else if (k.KeyChar >= 32 && n < buf.Length) buf[n++] = k.KeyChar;
                Console.Write($"\r  已输入 {KeyCodec.Count(buf.AsSpan(0, n)).Digits} / 64 位   ");
            }
            Console.WriteLine();
        }
        var key = KeyCodec.ParseHex(buf.AsSpan(0, n));
        if (key == null) Console.WriteLine("  密钥应该正好是 64 位，只有 0-9 和 a-f。");
        return key;
    }
    finally { Array.Clear(buf); }
}

static int Convert(byte[]? key)
{
    if (key == null) return 2;
    using var id = KeyCodec.ToIdentity(key);
    var text = KeyCodec.ToAgeIdentity(key);
    CryptographicOperations.ZeroMemory(key);
    Console.WriteLine("\n  你的 age 身份（和密钥一样重要，别给任何人看）：\n");
    Console.Write("  "); Console.Out.Write(text); Console.WriteLine();
    Array.Clear(text);
    Console.WriteLine($"\n  对应的投信口（公开的，不怕看）：\n\n  {id.Recipient}\n  指纹 {KeyCodec.Fingerprint(id.Recipient.ToString())}");
    Console.WriteLine("\n  用法：把上面 AGE-SECRET-KEY- 开头的那一行存成 key.txt，然后用官方工具：\n  age -d -i key.txt -o 取出来的文件 金库里的文件.age\n  用完马上删掉 key.txt。");
    return 0;
}

static int Rescue(string vault, string outDir, byte[]? key)
{
    if (key == null) return 2;
    using var id = KeyCodec.ToIdentity(key);
    CryptographicOperations.ZeroMemory(key);
    Backup.Enable();
    string[] files;
    try { files = Directory.GetFiles(vault, "*.age").Where(f => !f.EndsWith(".name.age", StringComparison.OrdinalIgnoreCase)).ToArray(); }
    catch (Exception e) when (e is IOException or UnauthorizedAccessException)
    {
        Console.WriteLine(e is UnauthorizedAccessException ? "\n  没有权限打开金库。请关掉这个窗口，在“钥匙工具”上点右键，选“以管理员身份运行”。" : "\n  打不开这个文件夹：" + e.Message);
        return 3;
    }
    if (files.Length == 0) { Console.WriteLine("\n  这个文件夹里没有锁好的文件。"); return 0; }
    Directory.CreateDirectory(outDir);
    int ok = 0, wrong = 0, bad = 0;
    foreach (var f in files)
    {
        string name = "未命名-" + Path.GetFileNameWithoutExtension(f)[..8]; string? sha = null;
        try
        {
            using var c = Backup.OpenRead(f[..^4] + ".name.age"); using var m = new MemoryStream();
            AgeEncrypt.Decrypt(c, m, id);
            var card = JsonSerializer.Deserialize<NameCard>(m.ToArray())!;
            name = card.Name; sha = card.Sha256;
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or AgeException or JsonException) { }
        name = Names.Unique(Names.Sanitize(name), n => File.Exists(Path.Combine(outDir, n)));
        var temp = Path.Combine(outDir, "取出中-" + Guid.NewGuid().ToString("N")[..8] + ".tmp");
        try
        {
            string got;
            using (var c = Backup.OpenRead(f)) using (var p = AgeEncrypt.DecryptReader(c, id)) using (var o = new FileStream(temp, FileMode.CreateNew))
            {
                using var h = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
                var b = new byte[1 << 16]; int n;
                while ((n = p.Read(b)) > 0) { h.AppendData(b, 0, n); o.Write(b, 0, n); }
                got = System.Convert.ToHexStringLower(h.GetHashAndReset());
            }
            File.Move(temp, Path.Combine(outDir, name));
            ok++;
            Console.WriteLine($"  取出来了：{name}" + (sha != null && sha != got ? "（注意：内容和当初登记的指纹不一样）" : ""));
        }
        catch (NoIdentityMatchException) { wrong++; File.Delete(temp); }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or AgeException)
        {
            bad++; try { File.Delete(temp); } catch (IOException) { }
            Console.WriteLine($"  没取成：{name}（{(e is AgeException ? "文件坏了或被改过" : e.Message)}）");
        }
    }
    if (ok == 0 && wrong > 0) { Console.WriteLine("\n  密钥不对，一个都打不开。"); return 4; }
    Console.WriteLine($"\n  完成：取出 {ok} 个" + (wrong > 0 ? $"，{wrong} 个不是这把密钥锁的" : "") + (bad > 0 ? $"，{bad} 个没取成" : "") + $"。放在：{outDir}");
    return wrong + bad == 0 ? 0 : 5;
}

/// <summary>金库平时只有 SYSTEM 能进。管理员运行时，用 Windows 的“备份权限”只读打开。</summary>
static class Backup
{
    public static void Enable()
    {
        if (!OperatingSystem.IsWindows()) return;
        if (!OpenProcessToken(new IntPtr(-1), 0x28, out var t)) return;
        var tp = new TP { Count = 1, Attr = 2 };
        if (LookupPrivilegeValueW(null, "SeBackupPrivilege", out tp.Luid)) AdjustTokenPrivileges(t, false, ref tp, 0, IntPtr.Zero, IntPtr.Zero);
        CloseHandle(t);
    }
    public static FileStream OpenRead(string path)
    {
        if (!OperatingSystem.IsWindows()) return File.OpenRead(path);
        var h = CreateFileW(path, 0x80000000, 3, IntPtr.Zero, 3, 0x02000000 /* BACKUP_SEMANTICS */ | 0x08000000, IntPtr.Zero);
        if (h.IsInvalid) { int e = Marshal.GetLastPInvokeError(); throw e == 5 ? new UnauthorizedAccessException("没有权限") : new IOException("打不开，错误 " + e); }
        return new FileStream(h, FileAccess.Read, 1 << 16);
    }
    [StructLayout(LayoutKind.Sequential, Pack = 4)] private struct TP { public int Count; public long Luid; public int Attr; }
    [DllImport("advapi32.dll", SetLastError = true)] private static extern bool OpenProcessToken(IntPtr p, uint a, out IntPtr t);
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)] private static extern bool LookupPrivilegeValueW(string? s, string n, out long l);
    [DllImport("advapi32.dll", SetLastError = true)] private static extern bool AdjustTokenPrivileges(IntPtr t, bool d, ref TP n, int len, IntPtr a, IntPtr b);
    [DllImport("kernel32.dll")] private static extern bool CloseHandle(IntPtr h);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)] private static extern SafeFileHandle CreateFileW(string n, uint a, uint s, IntPtr sa, uint c, uint f, IntPtr t);
}
