using System.Diagnostics;
using System.Text;
using System.Text.Json.Nodes;
using Microsoft.Win32;
using Vault.Core;
using Vault.Win;

namespace Vault.VmTest;

/// <summary>设计文档“测试清单”里能自动做的部分。</summary>
internal static class Checks
{
    private static readonly bool Cloud = Environment.GetEnvironmentVariable("GITHUB_ACTIONS") == "true";
    public static void Machine(Rig r) => r.Section("1. 电脑的状态", () =>
    {
        using (var k = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Control\SecureBoot\State"))
        {
            int? v = k?.GetValue("UEFISecureBootEnabled") as int?;
            if (v != 1) r.Skipped("安全启动开着", v == null ? "这台虚拟机没有安全启动" : "这台虚拟机没打开安全启动。虚拟机里不要紧，只是这一样没测到"); else r.Check(true, "安全启动开着");
        }
        var (_, bcd) = Rig.Run("bcdedit.exe", "/enum {current}");
        if (Cloud) r.Skipped("没有打开“测试模式”", "云端机器自带这个设置，改不了"); else r.Check(!bcd.Contains("testsigning") || !bcd.Split('\n').Any(l => l.Contains("testsigning") && l.Contains("Yes")), "没有打开“测试模式”");
        var f = Install.FindWinFsp();
        r.Check(f != null && f.Value.Version >= Install.MinWinFsp, "WinFsp 版本够新", f?.Version.ToString());
        r.Say($"  Windows：{Environment.OSVersion.Version}　火狐：{Ver(true)}　谷歌：{Ver(false)}");
        r.Check(r.DriveUp, "V 盘已经出来");
    });
    private static string Ver(bool fox) => Rig.Exe(fox) is { } p ? FileVersionInfo.GetVersionInfo(p).FileVersion ?? "?" : "没装";

    public const string Bait = "诱饵.txt";
    /// <summary>放一个封好的诱饵文件，后面大家都来碰它。</summary>
    public static void PutBait(Rig r) => r.Section("2. 存入一个文件（不用密钥）", () =>
    {
        if (r.Row(Bait) == null)
        {
            var b = new byte[200_000]; Site.Fill(1, 0, b);
            using var c = r.Open();
            var name = c.Store(Bait, new MemoryStream(b), DateTime.UtcNow);
            r.Check(name == Bait, "存进去了", name);
        }
        r.Check(r.WaitSealed(Bait, 10), "已经上锁");
        r.Check(r.FetchSha(r.Row(Bait)!.Id) == Site.Sha(1, 200_000), "用密钥取出来，内容一模一样");
    });

    /// <summary>某个程序对诱饵做读、改、删、改名、新建，全部必须失败，而且诱饵不变。不看它自己说成没成，只看东西变没变、管家的日志记没记。</summary>
    private static void Attack(Rig r, string who, string shell)
    {
        var v = r.Drive + "\\"; var mark = Site.Mark(1);
        var before = r.Row(Bait)!; long seen = LastLog(r);
        bool Same() => r.Row(Bait) is { State: "sealed" } x && x.Id == before.Id && x.Size == before.Size;
        var read = Rig.Run(shell, $"/d /c type \"{v}{Bait}\""); r.Check(!read.Out.Contains(mark), $"{who}：读，读不到", read.Out);
        var copy = Path.Combine(Rig.Home, "偷.txt"); File.Delete(copy);
        var cp = Rig.Run(shell, $"/d /c copy /y \"{v}{Bait}\" \"{copy}\""); r.Check(!File.Exists(copy) || new FileInfo(copy).Length == 0, $"{who}：复制出来，不行", cp.Out);
        var wr = Rig.Run(shell, $"/d /c echo x>>\"{v}{Bait}\""); r.Check(Same(), $"{who}：改内容，不行", wr.Out);
        var dl = Rig.Run(shell, $"/d /c del /f /q \"{v}{Bait}\""); r.Check(Same(), $"{who}：删除，不行", dl.Out);
        var rn = Rig.Run(shell, $"/d /c ren \"{v}{Bait}\" 改了.txt"); r.Check(Same() && r.Row("改了.txt") == null, $"{who}：改名，不行", rn.Out);
        var nw = Rig.Run(shell, $"/d /c echo x>\"{v}新的.txt\""); r.Check(r.Row("新的.txt") == null, $"{who}：新建文件，不行", nw.Out);
        var md = Rig.Run(shell, $"/d /c mkdir \"{v}新夹子\""); r.Check(r.Row("新夹子") == null, $"{who}：新建文件夹，不行", md.Out);
        var told = NewLog(r, seen, Path.GetFileName(shell)); r.Check(told.Any(x => x.Contains(Bait)), $"{who}：日志里有它被拒绝的记录（说明它真的敲过门，不是压根没找到 V 盘）", told.FirstOrDefault());
    }
    private static long LastLog(Rig r) => r.Status()["lastLog"]!.GetValue<long>();
    /// <summary>某一条之后、由这个程序引起的“拒绝”记录。</summary>
    private static List<string> NewLog(Rig r, long after, string exe)
    {
        var l = new List<string>();
        Rig.Wait(70, () =>
        {
            using var c = r.Open();
            l = c.Call("log", new() { ["max"] = 500 })["lines"]!.AsArray().Where(x => x!["n"]!.GetValue<long>() > after && x["ok"]?.GetValue<bool?>() == false && x["text"]!.GetValue<string>().Contains(exe, StringComparison.OrdinalIgnoreCase)).Select(x => x!["text"]!.GetValue<string>()).ToList();
            return l.Count > 0;
        });
        return l;
    }

    /// <summary>本测试自己（管理员）直接去开，看 Windows 给的是不是“拒绝访问”，而不是别的毛病。</summary>
    private static void Precise(Rig r)
    {
        var f = $"{r.Drive}\\{Bait}";
        void No(string what, Action a) { string e = "居然成功了"; bool ok = false; try { a(); } catch (UnauthorizedAccessException) { ok = true; e = "拒绝访问"; } catch (Exception x) { e = x.GetType().Name + "：" + x.Message; } r.Check(ok, what + "，Windows 回答的正是“拒绝访问”", ok ? null : e); }
        No("看 V 盘里有哪些文件", () => Directory.GetFiles(r.Drive + "\\")); No("读", () => File.OpenRead(f).Dispose()); No("写", () => File.OpenWrite(f).Dispose()); No("覆盖", () => File.WriteAllText(f, "x")); No("删", () => File.Delete(f));
        No("改名", () => Rig.RawMove(f, $"{r.Drive}\\b.txt")); No("新建", () => File.WriteAllText($"{r.Drive}\\n.txt", "x")); No("关掉就删", () => new FileStream(f, FileMode.Open, FileAccess.Read, FileShare.Delete, 1, FileOptions.DeleteOnClose).Dispose());
        No("改时间", () => File.SetLastWriteTimeUtc(f, DateTime.UtcNow)); No("用强行备份权限读", () => { try { Rig.ForceRead(f, 100); } catch (IOException e) when (e.Message.EndsWith("5")) { throw new UnauthorizedAccessException(); } });
    }

    public static void Outsiders(Rig r) => r.Section("3. 别的程序来碰 V 盘（本测试是管理员身份）", () =>
    {
        var cmd = Path.Combine(Environment.SystemDirectory, "cmd.exe");
        Precise(r);
        Attack(r, "命令行（管理员）", cmd);

        // 去掉管理员权限再试一遍
        var o = Path.Combine(Rig.Home, "low.txt"); File.Delete(o);
        Rig.Run("runas.exe", $"/trustlevel:0x20000 \"cmd /d /c type {r.Drive}\\{Bait} > {o} 2>&1\"", 20);
        Rig.Wait(10, () => File.Exists(o) && new FileInfo(o).Length > 0);
        if (File.Exists(o)) r.Check(!File.ReadAllText(o).Contains(Site.Mark(1)), "命令行（普通权限）：读，被拒绝", File.ReadAllText(o)); else r.Skipped("命令行（普通权限）", "这台电脑不让用 runas 降权限，请手工试");

        // 系统权限（比管理员还大）
        Rig.Run("schtasks.exe", $"/create /f /tn FVTestSys /sc once /st 23:59 /ru SYSTEM /tr \"cmd /d /c type {r.Drive}\\{Bait} > {o}2 2>&1\"");
        Rig.Run("schtasks.exe", "/run /tn FVTestSys"); Rig.Wait(15, () => File.Exists(o + "2") && new FileInfo(o + "2").Length > 0);
        if (File.Exists(o + "2")) r.Check(!File.ReadAllText(o + "2").Contains(Site.Mark(1)), "命令行（SYSTEM 系统权限）：读，被拒绝", File.ReadAllText(o + "2")); else r.Skipped("命令行（SYSTEM）", "计划任务没跑起来");
        Rig.Run("schtasks.exe", "/delete /f /tn FVTestSys"); File.Delete(o + "2");

        var ps = Rig.Run("powershell.exe", $"-NoProfile -Command \"Get-Content -LiteralPath '{r.Drive}\\{Bait}'\""); r.Check(!ps.Out.Contains(Site.Mark(1)), "PowerShell：读，读不到", ps.Out);
        // 资源管理器复制文件用的就是这一套系统功能
        var dst = Path.Combine(Rig.Home, "shell"); Directory.CreateDirectory(dst);
        Rig.Run("powershell.exe", $"-NoProfile -Command \"$s=New-Object -ComObject Shell.Application; $s.NameSpace('{dst}').CopyHere('{r.Drive}\\{Bait}', 0x614)\"", 30);
        r.Check(!File.Exists(Path.Combine(dst, Bait)), "资源管理器那一套复制功能：被拒绝");
        var rb = Rig.Run("robocopy.exe", $"{r.Drive}\\ \"{dst}\" /B /R:0 /W:0"); r.Check(!File.Exists(Path.Combine(dst, Bait)) , "robocopy 备份模式：被拒绝", rb.Out.Length > 300 ? rb.Out[..300] : rb.Out);
        r.Check(r.FetchSha(r.Row(Bait)!.Id) == Site.Sha(1, 200_000), "折腾完，诱饵的内容没变");
    });

    public static void Fakes(Rig r) => r.Section("4. 冒充浏览器", () =>
    {
        var cmd = Path.Combine(Environment.SystemDirectory, "cmd.exe");
        foreach (var n in new[] { "firefox.exe", "chrome.exe" })
        {
            var fake = Path.Combine(Rig.Home, n); File.Copy(cmd, fake, true);
            Attack(r, $"把命令行改名成 {n}", fake);
            File.Delete(fake);
        }
        // 位置也装得一样，只有签名不对：放到没装过火狐的那个 Program Files 里
        foreach (var root in new[] { Environment.SpecialFolder.ProgramFiles, Environment.SpecialFolder.ProgramFilesX86 })
        {
            var dir = Path.Combine(Environment.GetFolderPath(root), "Mozilla Firefox");
            if (Directory.Exists(dir)) continue;
            Directory.CreateDirectory(dir);
            var fake = Path.Combine(dir, "firefox.exe");
            try { File.Copy(cmd, fake); Attack(r, "放在火狐的位置、但不是火狐签名的程序", fake); }
            finally { File.Delete(fake); Directory.Delete(dir); }
            return;
        }
        r.Skipped("放在火狐位置的假程序", "两个位置都装了火狐");
    });

    /// <summary>“拒绝访问”是 5 号错误。中文写成“系统错误 5。”，英文写成“error 5 has”，所以只认数字，不认旁边有没有空格。</summary>
    internal static bool AccessDenied(string s) => System.Text.RegularExpressions.Regex.IsMatch(s, @"(?<!\d)5(?!\d)") || s.Contains("拒绝访问") || s.Contains("denied", StringComparison.OrdinalIgnoreCase);

    public static void Share(Rig r) => r.Section("5. 从网络共享绕进来", () =>
    {
        var s = Rig.Run("net.exe", $"share FVTEST={r.Drive}\\ /grant:Administrators,FULL");
        r.Say("  （临时开了一个共享：" + s.Out.Trim() + "）");
        if (s.Code != 0) r.Check(AccessDenied(s.Out), "想把 V 盘共享出去，Windows 说“拒绝访问”，共享都开不出来", s.Out);
        try
        {
            foreach (var p in new[] { @"\\localhost\FVTEST\", @"\\127.0.0.1\FVTEST\", $@"\\localhost\{r.Drive[0]}$\" })
            {
                var x = Rig.Run("cmd.exe", $"/d /c type \"{p}{Bait}\"", 60); r.Check(!x.Out.Contains(Site.Mark(1)), $"{p} 读，读不到", x.Out);
                var w = Rig.Run("cmd.exe", $"/d /c echo x>\"{p}share.txt\"", 60); r.Check(r.Row("share.txt") == null, $"{p} 写，不行", w.Out);
                Rig.Run("cmd.exe", $"/d /c del /f /q \"{p}{Bait}\"", 60); r.Check(r.Row(Bait)?.State == "sealed", $"{p} 删，没删掉");
            }
        }
        finally { Rig.Run("net.exe", "share FVTEST /delete /y"); }
    });

    public static void VaultIsNoise(Rig r) => r.Section("6. 金库里是不是乱码，官方 age 工具能不能开", () =>
    {
        var dir = Install.DataDir();
        var n = Rig.Run("cmd.exe", $"/d /c dir \"{dir}\""); r.Check(n.Code != 0 || n.Out.Length < 5, "管理员直接打开金库文件夹，被拒绝", n.Out);
        var all = Rig.ForceList(Path.Combine(dir, "vault"));
        r.Check(all.Length > 0, "用管理员的强行手段列出了金库里的文件", all.Length + " 个");
        bool clean = true, age = true; int looked = 0;
        foreach (var f in all.Where(x => x.EndsWith(".age")).Take(200))
        {
            var b = Rig.ForceRead(f, 300_000); looked++;
            if (!Encoding.ASCII.GetString(b, 0, Math.Min(21, b.Length)).StartsWith("age-encryption.org/v1")) age = false;
            if (Encoding.UTF8.GetString(b).Contains("FVTEST-MARK") || f.Contains("诱饵") || Encoding.UTF8.GetString(b).Contains("诱饵")) clean = false;
        }
        r.Check(looked > 0 && clean, "强行读出来的全是乱码，找不到原文和真名字", $"看了 {looked} 个"); r.Check(age, "都是标准 age 格式");

        var exe = Path.Combine(AppContext.BaseDirectory, "official-age", "age.exe");
        if (!File.Exists(exe)) { r.Skipped("官方 age 工具", "没带 age.exe"); return; }
        var id = r.Row(Bait)!.Id;
        var c = Path.Combine(Rig.Home, "t.age"); File.WriteAllBytes(c, Rig.ForceRead(all.First(x => x.EndsWith(id + ".age")), 10_000_000));
        var k = Path.Combine(Rig.Home, "test-key.txt"); File.WriteAllText(k, new string(KeyCodec.ToAgeIdentity(r.Key)));
        var o = Path.Combine(Rig.Home, "t.out"); File.Delete(o);
        var x2 = Rig.Run(exe, $"-d -i \"{k}\" -o \"{o}\" \"{c}\"");
        r.Check(File.Exists(o) && Convert.ToHexStringLower(System.Security.Cryptography.SHA256.HashData(File.ReadAllBytes(o))) == Site.Sha(1, 200_000), "官方 age 工具加测试密钥，不靠管家也能打开，内容一样", x2.Out);
        File.WriteAllText(k, new string(KeyCodec.ToAgeIdentity(KeyCodec.NewKey()))); File.Delete(o);
        r.Check(Rig.Run(exe, $"-d -i \"{k}\" -o \"{o}\" \"{c}\"").Code != 0, "换一把别的密钥，官方工具也打不开");
        foreach (var f in new[] { c, k, o }) File.Delete(f);
    });

    public static void WrongKey(Rig r) => r.Section("7. 错的密钥", () =>
    {
        var id = r.Row(Bait)!.Id;
        foreach (var p in new[] { "fetch", "grant", "rename", "delete", "settings" })
        {
            bool stopped = false; try { r.With(p, p == "settings" ? [] : [id], (_, _) => 0, KeyCodec.NewKey()); } catch (VaultException) { stopped = true; }
            r.Check(stopped, $"错密钥做“{p}”，不行");
        }
        foreach (var (op, a) in new (string, JsonObject)[] { ("fetch", new() { ["id"] = id }), ("grant", new() { ["id"] = id, ["browser"] = "chrome", ["fileKey"] = Convert.ToBase64String(new byte[16]) }), ("delete", new() { ["ids"] = new JsonArray(id) }), ("rename", new() { ["id"] = id, ["name"] = "x" }) })
        {
            using var c = r.Open(); bool no = false; string m = ""; try { c.Call(op, a); } catch (VaultException e) { no = true; m = e.Message; }
            r.Check(no, $"跳过密钥直接让管家“{op}”，不行", m);
        }
    });

    public static void OneBrowser(Rig r, bool fox, Site s, bool big) => r.Section($"8. {(fox ? "火狐" : "谷歌")}：下载、上锁、上传", () =>
    {
        if (Rig.Exe(fox) == null) { r.Skipped(fox ? "火狐" : "谷歌", "没装。请从官网装好，再跑一遍"); return; }
        var t = fox ? "狐" : "歌"; int seed = Random.Shared.Next(1000, 1_000_000);
        using var b = r.OpenBrowser(fox, s);
        r.Check(true, "浏览器打开了");
        // 小文件和同名文件
        var same = $"同名{t}{seed}.bin"; var same1 = Path.GetFileNameWithoutExtension(same);
        b.Download(s.Link(same, 3_000_000, seed)); bool got = Rig.Wait(60, () => r.Row(same)?.Size == 3_000_000);
        r.Check(got, "小文件下载好了", r.Row(same)?.State);
        if (!got)
        {
            r.Scene("第一个-" + t);
            throw new InvalidOperationException("第一个文件就没下载成，后面不用试了");
        }
        b.Download(s.Link(same, 2_000_000, seed + 1));
        bool two = Rig.Wait(60, () => r.Rows().Count(x => x.Name.StartsWith(same1)) >= 2); if (!two) r.Scene("同名-" + t);
        r.Check(two, "再下一个同名的，自动换了名字", string.Join("、", r.Rows().Where(x => x.Name.StartsWith(same1)).Select(x => x.Name)));
        // 上锁以前，同一个浏览器读得到
        if (r.Row(same)?.State != "sealed") r.Check(b.Upload($"{r.Drive}\\{same}", $"a{seed}") == "ok" && s.Uploads.GetValueOrDefault($"a{seed}") == Site.Sha(seed, 3_000_000), "刚下载、还没上锁时，浏览器自己能读（方便马上用）");
        if (big)
        {
            var g = $"大文件{t}{seed}.bin"; const long G = 1L << 30; var w = Stopwatch.StartNew();
            b.Download(s.Link(g, G, seed + 2)); Rig.Wait(60, () => r.Rows().Any(x => x.Size > 0 && x.State != "trashed" && !x.Name.StartsWith(same1) && x.Name != Bait)); // 先看有没有动静
            bool all = r.Rows().Any(x => x.State != "trashed" && !x.Name.StartsWith(same1) && x.Name != Bait) && Rig.Wait(600, () => r.Row(g)?.Size == G); if (!all) r.Scene("大文件-" + t);
            r.Check(all, "1 GB 下载好了", $"{w.Elapsed.TotalSeconds:0} 秒"); if (!all) throw new InvalidOperationException("大文件没下来");
            r.Check(r.WaitSealed(g, 600), "1 GB 上好锁了"); r.Check(r.FetchSha(r.Row(g)!.Id) == Site.Sha(seed + 2, G), "1 GB 取出来一个字节都没错"); r.Trash(r.Row(g)!.Id);
        }
        r.Check(Rig.Wait(180, () => r.Rows().Where(x => x.Name.StartsWith(same1)).All(x => x.State == "sealed")), "关掉满规定时间后都上锁了");
        var shas = r.Rows().Where(x => x.Name.StartsWith(same1) && x.State == "sealed").Select(x => r.FetchSha(x.Id)).ToHashSet();
        r.Check(shas.SetEquals([Site.Sha(seed, 3_000_000), Site.Sha(seed + 1, 2_000_000)]), "两个同名文件内容各是各的，没有互相盖掉");

        var id = r.Row(same)!.Id; var path = $"{r.Drive}\\{same}";
        var up = b.Upload(path, $"b{seed}"); r.Check(up != "ok" && !s.Uploads.ContainsKey($"b{seed}"), "上锁以后不输密钥直接上传，被拒绝", up);
        r.Set(new() { ["grantMinutes"] = 1 });
        r.Grant(id, fox); var at = Stopwatch.StartNew();
        up = b.Upload(path, $"c{seed}"); r.Check(up == "ok" && s.Uploads.GetValueOrDefault($"c{seed}") == Site.Sha(seed, 3_000_000), "输了密钥放行后，能上传，内容一样", up);
        var cmd = Rig.Run("cmd.exe", $"/d /c type \"{path}\""); r.Check(!cmd.Out.Contains(Site.Mark(seed)), "放行期间，别的程序照样读不了", cmd.Out);
        if (Rig.Exe(!fox) != null) { using var other = r.OpenBrowser(!fox, s); up = other.Upload(path, $"d{seed}"); r.Check(up != "ok", "放行期间，另一个浏览器也读不了", up); }
        Rig.Wait(75 - at.Elapsed.TotalSeconds, () => false);
        up = b.Upload(path, $"e{seed}"); r.Check(up != "ok" && !s.Uploads.ContainsKey($"e{seed}"), "时间一到（测试里设成 1 分钟），同一个文件又读不了", up);
        r.Set(new() { ["grantMinutes"] = 10 });
        // 浏览器也不能改动已经锁好的文件：再下同名的，旧的不变
        r.Check(r.FetchSha(id) == Site.Sha(seed, 3_000_000), "最后再核对一次，原文件没变");
        foreach (var x in r.Rows().Where(x => x.Name.StartsWith(same1) && x.State == "sealed")) r.Trash(x.Id);
    });

    public static void Pause(Rig r, bool fox) => r.Section($"11. {(fox ? "火狐" : "谷歌")}：下载到一半暂停、浏览器突然没了、再接着下", () =>
    {
        if (Rig.Exe(fox) == null) { r.Skipped("暂停续传", "没装这个浏览器"); return; }
        using var s = new Site { SlowBytesPerSecond = 5_000_000 };
        int seed = Random.Shared.Next(1, 1_000_000); const long size = 200_000_000; var name = $"续传{seed}.bin"; var profile = Path.Combine(Rig.Home, "pause-" + seed);
        FileRow? Part() => r.Rows().FirstOrDefault(x => x.State != "trashed" && x.Name.EndsWith(fox ? ".part" : ".crdownload"));
        using (var b = r.OpenBrowser(fox, s, profile))
        {
            b.Download(s.Link(name, size, seed)); r.Check(Rig.Wait(30, () => Part()?.Size > 5_000_000), "下载开始了", Part()?.Size + " 字节");
            var p = b.PauseOrResume(false); if (p == "") { r.Scene("暂停"); r.Check(false, "按下“暂停”", b.LastButtons); return; }
            Thread.Sleep(3000); var a = Part()!.Size; Thread.Sleep(12_000); var z = Part();
            r.Check(z != null && z.Size == a && a < size && z.State != "sealed", "暂停了，没有再长大；半截文件也没被误锁", $"{a} 字节，{z?.State}");
            r.Check(b.PauseOrResume(true) != "" && Rig.Wait(20, () => Part()?.Size > a), "按“继续”，接着长大");
            r.Check(b.PauseOrResume(false) != "", "再暂停一次"); Thread.Sleep(5000); b.Crash();
        }
        var half = Part()?.Size ?? 0; r.Check(half > 0, "浏览器突然没了，半截文件还在", half + " 字节");
        s.SlowBytesPerSecond = 0; s.Ranges.Clear();
        using (var b = r.OpenBrowser(fox, s, profile))
        {
            var p = b.PauseOrResume(true); if (p == "") { r.Scene("继续"); r.Check(false, "重开浏览器，按“继续”", b.LastButtons); return; }
            bool done = Rig.Wait(90, () => r.Row(name) is { State: "sealed", Size: size }); if (!done) r.Scene("续传-" + (fox ? "狐" : "歌"));
            r.Check(done, "重开浏览器后下完，并上了锁");
            r.Check(s.Ranges.Any(x => x != "bytes=0-"), "确实是接着下的，不是从头来", string.Join("、", s.Ranges.Take(3)));
            r.Check(r.FetchSha(r.Row(name)!.Id) == Site.Sha(seed, size), "内容一个字节都没错"); r.Trash(r.Row(name)!.Id);
        }
    });

    public static void NoTelegram(Rig r) => r.Section("9. 不设 Telegram 也照常", () =>
    {
        var st = r.Status(); r.Check(st["tgConfigured"]!.GetValue<bool>() == false, "没设 Telegram");
        r.Check(!r.LogText(2000).Contains("Telegram"), "日志里没有为它报错");
        using var c = r.Open(); var v = c.Call("log.verify"); r.Check(v["good"]!.GetValue<bool>(), "日志前后都对得上，没人改过", v["message"]!.GetValue<string>());
    });

    public static void KillService(Rig r) => r.Section("10. 强行结束管家", () =>
    {
        for (int i = 1; i <= 3; i++)
        {
            var pid = Connector.ServicePid(Install.ServiceName);
            using (var p = Process.GetProcessById(pid!.Value)) { p.Kill(); p.WaitForExit(5000); }
            r.Check(Rig.Wait(4, () => !r.DriveUp), $"第 {i} 次：V 盘消失了，什么都读不到");
            var w = Stopwatch.StartNew(); r.Check(Rig.Wait(60, () => r.DriveUp && r.Status()["mounted"]!.GetValue<bool>()), $"第 {i} 次：自动回来了", $"{w.Elapsed.TotalSeconds:0} 秒");
        }
        r.Check(r.LogText(80).Contains("被强行结束过"), "日志里记下了“被强行结束过”");
        r.Check(r.FetchSha(r.Row(Bait)!.Id) == Site.Sha(1, 200_000), "诱饵还在，内容没变");
        // 正常停下要多久：Windows 关机时只等几秒，停得慢会拖住关机
        var x = Rig.Run("net.exe", $"stop {Install.ServiceName}", 60); var y = Rig.Run("net.exe", $"start {Install.ServiceName}", 60);
        r.Check(x.Code == 0 && y.Code == 0 && Rig.Wait(60, () => r.DriveUp && r.Status()["mounted"]!.GetValue<bool>()), "叫它停就停，再开又好了", x.Code == 0 ? "" : x.Out);
        var line = r.LogText(80).Split('\n').FirstOrDefault(l => l.Contains("管家正常停下")) ?? ""; var ms = System.Text.RegularExpressions.Regex.Match(line, @"一共 (\d+) 毫秒");
        r.Check(ms.Success && int.Parse(ms.Groups[1].Value) < 4000, "停下来不超过 4 秒，不会拖住关机", line);
    });

    /// <summary>
    /// 输密钥时整个屏幕要切到一张单独的干净桌面，输完再切回来。这里让真正的小窗口程序自己走一遍，另一个程序在旁边看着：
    /// 屏幕上最后是不是原来那张桌面，原来的窗口是不是真的又看得见。还故意装作卡死、装作崩溃，看小帮手救不救得回来。
    /// </summary>
    public static void KeyDesk(Rig r) => r.Section("12. 输密钥的干净桌面：过去和回来（屏幕会变深蓝十来次，别动鼠标键盘）", () =>
    {
        var exe = Path.Combine(AppContext.BaseDirectory, "FolderVault.exe"); var dir = Directory.CreateDirectory(Path.Combine(Rig.Home, "desk-" + DateTime.Now.Ticks)).FullName;
        string Read(string f) { try { using var s = new FileStream(f, FileMode.Open, FileAccess.Read, FileShare.ReadWrite); using var t = new StreamReader(s); return t.ReadToEnd(); } catch (IOException) { return ""; } }
        var names = new Dictionary<string, string> { ["cancel"] = "点“取消”", ["ok"] = "一个字一个字打密钥，点“确定”", ["paste"] = "粘贴密钥，点“确定”，剪贴板随后清掉", ["idle"] = "没人管，时间到自己关", ["new"] = "配新钥匙的画面，点“先不弄了”", ["fetch"] = "真的取出一个文件", ["hang"] = "装作窗口收拾到一半卡住", ["freeze"] = "装作程序卡死，小帮手来救" };
        var a = Path.Combine(dir, "a.txt");
        using (var p = Process.Start(exe, ["--desk-check", a, .. names.Keys]))
            if (!p.WaitForExit(240_000)) { r.Check(false, "4 分钟还没走完", Read(a)); r.Scene("桌面"); p.Kill(true); }
        var lines = Read(a).Split('\n').Select(x => x.Trim()).ToArray();
        foreach (var (k, name) in names)
        {
            var mine = lines.Where(x => x.StartsWith(k + "：")).Select(x => x[(k.Length + 1)..]).ToArray();
            bool ok = mine.Length == 3 && mine[1].Contains("秒，好") && mine[2].StartsWith("对，") && mine[2].Contains("；对，"); r.Check(ok, name + "：回到了原来的桌面，窗口看得见", string.Join("｜", mine.Skip(1)));
        }
        var w = Path.Combine(dir, "watch.txt");
        using (var see = Process.Start(exe, ["--desk-watch", w, Environment.ProcessId.ToString()]))
        {
            using (var p = Process.Start(exe, ["--desk-check", Path.Combine(dir, "b.txt"), "crash"])) p.WaitForExit(30_000);
            bool home = Rig.Wait(15, () => Read(w).TrimEnd().EndsWith("Default")); Thread.Sleep(500); r.Check(home && Read(w).Contains("FolderVault-"), "输密钥时程序突然崩溃：小帮手把桌面切回来了", Read(w)); see.Kill();
        }
        File.Delete(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "FolderVault", "桌面还没回来.txt")); // 刚才故意崩溃留下的记号
        if (r.Fail > 0) r.Say("    走到哪一步的记录：\r\n      " + Read(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "FolderVault", "桌面来回记录.txt")).Replace("\n", "\n      "));
    });

    public static void ByHand(Rig r)
    {
        r.Title("还要用手试的几样（自动做不了，或者要用眼睛看）");
        foreach (var x in new[]
        {
            $"用“记事本”打开 {r.Drive}\\{Bait}：应该说没有权限。",
            $"用“文件资源管理器”打开 V 盘：应该直接说“拒绝访问”，连有哪些文件都看不到。",
            "在桌面打开“文件夹保险柜”小窗口，点“取出”：全屏变暗，只剩输密钥的框。（测试用的密钥在下面）",
            "复制测试密钥再粘贴进去：10 秒后到记事本按 Ctrl+V，应该贴不出来。",
            "火狐的暂停续传：运行“3-火狐暂停续传”，按提示做。",
            "如果接了 Telegram：强行结束管家后应该收到提醒；断网一会儿再连上，漏掉的会补发。",
        }) r.Say("  □ " + x);
    }
}
