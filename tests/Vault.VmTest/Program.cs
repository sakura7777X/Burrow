using System.Diagnostics;
using System.Text;
using Vault.Core;
using Vault.Win;

namespace Vault.VmTest;

/// <summary>只在虚拟机里用的自动测试。真电脑上、或者保险柜不是测试模式时，一律不跑。</summary>
internal static class Program
{
    private static string KeyFile => Path.Combine(Rig.Home, "测试密钥-不是真的.txt");

    private static int Main(string[] a)
    {
        int code = Go(a);
        if (a is not ["--after-reboot"] && !Console.IsInputRedirected) { Console.WriteLine("\n按回车关掉这个窗口。"); Console.ReadLine(); }
        return code;
    }

    private static int Go(string[] a)
    {
        Console.OutputEncoding = Encoding.UTF8;
        var r = new Rig();
        try
        {
            if (!VmGuard.LooksLikeVm(out var pc)) { Console.WriteLine($"这台看起来是真电脑（{pc}），不跑。自动测试只能在虚拟机里做。"); return 2; }
            Process.EnterDebugMode(); // 才能模拟“强行结束管家”
            Directory.CreateDirectory(Rig.Home);
            if (!Rig.Wait(120, () => r.Status() != null))
            {
                if (a is ["--after-reboot"]) { r.Check(false, "重启后管家没有起来，重启测试停在这里"); return 1; }
                Console.WriteLine("连不上管家。请先运行 1-安装测试版.cmd。"); return 2; }
            var st = r.Status();
            if (!st["testMode"]!.GetValue<bool>()) { Console.WriteLine("这个保险柜不是测试模式（可能放过真东西），不跑。请在一台新的虚拟机里，用“1-安装测试版.cmd”来装。"); return 2; }
            r.Drive = st["drive"]!.GetValue<string>() + ":";
            Prepare(r, st["enabled"]!.GetValue<bool>());
            switch (a.FirstOrDefault())
            {
                case null: case "--all": case "--quick": All(r, a.FirstOrDefault() != "--quick"); break;
                case "--only": All(r, a.Contains("--big"), a[1].Split(',').Select(int.Parse).ToArray()); break;
                case "--resume": Resume.Go(r); break;
                case "--torture": Torture.Go(r, a.Length > 1 ? double.Parse(a[1], System.Globalization.CultureInfo.InvariantCulture) : 48); break;
                case "--reboots": Reboots.Begin(r, a.Length > 1 ? int.Parse(a[1]) : 20); break;
                case "--after-reboot": Reboots.Next(r); return 0;
                default: Console.WriteLine("不认识的选项"); return 2;
            }
        }
        catch (Exception e) { r.Check(false, "测试程序自己出错了", e.ToString()); }
        r.Say($"\r\n━━━ 通过 {r.Pass}，没过 {r.Fail}，跳过 {r.Skip} ━━━　报告在桌面：{Path.GetFileName(Rig.ReportFile)}");
        return r.Fail == 0 ? 0 : 1;
    }

    private static void Prepare(Rig r, bool enabled)
    {
        if (!enabled)
        {
            r.Key = KeyCodec.NewKey(); // 当场生成的测试密钥，和用户自己的毫无关系
            File.WriteAllText(KeyFile, new string(KeyCodec.ToHex(r.Key)));
            using var id = KeyCodec.ToIdentity(r.Key);
            using var c = r.Open();
            c.Setup(id.Recipient.ToString(), t => AgeBox.OpenBytes(t, id));
        }
        else if (File.Exists(KeyFile)) r.Key = KeyCodec.ParseHex(File.ReadAllText(KeyFile)) ?? throw new InvalidOperationException("测试密钥文件坏了");
        else throw new InvalidOperationException("这个保险柜的密钥不是本测试设的，没法测");
        r.Set(new() { ["sealDelay"] = 5 }); // 正式版是 60 秒，测试时缩短
    }

    private static void All(Rig r, bool big, int[]? only = null)
    {
        r.Say($"\r\n════ 文件夹保险柜 虚拟机测试 {DateTime.Now:yyyy-MM-dd HH:mm} ════");
        Rig.Wait(60, () => r.DriveUp);
        var steps = new (int No, Action Do)[]
        {
            (1, () => Checks.Machine(r)), (2, () => Checks.PutBait(r)), (3, () => Checks.Outsiders(r)), (4, () => Checks.Fakes(r)), (5, () => Checks.Share(r)), (6, () => Checks.VaultIsNoise(r)), (7, () => Checks.WrongKey(r)),
            (8, () => { using var s = new Site(); Checks.OneBrowser(r, true, s, big); Checks.OneBrowser(r, false, s, big); }), (9, () => Checks.NoTelegram(r)), (10, () => Checks.KillService(r)),
        };
        foreach (var (no, act) in steps) if (only == null || only.Contains(no)) act();
        Checks.ByHand(r);
        r.Say($"  测试用的密钥：在 {KeyFile}（只在这台虚拟机里有用）");
    }
}

/// <summary>下载到一半暂停、关掉浏览器、再打开继续。要人来点按钮，内容由程序核对。</summary>
internal static class Resume
{
    public static void Go(Rig r)
    {
        foreach (var fox in new[] { true, false })
            r.Section((fox ? "火狐" : "谷歌") + "：暂停续传", () =>
            {
                if (Rig.Exe(fox) == null) { r.Skipped("暂停续传", "没装这个浏览器"); return; }
                using var s = new Site { SlowBytesPerSecond = 4_000_000 };
                int seed = Random.Shared.Next(1, 1_000_000); const long size = 300_000_000; var name = $"续传{seed}.bin";
                var profile = Path.Combine(Rig.Home, "resume-" + seed);
                using (var b = r.OpenBrowser(fox, s, profile))
                {
                    b.Download(s.Link(name, size, seed));
                    Console.WriteLine("\n  浏览器正在慢慢下载一个文件。请你：\n    1. 打开浏览器的“下载”列表，点“暂停”。\n    2. 回到这里按回车。");
                    Console.ReadLine();
                }
                Console.WriteLine("  浏览器已经关掉。现在重新打开……");
                using (var b = r.OpenBrowser(fox, s, profile))
                {
                    Console.WriteLine("  请你：\n    3. 在新打开的浏览器里按 Ctrl+J，找到那个文件，点“继续”（或“恢复”“重试”）。\n    然后等着就行，下完会自动核对。");
                    s.SlowBytesPerSecond = 0;
                    r.Check(Rig.Wait(600, () => r.Row(name)?.Size == size && r.Row(name)?.State == "sealed"), "续传完并上了锁");
                    r.Check(s.Ranges.Any(x => !x.StartsWith("bytes=0-")), "确实是接着下的，不是从头来", string.Join("、", s.Ranges.Take(3)));
                    var id = r.Row(name)!.Id; r.Check(r.FetchSha(id) == Site.Sha(seed, size), "内容一个字节都没错"); r.Trash(id);
                }
            });
    }
}

/// <summary>长时间折腾：不停下载、存入、取出、删除，中途反复强行结束管家。</summary>
internal static class Torture
{
    public static void Go(Rig r, double hours) => r.Section($"折磨测试 {hours} 小时", () =>
    {
        var end = DateTime.UtcNow.AddHours(hours); var rnd = new Random(); var began = DateTime.Now;
        var asked = new HashSet<string>(); var arrived = new HashSet<string>(); int kills = 0, stores = 0, downloads = 0, verified = 0, trashed = 0, broken = 0, hiccup = 0; bool? foxNow = null; Browser? b = null;
        var expected = new Dictionary<string, (int Seed, long Size)>(); // 名字 → 应有内容。名字里也带着种子和大小，重启后照样能核对
        using var s = new Site(); var nextKill = DateTime.UtcNow.AddMinutes(3); var nextSay = DateTime.UtcNow.AddMinutes(1); var kinds = new[] { true, false }.Where(f => Rig.Exe(f) != null).ToArray();
        if (kinds.Length == 0) r.Skipped("浏览器下载", "两个浏览器都没装，只测存入和取出");
        string Name(int seed, long size) { var n = $"折磨-{seed}-{size}.bin"; expected[n] = (seed, size); return n; }
        r.Set(new() { ["trashDays"] = 0 }); // 回收站随删随清，不然两天下来会把硬盘塞满
        while (DateTime.UtcNow < end)
        {
            try
            {
                int seed = rnd.Next(1, int.MaxValue); long size = rnd.Next(6) switch { 0 => rnd.Next(1, 100), 1 => 65536L * rnd.Next(1, 20), 2 => rnd.Next(20_000_000, 200_000_000), _ => rnd.Next(1000, 5_000_000) };
                switch (rnd.Next(10))
                {
                    case <= 3 when kinds.Length > 0:
                        if (b == null || rnd.Next(25) == 0) { b?.Dispose(); b = null; foxNow = kinds[rnd.Next(kinds.Length)]; b = r.OpenBrowser(foxNow.Value, s); }
                        var dn = Name(seed, size); b.Download(s.Link(dn, size, seed)); downloads++; asked.Add(dn); Thread.Sleep(rnd.Next(100, 3000)); break;
                    case <= 6:
                    {
                        var data = new byte[Math.Min(size, 20_000_000)]; Site.Fill(seed, 0, data);
                        using var c = r.Open(); c.Store(Name(seed, data.Length), new MemoryStream(data), DateTime.UtcNow); stores++; break;
                    }
                    default:
                    {
                        var rows = r.Rows().Where(x => x.State == "sealed" && x.Name.StartsWith("折磨-")).ToList(); if (rows.Count == 0) { Thread.Sleep(500); break; }
                        var x = rows[rnd.Next(rows.Count)]; var p = Path.GetFileNameWithoutExtension(x.Name).Split(' ')[0].Split('-'); int sd = int.Parse(p[1]); long sz = long.Parse(p[2]);
                        if (r.FetchSha(x.Id) != Site.Sha(sd, sz)) { broken++; r.Check(false, "文件坏了", x.Name); }
                        if (asked.Contains(x.Name)) arrived.Add(x.Name); verified++; if (rows.Count > 40) { r.Trash(x.Id); trashed++; }
                        break;
                    }
                }
                if (DateTime.UtcNow > nextKill)
                {
                    nextKill = DateTime.UtcNow.AddMinutes(hours < 2 ? rnd.Next(1, 4) : rnd.Next(3, 15));
                    using (var p = Process.GetProcessById(Connector.ServicePid(Install.ServiceName)!.Value)) { p.Kill(); p.WaitForExit(5000); }
                    kills++; if (!Rig.Wait(90, () => r.DriveUp && r.Status()["mounted"]!.GetValue<bool>())) r.Check(false, "强行结束后 90 秒内没回来", DateTime.Now.ToString());
                }
            }
            catch (Exception e) when (e is VaultException or IOException or InvalidOperationException or System.Net.WebSockets.WebSocketException or ArgumentException or OperationCanceledException)
            {
                // 管家刚被结束时，手头那一下失败是正常的
                hiccup++; if (e is not VaultException) { try { b?.Dispose(); } catch (Exception) { } b = null; } Thread.Sleep(1000);
            }
            if (DateTime.UtcNow > nextSay)
            {
                nextSay = DateTime.UtcNow.AddMinutes(hours < 2 ? 4 : 30);
                r.Say($"  {DateTime.Now:MM-dd HH:mm}　下载 {downloads}　存入 {stores}　核对 {verified}　坏 {broken}　结束管家 {kills} 次　当时失败重来 {hiccup}　还剩 {(end - DateTime.UtcNow).TotalHours:0.0} 小时");
            }
        }
        b?.Dispose(); r.Set(new() { ["trashDays"] = 30 });
        r.Say("  时间到，把留下的全部核对一遍……"); Thread.Sleep(15_000);
        foreach (var x in r.Rows().Where(x => x.State == "sealed" && x.Name.StartsWith("折磨-")))
        {
            var p = Path.GetFileNameWithoutExtension(x.Name).Split(' ')[0].Split('-'); if (r.FetchSha(x.Id) != Site.Sha(int.Parse(p[1]), long.Parse(p[2]))) { broken++; r.Check(false, "文件坏了", x.Name); }
            if (asked.Contains(x.Name)) arrived.Add(x.Name); verified++;
        }
        if (kinds.Length > 0) r.Check(arrived.Count >= Math.Min(5, downloads / 10), "浏览器下载的也在里面，并且核对过内容", $"下了 {downloads} 个，抽到并核对了 {arrived.Count} 个；中途被强行打断的不算坏");
        r.Check(broken == 0, "文件 0 损坏", $"核对了 {verified} 次"); r.Check(kills > 0, "中途强行结束过管家", kills + " 次");
        var dumps = new[] { Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "Minidump") }.Where(Directory.Exists).SelectMany(d => Directory.GetFiles(d)).Append(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "MEMORY.DMP")).Where(f => File.Exists(f) && File.GetLastWriteTime(f) > began).ToList();
        r.Check(dumps.Count == 0, "蓝屏 0 次", string.Join("、", dumps)); r.Check(DateTime.Now - TimeSpan.FromMilliseconds(Environment.TickCount64) < began, "中途电脑没有自己重启");
        using var cl = r.Open(); var v = cl.Call("log.verify"); r.Check(v["good"]!.GetValue<bool>(), "日志前后对得上", v["message"]!.GetValue<string>());
    });
}

/// <summary>连续重启很多次，每次看 V 盘自己回来没有。</summary>
internal static class Reboots
{
    private const string Task = "FolderVaultVmTestReboot";
    private static string State => Path.Combine(Rig.Home, "reboots.txt");

    public static void Begin(Rig r, int times)
    {
        File.WriteAllText(State, $"0 {times} 0");
        var x = Rig.Run("schtasks.exe", $"/create /f /tn {Task} /sc onstart /ru SYSTEM /rl highest /tr \"\\\"{Environment.ProcessPath}\\\" --after-reboot\"");
        r.Title($"连续重启 {times} 次"); r.Check(x.Code == 0, "登记好了开机后自动接着测", x.Out);
        if (x.Code == 0) Restart(r);
    }

    public static void Next(Rig r)
    {
        if (!File.Exists(State)) { Rig.Run("schtasks.exe", $"/delete /f /tn {Task}"); return; }
        var p = File.ReadAllText(State).Split(' ').Select(int.Parse).ToArray(); int n = p[0] + 1, times = p[1], bad = p[2];
        bool ok = Rig.Wait(180, () => r.DriveUp && r.Status()["mounted"]!.GetValue<bool>()) && (r.Row(Checks.Bait) is not { State: "sealed" } row || r.FetchSha(row.Id) == Site.Sha(1, 200_000));
        if (!ok) bad++;
        r.Check(ok, $"第 {n} 次重启后，V 盘自己回来了", $"开机后 {Environment.TickCount64 / 1000} 秒");
        File.WriteAllText(State, $"{n} {times} {bad}");
        if (n < times) { Thread.Sleep(20_000); Restart(r); return; } // 留 20 秒，想停下来的人来得及关掉
        Rig.Run("schtasks.exe", $"/delete /f /tn {Task}"); File.Delete(State);
        r.Say($"\r\n━━━ 重启 {times} 次，V 盘没回来 {bad} 次 ━━━");
    }
    private static void Restart(Rig r) => Rig.Run("shutdown.exe", "/r /t 10 /c \"保险柜测试：10 秒后重启。想停下请运行 shutdown /a\"");
}
