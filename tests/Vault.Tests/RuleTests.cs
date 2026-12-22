using System.Text;
using Vault.Core;
using static Rig;

static class RuleTests
{
    static readonly int D = Nt.AccessDenied;

    [Test("陌生程序：看、读、写、建、删、改名全部拒绝，连“有没有这个文件”也问不出来")]
    static void Strangers()
    {
        using var r = new Rig();
        r.FirefoxDownload("a.pdf", Rand(1000));
        foreach (int pid in new[] { FakeWho.Notepad, 0, 4, 666, 99999 })
        {
            foreach (var name in new[] { "a.pdf", "没有的.txt" })
            {
                T.Eq(r.File(pid, name, ATTR).St, D, $"{pid} 看属性 {name}");
                T.Eq(r.File(pid, name, GR).St, D, $"{pid} 读 {name}");
                T.Eq(r.File(pid, name, GW).St, D, $"{pid} 写 {name}");
                T.Eq(r.File(pid, name, DEL).St, D, $"{pid} 删 {name}");
                foreach (uint how in new uint[] { 0, 1, 2, 3, 4, 5 }) T.Eq(r.File(pid, name, GR | GW, how).St, D, $"{pid} 方式{how} {name}");
            }
            T.Eq(r.E.Lookup(pid, "\\", out _), D, "列目录");
            T.Eq(r.E.Open(pid, "\\", CreateOpt.Open << 24, 1, out _, out _), D, "打开 V 盘");
            T.Eq(r.E.Create(pid, "\\x", CreateOpt.Create << 24, GW, out _, out _), D, "直接新建");
        }
        r.SealAll();
        T.Eq(r.ReadAll(FakeWho.Notepad, "a.pdf").Item1, D, "上锁后陌生程序读");
    }

    [Test("火狐下载：空文件占位、.part、改名盖过去、60 秒后上锁，锁后自己也读不了")]
    static void Firefox()
    {
        using var r = new Rig(); var data = Rand(300_000);
        r.FirefoxDownload("报告.pdf", data, () => { r.Time.Go(3600); r.E.Tick(); T.Eq(r.StateOf("报告.pdf"), "partial", "下大文件时占位的空文件不能被锁"); });
        T.Eq(r.E.ListDirectory().Count, 1, "只剩正式文件");
        T.True(r.ReadAll(FakeWho.Firefox, "报告.pdf").Item2.AsSpan().SequenceEqual(data), "刚下完自己能读");
        r.Time.Go(59); r.E.Tick(); T.Eq(r.StateOf("报告.pdf"), "waiting", "59 秒还没锁");
        r.Time.Go(1.5); r.E.Tick(); T.Eq(r.StateOf("报告.pdf"), "sealed", "60 秒后锁上");
        T.Eq(r.ReadAll(FakeWho.Firefox, "报告.pdf").Item1, D, "锁后火狐读不了");
        T.Eq(r.File(FakeWho.Firefox, "报告.pdf", ATTR).St, 0, "锁后还能看见名字");
        T.True(r.Decrypt(r.IdOf("报告.pdf")).AsSpan().SequenceEqual(data), "用密钥解开后一字不差");
        T.Eq(Directory.GetFiles(r.P.Staging).Length, 0, "明文已清掉");
    }

    [Test("谷歌下载：.tmp → .crdownload → 正式名字，60 秒后上锁")]
    static void Chrome()
    {
        using var r = new Rig(); var data = Rand(200_001);
        r.ChromeDownload("b.zip", data, () => { r.Time.Go(7200); r.E.Tick(); T.True(r.Has("Unconfirmed 7.crdownload"), "暂停两小时也不锁"); });
        r.SealAll();
        T.True(r.Decrypt(r.IdOf("b.zip")).AsSpan().SequenceEqual(data), "内容一致");
        T.Eq(r.ReadAll(FakeWho.Chrome, "b.zip").Item1, D, "锁后谷歌读不了");
    }

    [Test("两个浏览器互不相干：不能读、改、删对方没封存的文件")]
    static void CrossBrowser()
    {
        using var r = new Rig(); r.FirefoxDownload("f.txt", Rand(100));
        T.Eq(r.ReadAll(FakeWho.Chrome, "f.txt").Item1, D, "谷歌读火狐的");
        T.Eq(r.File(FakeWho.Chrome, "f.txt", GW).St, D, "谷歌写火狐的");
        T.Eq(r.Delete(FakeWho.Chrome, "f.txt"), D, "谷歌删火狐的");
        T.Eq(r.Rename(FakeWho.Chrome, "f.txt", "g.txt", false), D, "谷歌改名火狐的");
        T.Eq(r.File(FakeWho.Chrome, "f.txt", GR | GW, CreateOpt.OverwriteIf).St, D, "谷歌覆盖火狐的");
        r.Shut(r.Ok(r.File(FakeWho.Chrome, "c.txt", GR | GW, CreateOpt.Create), "谷歌建自己的"));
        T.Eq(r.Rename(FakeWho.Chrome, "c.txt", "f.txt", true), D, "谷歌改名盖掉火狐的");
        T.Eq(r.ReadAll(FakeWho.Firefox + 1, "f.txt").Item1, 0, "火狐重启后（进程号变了）仍认得自己的");
    }

    [Test("自带杀毒：能读没封存的，不能写、删、建；封存后读不了")]
    static void Defender()
    {
        using var r = new Rig(); r.ChromeDownload("d.exe", Rand(500));
        T.Eq(r.ReadAll(FakeWho.Defender, "d.exe").Item1, 0, "杀毒读");
        T.Eq(r.File(FakeWho.Defender, "d.exe", GW).St, D, "杀毒写");
        T.Eq(r.Delete(FakeWho.Defender, "d.exe"), D, "杀毒删");
        T.Eq(r.File(FakeWho.Defender, "n", GW, CreateOpt.Create).St, D, "杀毒建");
        r.SealAll();
        T.Eq(r.ReadAll(FakeWho.Defender, "d.exe").Item1, D, "封存后杀毒读");
        T.Eq(r.File(FakeWho.Defender, "d.exe", ATTR).St, 0, "封存后杀毒看名字");
    }

    [Test("已封存的文件：六种打开方式、改名、覆盖、删除都动不了它")]
    static void SealedImmutable()
    {
        using var r = new Rig(); var data = Rand(1234); r.FirefoxDownload("s.txt", data); r.SealAll();
        foreach (uint how in new uint[] { 0, 3, 4, 5 }) T.Eq(r.File(FakeWho.Firefox, "s.txt", GR | GW, how).St, D, "方式 " + how);
        T.Eq(r.File(FakeWho.Firefox, "s.txt", GW, CreateOpt.Create).St, Nt.ObjectNameCollision, "新建同名要报“已存在”，浏览器才会自动换名字");
        T.Eq(r.File(FakeWho.Firefox, "S.TXT", GW, CreateOpt.Create).St, Nt.ObjectNameCollision, "大小写不同也算同名");
        T.Eq(r.Delete(FakeWho.Firefox, "s.txt"), D, "删");
        T.Eq(r.Rename(FakeWho.Firefox, "s.txt", "t.txt", true), D, "改名");
        // 只要求“看属性”，却夹带“关掉就删”
        T.Eq(r.File(FakeWho.Firefox, "s.txt", ATTR, CreateOpt.Open, CreateOpt.DeleteOnClose).St, D, "夹带删除");
        // 要求看属性，但方式是覆盖
        T.Eq(r.File(FakeWho.Firefox, "s.txt", ATTR, CreateOpt.Overwrite).St, D, "夹带覆盖");
        r.Shut(r.Ok(r.File(FakeWho.Firefox, "new.txt", GR | GW, CreateOpt.Create), "建"));
        T.Eq(r.Rename(FakeWho.Firefox, "new.txt", "s.txt", true), D, "改名盖掉已封存");
        T.True(r.Decrypt(r.IdOf("s.txt")).AsSpan().SequenceEqual(data), "内容没变");
    }

    [Test("只看属性的句柄不能拿来读、写、删、改名")]
    static void MetaHandle()
    {
        using var r = new Rig(); r.FirefoxDownload("m.txt", Rand(10));
        var h = r.Ok(r.File(FakeWho.Firefox, "m.txt", ATTR), "开");
        T.Eq(r.E.Read(h, new byte[5], 0, out _), D, "读"); T.Eq(r.E.Write(h, new byte[5], 0, false, false, out _, out _), D, "写");
        T.Eq(r.E.SetSize(h, 0, false, out _), D, "截断"); T.Eq(r.E.CanDelete(h), D, "删"); T.Eq(r.E.Rename(h, "\\q", true), D, "改名");
        r.E.Cleanup(h, true); r.E.Close(h); T.True(r.Has("m.txt"), "即使系统说要删，没有删除权的句柄也删不掉");
    }

    [Test("封存前开着的句柄：没关就不封存；带删除权的句柄在封存后也失效")]
    static void HandleAcrossSeal()
    {
        using var r = new Rig(); r.FirefoxDownload("h.txt", Rand(10));
        var h = r.Ok(r.File(FakeWho.Firefox, "h.txt", GR | DEL), "开"); r.Time.Go(500); r.E.Tick();
        T.Eq(r.StateOf("h.txt"), "waiting", "开着就不锁");
        r.E.Cleanup(h, false); r.SealAll(); T.Eq(r.StateOf("h.txt"), "sealed", "句柄关了（即使系统还没彻底释放）就能锁");
        T.Eq(r.E.Read(h, new byte[5], 0, out _), D, "老句柄再读"); T.Eq(r.E.Rename(h, "\\z", true), D, "老句柄改名"); r.E.Close(h);
    }

    [Test("只看属性不会耽误封存")]
    static void AttrDoesNotBlock()
    {
        using var r = new Rig(); r.FirefoxDownload("x.txt", Rand(10)); var h = r.Ok(r.File(FakeWho.Firefox, "x.txt", ATTR), "开");
        r.SealAll(); T.Eq(r.StateOf("x.txt"), "sealed", "已封存"); r.Shut(h);
    }

    [Test("上传授权：只对那一个文件、那一种浏览器、10 分钟；到期后开着的也读不了；改系统时间没用")]
    static void Grants()
    {
        using var r = new Rig(); var a = Rand(200_000); r.FirefoxDownload("a.bin", a); r.FirefoxDownload("b.bin", Rand(10)); r.SealAll();
        var id = r.IdOf("a.bin");
        T.Throws<VaultException>(() => r.E.AddGrant(id, CallerKind.Firefox, Rand(16)), "错的文件钥匙");
        r.E.AddGrant(id, CallerKind.Firefox, r.FileKey(id));
        var (st, got) = r.ReadAll(FakeWho.Firefox, "a.bin"); T.Eq(st, 0, "授权后能读"); T.True(got.AsSpan().SequenceEqual(a), "内容一致");
        T.Eq(r.ReadAll(FakeWho.Chrome, "a.bin").Item1, D, "另一种浏览器"); T.Eq(r.ReadAll(FakeWho.Firefox, "b.bin").Item1, D, "另一个文件");
        T.Eq(r.ReadAll(FakeWho.Notepad, "a.bin").Item1, D, "陌生程序"); T.Eq(r.ReadAll(FakeWho.Defender, "a.bin").Item1, D, "杀毒");
        T.Eq(r.File(FakeWho.Firefox, "a.bin", GW).St, D, "授权不含写"); T.Eq(r.Delete(FakeWho.Firefox, "a.bin"), D, "授权不含删");
        var h = r.Ok(r.File(FakeWho.Firefox, "a.bin", GR), "开着");
        T.Eq(r.E.Read(h, new byte[10], 190_000, out int n), 0, "随便跳着读"); T.Eq(n, 10, "读到");
        r.Time.SetWall(new DateTime(2020, 1, 1, 0, 0, 0, DateTimeKind.Utc)); // 有人把系统时间往回拨
        r.Time.Go(599); T.Eq(r.E.Read(h, new byte[10], 0, out _), 0, "差 1 秒还能读");
        r.Time.Go(1.1); T.Eq(r.E.Read(h, new byte[10], 0, out _), D, "到点，开着的也读不了");
        T.Eq(r.ReadAll(FakeWho.Firefox, "a.bin").Item1, D, "到点后重新打开");
        r.E.QuickTick(); r.Shut(h);
        r.E.AddGrant(id, CallerKind.Firefox, r.FileKey(id)); h = r.Ok(r.File(FakeWho.Firefox, "a.bin", GR), "再授权");
        r.E.RevokeGrant(id); T.Eq(r.E.Read(h, new byte[10], 0, out _), D, "提前收回立刻生效"); r.Shut(h);
        r.E.AddGrant(id, CallerKind.Firefox, r.FileKey(id)); r.Restart(); T.Eq(r.ReadAll(FakeWho.Firefox, "a.bin").Item1, D, "管家重启后授权作废");
    }

    [Test("没设好密钥之前，浏览器放不进东西")]
    static void NotEnabled() { using var r = new Rig(false); T.Eq(r.File(FakeWho.Firefox, "a", GW, CreateOpt.Create).St, D, "放入"); }

    [Test("不许建子文件夹、不许奇怪的名字、不许附带流")]
    static void Weird()
    {
        using var r = new Rig();
        T.Eq(r.E.Create(FakeWho.Firefox, "\\dir", (CreateOpt.Create << 24) | CreateOpt.DirectoryFile, GW, out _, out _), D, "建文件夹");
        T.Eq(r.E.Create(FakeWho.Firefox, "\\a\\b", CreateOpt.Create << 24, GW, out _, out _), Nt.ObjectPathNotFound, "子路径");
        T.Eq(r.E.Create(FakeWho.Firefox, "\\a:Zone.Identifier", CreateOpt.Create << 24, GW, out _, out _), Nt.ObjectNameInvalid, "附带流");
        T.Eq(r.E.Lookup(FakeWho.Firefox, "\\a:s", out _), Nt.ObjectNameInvalid, "附带流查询");
        foreach (var n in new[] { "con", "nul.txt", "a.", "a ", "..", "a*b" }) T.Eq(r.E.Create(FakeWho.Firefox, "\\" + n, CreateOpt.Create << 24, GW, out _, out _), Nt.ObjectNameInvalid, n);
    }

    [Test("浏览器取消下载：能删自己的，明文会清掉")]
    static void Cancel()
    {
        using var r = new Rig(); r.Shut(r.Ok(r.File(FakeWho.Firefox, "c.iso", GW, CreateOpt.Create), "占位"));
        var h = r.Ok(r.File(FakeWho.Firefox, "c.iso.part", GW, CreateOpt.Create), "部分"); r.Write(h, Rand(5000), 0); r.Shut(h);
        T.Eq(r.Delete(FakeWho.Firefox, "c.iso.part"), 0, "删 part"); T.Eq(r.Delete(FakeWho.Firefox, "c.iso"), 0, "删占位"); r.E.Tick();
        T.Eq(r.E.ListDirectory().Count, 0, "列表空"); T.Eq(Directory.GetFiles(r.P.Staging).Length, 0, "暂存空");
    }

    [Test("0 字节和 .tmp 文件放满一天后才锁")]
    static void SoftHold()
    {
        using var r = new Rig(); r.Shut(r.Ok(r.File(FakeWho.Chrome, "空.txt", GW, CreateOpt.Create), "空"));
        var h = r.Ok(r.File(FakeWho.Chrome, "真的.tmp", GW, CreateOpt.Create), "tmp"); r.Write(h, Rand(5), 0); r.Shut(h);
        r.Time.Go(80000); r.E.Tick(); T.Eq(r.StateOf("真的.tmp"), "waiting", "没满一天"); r.Time.Go(7000); r.E.Tick();
        T.Eq(r.StateOf("空.txt"), "sealed", "空文件"); T.Eq(r.StateOf("真的.tmp"), "sealed", "tmp"); T.Eq(r.Decrypt(r.IdOf("空.txt")).Length, 0, "空的解开还是空的");
    }

    [Test("写入的各种姿势：追加、受限写、跳着写、截断")]
    static void Writes()
    {
        using var r = new Rig(); var h = r.Ok(r.File(FakeWho.Chrome, "w", GR | GW, CreateOpt.Create), "建");
        r.Write(h, "hello"u8.ToArray(), 0); r.E.Write(h, "!!"u8, 0, true, false, out _, out var i); T.Eq(i.Size, 7L, "追加后大小");
        r.E.Write(h, "ABCDEFGH"u8, 5, false, true, out int n, out i); T.Eq(n, 2, "受限写只写到尾"); T.Eq(i.Size, 7L, "大小不变");
        r.E.Write(h, "x"u8, 100, false, true, out n, out _); T.Eq(n, 0, "受限写超出尾"); r.Write(h, "Z"u8.ToArray(), 9); T.Eq(r.E.GetInfo(h, out i), 0, "查"); T.Eq(i.Size, 10L, "跳着写");
        r.E.SetSize(h, 4096, true, out i); T.Eq(i.Size, 10L, "只预留空间不改大小"); r.E.SetSize(h, 3, true, out i); T.Eq(i.Size, 3L, "预留比现在小就截断");
        r.E.SetSize(h, 20, false, out i); T.Eq(i.Size, 20L, "拉长"); r.Shut(h);
        T.True(r.ReadAll(FakeWho.Chrome, "w").Item2.AsSpan(0, 3).SequenceEqual("hel"u8), "内容");
    }

    [Test("认人：位置、签名、发布者三样都要对；改名冒充、超时、出错都拒绝")]
    static void Identify()
    {
        var p = new FakeProcs(); var s = new FakeSigs(); var tr = new TrustedPrograms { ProgramFiles = @"C:\Program Files", ProgramFilesX86 = @"C:\Program Files (x86)", ProgramData = @"C:\ProgramData" };
        var c = new CallerResolver(p, s, tr, TimeSpan.FromMilliseconds(200));
        CallerKind K(int pid, string path, string? pub, long start = 1) { p.Map[pid] = (path, start); s.Map[path] = pub; return c.Resolve(pid).Kind; }
        const string FF = @"C:\Program Files\Mozilla Firefox\firefox.exe", GC = @"C:\Program Files\Google\Chrome\Application\chrome.exe";
        T.Eq(K(10, FF, "Mozilla Corporation"), CallerKind.Firefox, "真火狐"); T.Eq(K(11, @"\\?\c:\program files\google\chrome\application\CHROME.exe", "Google LLC"), CallerKind.Chrome, "真谷歌（大小写和前缀）");
        T.Eq(K(12, @"C:\Users\me\firefox.exe", "Mozilla Corporation"), CallerKind.Other, "位置不对"); T.Eq(K(13, @"C:\Users\me\Desktop\firefox.exe", null), CallerKind.Other, "改名冒充");
        T.Eq(K(14, @"C:\Program Files\..\Users\Mozilla Firefox\firefox.exe", "Mozilla Corporation"), CallerKind.Other, "绕路径");
        T.Eq(K(15, @"C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.1-0\MsMpEng.exe", "Microsoft Corporation"), CallerKind.Defender, "杀毒");
        T.Eq(K(16, @"C:\ProgramData\Microsoft\Windows Defender\Platform\x\y\MsMpEng.exe", "Microsoft Corporation"), CallerKind.Other, "多一层目录");
        s.Stamps[FF] = "v2"; T.Eq(K(20, FF, null, 5), CallerKind.Other, "位置对但签名坏了"); s.Stamps[FF] = "v3"; T.Eq(K(21, FF, "Evil Inc", 5), CallerKind.Other, "发布者不对");
        T.Eq(c.Resolve(10).Kind, CallerKind.Firefox, "早先认过的进程不受影响");
        s.Stamps[GC] = "slow"; s.Delay = 1000; T.Eq(K(22, GC, "Google LLC"), CallerKind.Other, "超时先拒绝"); Thread.Sleep(1100); T.Eq(c.Resolve(22).Kind, CallerKind.Chrome, "验完以后再来就认得");
        T.Eq(K(10, @"C:\evil.exe", null, 99), CallerKind.Other, "进程号被别人接着用（启动时间不同）");
        T.Eq(c.Resolve(0).Kind, CallerKind.Other, "0 号"); T.Eq(c.Resolve(4).Kind, CallerKind.Other, "4 号（网络共享）"); T.Eq(c.Resolve(12345).Kind, CallerKind.Other, "查不到");
        tr.Extra = [@"D:\tools\firefox.exe", @"D:\tools\evil.exe"]; c.Clear(); s.Delay = 0; T.Eq(K(30, @"D:\tools\firefox.exe", "Mozilla Corporation"), CallerKind.Firefox, "自己加的位置"); T.Eq(K(31, @"D:\tools\evil.exe", "Mozilla Corporation"), CallerKind.Other, "加了别的程序也没用");
    }
    sealed class FakeProcs : IProcessProbe { public Dictionary<int, (string, long)> Map = []; public bool TryGet(int pid, out string path, out long start) { bool ok = Map.TryGetValue(pid, out var v); (path, start) = ok ? v : ("", 0); return ok; } }
    sealed class FakeSigs : ISignatureProbe { public Dictionary<string, string?> Map = [], Stamps = []; public int Delay; public string? VerifiedPublisher(string p) { var v = Map[p]; if (Delay > 0) Thread.Sleep(Delay); return v; } public string? Stamp(string p) => Stamps.GetValueOrDefault(p) ?? "v1"; }
}
