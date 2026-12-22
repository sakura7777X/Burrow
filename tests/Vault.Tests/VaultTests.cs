using System.IO.Pipes;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Vault.Core;
using static Rig;

static class VaultTests
{
    [Test("密钥换算：和官方 age-keygen 对得上，200 把随机密钥")]
    static void Keys()
    {
        for (int i = 0; i < 200; i++)
        {
            var k = KeyCodec.NewKey(); var hex = KeyCodec.ToHex(k); T.Eq(hex.Length, 64, "长度");
            T.True(KeyCodec.ParseHex(hex)!.AsSpan().SequenceEqual(k), "来回换算");
            var id = new string(KeyCodec.ToAgeIdentity(k)); using var mine = KeyCodec.ToIdentity(k); using var parsed = Age.Recipients.X25519Identity.Parse(id);
            T.Eq(parsed.Recipient.ToString(), mine.Recipient.ToString(), "两条路得到同一个投信口");
            if (i < 25) { var r = Tool.Run("age-keygen", Encoding.ASCII.GetBytes(id + "\n"), "-y"); T.Eq(r.Code, 0, r.Err); T.Eq(Encoding.ASCII.GetString(r.Out).Trim(), mine.Recipient.ToString(), "官方工具算出的投信口"); }
        }
        var key = KeyCodec.NewKey(); var s = new string(KeyCodec.ToHex(key));
        var spaced = string.Join(" ", Enumerable.Range(0, 16).Select(i => s.Substring(i * 4, 4))); T.True(KeyCodec.ParseHex(spaced)!.AsSpan().SequenceEqual(key), "带空格");
        T.True(KeyCodec.ParseHex(new string(s.ToUpperInvariant().Select(c => (char)(c + 0xFEE0)).ToArray()))!.AsSpan().SequenceEqual(key), "全角大写");
        T.True(KeyCodec.ParseHex(s[..63]) == null, "少一位"); T.True(KeyCodec.ParseHex(s + "0") == null, "多一位"); T.True(KeyCodec.ParseHex("g" + s[1..]) == null, "有错字"); T.True(KeyCodec.ParseHex("") == null, "空");
    }

    [Test("官方 age 工具能打开金库文件；各种边界大小；错的密钥打不开")]
    static void OfficialAge()
    {
        using var r = new Rig(); var idFile = Path.Combine(r.Dir, "id.txt"); File.WriteAllText(idFile, new string(KeyCodec.ToAgeIdentity(r.Key)) + "\n");
        var wrong = Path.Combine(r.Dir, "wrong.txt"); File.WriteAllText(wrong, new string(KeyCodec.ToAgeIdentity(KeyCodec.NewKey())) + "\n");
        foreach (int n in new[] { 1, 15, 16, 65535, 65536, 65537, 131072, 131073, 1_000_003 })
        {
            var d = Rand(n); r.ChromeDownload($"f{n}", d); r.SealAll(); var id = r.IdOf($"f{n}");
            var o = Tool.Run("age", null, "-d", "-i", idFile, r.P.Cipher(id)); T.Eq(o.Code, 0, o.Err); T.True(o.Out.AsSpan().SequenceEqual(d), $"{n} 字节内容一致");
            T.Eq(AgeBox.PlainSize(r.P.Cipher(id)), (long)n, "不用钥匙算大小"); T.True(Tool.Run("age", null, "-d", "-i", wrong, r.P.Cipher(id)).Code != 0, "错的密钥");
            var card = Tool.Run("age", null, "-d", "-i", idFile, r.P.NameCard(id)); T.Eq(JsonSerializer.Deserialize<NameCard>(card.Out)!.Name, $"f{n}", "名片里的文件名");
            var raw = File.ReadAllBytes(r.P.Cipher(id)); T.True(n < 32 || raw.AsSpan().IndexOf(d.AsSpan(0, 32)) < 0, "金库里找不到原文");
        }
        // 反过来：官方工具锁的，我们也能开
        var x = Rand(70000); var enc = Tool.Run("age", x, "-r", r.Recipient); using var k = KeyCodec.ToIdentity(r.Key); T.True(AgeBox.OpenBytes(enc.Out, k)!.AsSpan().SequenceEqual(x), "反向");
    }

    [Test("锁好的文件被改一个字节，就打不开，不会给出错的内容")]
    static void Tamper()
    {
        using var r = new Rig(); r.ChromeDownload("t", Rand(200_000)); r.SealAll(); var id = r.IdOf("t"); var key = r.FileKey(id);
        var b = File.ReadAllBytes(r.P.Cipher(id)); b[100_000] ^= 1; File.WriteAllBytes(r.P.Cipher(id), b);
        T.Throws<Age.AgePayloadException>(() => AgeBox.DecryptWithFileKey(new MemoryStream(b), new MemoryStream(), key), "解密");
        r.E.AddGrant(id, CallerKind.Chrome, key); T.Eq(r.ReadAll(FakeWho.Chrome, "t").Item1, Nt.UnexpectedIoError, "浏览器读被改过的");
        T.Throws<Age.AgePayloadException>(() => AgeBox.DecryptWithFileKey(new MemoryStream(b[..^5000]), new MemoryStream(), key), "被截短");
    }

    [Test("删除、30 天、放回来、重名")]
    static void Trash()
    {
        using var r = new Rig(); r.ChromeDownload("a.txt", Rand(9)); r.SealAll(); var id = r.IdOf("a.txt"); r.E.Trash(id); T.True(!r.Has("a.txt"), "V 盘里没了"); T.True(File.Exists(r.P.Cipher(id)), "还在金库");
        r.ChromeDownload("a.txt", Rand(8)); r.SealAll(); r.E.Restore(id); T.True(r.Has("a.txt") && r.Has("a (1).txt"), "放回来自动加编号");
        r.E.Trash(id); r.Time.Go(29 * 86400); r.Restart(); r.E.Tick(); T.True(File.Exists(r.P.Cipher(id)), "29 天还在"); r.Time.Go(86400 + 700); r.E.Tick(); T.True(!File.Exists(r.P.Cipher(id)) && !File.Exists(r.P.NameCard(id)), "30 天清掉");
        var other = r.IdOf("a.txt"); T.Throws<VaultException>(() => r.E.RenameByOwner(other, "a/b"), "坏名字"); T.Eq(r.E.RenameByOwner(other, "新名字.txt"), "新名字.txt", "改名"); r.Restart(); T.True(r.Has("新名字.txt"), "重启后名字还在");
        // 回收站里也只能是乱码：没下完的先上锁再放进去
        var h = r.Ok(r.File(FakeWho.Chrome, "半.crdownload", GW, CreateOpt.Create), "建"); r.Write(h, Rand(500), 0); T.Throws<VaultException>(() => r.E.Trash(r.IdOf("半.crdownload")), "还在用着不能删"); r.Shut(h);
        r.E.Trash(r.IdOf("半.crdownload")); r.E.Tick(); T.Eq(Directory.GetFiles(r.P.Staging).Length, 0, "没有明文留下");
    }

    [Test("断电：在每一个要命的瞬间断一次，重启后不丢已下好的文件、不留没登记的垃圾")]
    static void PowerCuts()
    {
        foreach (var point in new[] { "index:before-replace", "index:between", "seal:before-move", "seal:before-save", "seal:after-save", "rename:before-save", "delete:before-save", "create:before-save" })
            for (int nth = 1; nth <= 6; nth++)
            {
                using var r = new Rig(); var keep = Rand(3000); r.ChromeDownload("早就有的", keep); r.SealAll();
                var d = Rand(100_000); int hits = 0; bool done = false;
                Faults.Hook = p => { if (p == point && ++hits == nth) throw new SimulatedCrash(); };
                try { r.FirefoxDownload("新的", d); done = true; r.SealAll(); r.Shut(r.Ok(r.File(FakeWho.Firefox, "删我", GW, CreateOpt.Create), "x")); r.Delete(FakeWho.Firefox, "删我"); }
                catch (SimulatedCrash) { }
                finally { Faults.Hook = null; }
                if (hits < nth) break;
                r.PowerCut(); var where = $"{point} 第 {nth} 次";
                T.True(r.Decrypt(r.IdOf("早就有的")).AsSpan().SequenceEqual(keep), where + "：早先锁好的还在");
                T.Eq(r.E.ListDirectory().Select(x => x.Name.ToLowerInvariant()).Distinct().Count(), r.E.ListDirectory().Count, where + "：没有重名");
                r.Time.Go(90000); r.E.Tick(); r.E.Tick();
                if (done) { T.Eq(r.StateOf("新的"), "sealed", where + "：下好的最后都锁上"); T.True(r.Decrypt(r.IdOf("新的")).AsSpan().SequenceEqual(d), where + "：内容一致"); }
                foreach (var f in Directory.GetFiles(r.P.Staging)) T.True(r.E.Rows().Any(x => x.State == "partial" && f.Contains(x.Id)), where + "：暂存区多出 " + Path.GetFileName(f));
                foreach (var f in Directory.GetFiles(r.P.Vault)) T.True(r.E.Rows().Any(x => x.State == "sealed" && f.Contains(x.Id)), where + "：金库多出 " + Path.GetFileName(f));
                T.True(r.Log.Verify().Ok, where + "：日志完整");
            }
    }

    [Test("下到一半断电或重启，浏览器能接着下")]
    static void Resume()
    {
        using var r = new Rig(); var d = Rand(50_000); r.FirefoxDownload("续.bin", d, () => { r.PowerCut(); r.Time.Go(500); r.E.Tick(); r.Restart(); }); r.SealAll(); T.True(r.Decrypt(r.IdOf("续.bin")).AsSpan().SequenceEqual(d), "内容一致");
    }

    [Test("对照表坏掉：一份坏用另一份；全坏也不丢文件")]
    static void IndexLoss()
    {
        using var r = new Rig(); var d = Rand(777); r.ChromeDownload("宝贝.doc", d); r.SealAll(); var id = r.IdOf("宝贝.doc"); var main = Path.Combine(r.Dir, "index.json");
        r.E.RenameByOwner(id, "宝贝2.doc"); File.WriteAllText(main, "坏了"); r.PowerCut(); T.True(File.Exists(r.P.Cipher(id)) && r.E.Rows().Count == 1, "用上一份");
        r.E.RenameByOwner(id, "宝贝3.doc"); foreach (var f in Directory.GetFiles(r.Dir, "index.json*")) File.WriteAllText(f, "坏了"); r.PowerCut();
        T.Eq(r.E.Rows().Single().Id, id, "全坏也找得回"); T.True(r.Decrypt(id).AsSpan().SequenceEqual(d), "内容还在"); T.Eq(r.E.Rows().Single().Size, 777L, "大小算得出");
        using var k = KeyCodec.ToIdentity(r.Key); T.Eq(JsonSerializer.Deserialize<NameCard>(AgeBox.OpenBytes(File.ReadAllBytes(r.P.NameCard(id)), k)!)!.Name, "宝贝3.doc", "真名字用密钥能找回");
        File.Delete(r.P.Cipher(id)); r.Time.Go(700); r.E.Tick(); T.True(r.E.Rows().Single().Problem != null, "金库文件被删会发现"); T.True(r.Log.Latest(5).Any(x => x.Kind == "alarm"), "并且报警");
    }

    [Test("设置文件坏了，不会被当成第一次使用")]
    static void SettingsLoss()
    {
        using var r = new Rig(); var f = Path.Combine(r.Dir, "settings.json"); File.WriteAllText(f, "{"); var s = new SettingsStore(r.Dir); T.True(s.Load(out var p) && p != null && s.Current.Enabled, "用备用的一份"); File.WriteAllText(f + ".bak", "{"); File.WriteAllText(Path.Combine(r.Dir, "recipient.txt"), "{"); T.True(!new SettingsStore(r.Dir).Load(out _), "全坏要报错，不能悄悄重来");
    }

    [Test("乱来测试：几个浏览器随机下载、改名、删除、断电、重启，最后逐个核对内容")]
    static void Monkey()
    {
        Parallel.For(0, 4, seed =>
        {
            var g = new Random(seed); using var r = new Rig(); var truth = new Dictionary<string, byte[]>();
            for (int i = 0; i < 250; i++)
            {
                var name = $"文件{g.Next(12)}.bin"; var d = new byte[g.Next(1, 150_000)]; g.NextBytes(d); bool ff = g.Next(2) == 0; int me = ff ? FakeWho.Firefox : FakeWho.Chrome;
                switch (g.Next(10))
                {
                    case < 5: name = Names.Unique(name, r.Has); if (ff) r.FirefoxDownload(name, d, g.Next(5) == 0 ? r.PowerCut : null); else r.ChromeDownload(name, d); truth[name] = d; break;
                    case 5: if (truth.ContainsKey(name) && r.Delete(me, name) == 0) truth.Remove(name); break;
                    case 6: { var to = $"文件{g.Next(12)}.bin"; if (to != name && truth.ContainsKey(name) && r.Rename(me, name, to, g.Next(2) == 0) == 0) { truth[to] = truth[name]; truth.Remove(name); } break; }
                    case 7: r.SealAll(); break;
                    case 8: if (g.Next(2) == 0) r.PowerCut(); else r.Restart(); break;
                    case 9: if (truth.ContainsKey(name) && r.StateOf(name) == "sealed") { var id = r.IdOf(name); r.E.AddGrant(id, CallerKind.Chrome, r.FileKey(id)); T.True(r.ReadAll(FakeWho.Chrome, name).Item2.AsSpan().SequenceEqual(truth[name]), "授权读"); } break;
                }
            }
            r.SealAll(); r.E.Tick(); T.Eq(r.E.ListDirectory().Count, truth.Count, "数量"); foreach (var (n, d) in truth) T.True(r.Decrypt(r.IdOf(n)).AsSpan().SequenceEqual(d), "核对 " + n); T.True(r.Log.Verify().Ok, "日志完整"); T.Eq(Directory.GetFiles(r.P.Staging).Length, 0, "没有明文留下");
        });
    }

    [Test("同时来：20 个线程一起读写、列目录、封存，不出错不串内容")]
    static void Concurrent()
    {
        using var r = new Rig(); var stop = false; var tick = Task.Run(() => { while (!Volatile.Read(ref stop)) { r.Time.Go(20); r.E.Tick(); r.E.QuickTick(); } }); var all = new System.Collections.Concurrent.ConcurrentDictionary<string, byte[]>();
        Parallel.For(0, 200, new ParallelOptions { MaxDegreeOfParallelism = 20 }, i => { var d = Rand(20_000 + i); var part = $"{i}.crdownload"; var h = r.Ok(r.File(FakeWho.Chrome, part, GR | GW, CreateOpt.Create), "建"); for (int at = 0; at < d.Length; at += 4096) r.Write(h, d[at..Math.Min(d.Length, at + 4096)], at); r.Shut(h); T.Eq(r.Rename(FakeWho.Chrome, part, $"{i}.ok", false), 0, "改名"); all[$"{i}.ok"] = d; r.E.ListDirectory(); });
        Volatile.Write(ref stop, true); tick.Wait(); r.SealAll(); T.Eq(r.E.ListDirectory().Count, 200, "数量"); foreach (var (n, d) in all) T.True(r.Decrypt(r.IdOf(n)).AsSpan().SequenceEqual(d), n);
    }

    [Test("日志：合并重复敲门、按月分文件、改一个字或少一行都查得出、断电写半行能修")]
    static void Logs()
    {
        using var r = new Rig(); int start = (int)r.Log.LastSeq;
        for (int i = 0; i < 100; i++) { r.File(FakeWho.Notepad, $"n{i % 5}", GR); r.Time.Go(0.5); r.Log.Tick(); }
        T.Eq(r.Log.LastSeq, start + 1L, "一分钟内只先记一条"); r.Time.Go(15); r.Log.Tick(); T.Eq(r.Log.LastSeq, start + 2L, "满一分钟合并成一条"); T.Eq(r.Log.Latest(1)[0].Count, 99, "合并的次数");
        r.Time.Go(40 * 86400); r.Log.Event("下个月"); r.Log.Event("再一条"); T.Eq(Directory.GetFiles(r.P.Logs, "*.log").Length, 2, "分月"); T.True(r.Log.Verify().Ok, r.Log.Verify().Message);
        var f = Directory.GetFiles(r.P.Logs, "*.log").Order().First(); var lines = File.ReadAllLines(f); var good = File.ReadAllText(f);
        File.WriteAllText(f, good.Replace("拒绝", "放行").Replace("\"c\":99", "\"c\":98")); T.True(!r.Log.Verify().Ok, "改过"); File.WriteAllLines(f, lines.Where((_, i) => i != 0)); T.True(!r.Log.Verify().Ok, "少第一行"); File.WriteAllText(f, good); T.True(r.Log.Verify().Ok, "还原");
        var last = Directory.GetFiles(r.P.Logs, "*.log").Order().Last(); var t = File.ReadAllText(last); File.WriteAllText(last, t[..^40]); r.PowerCut(); T.True(r.Log.Latest(3).Any(x => x.Note?.Contains("日志") == true), "写半行会说明"); T.Eq(r.Log.Latest(1)[0].Kind, "alarm", "提醒");
        using var q = new Rig(); for (int i = 0; i < 5; i++) q.Log.Event("e" + i); var lf = Directory.GetFiles(q.P.Logs, "*.log").Single(); File.WriteAllLines(lf, File.ReadAllLines(lf)[..^2]); q.PowerCut(); T.True(q.Log.Latest(1)[0].Note!.Contains("日志少了"), "尾巴被剪掉能发现");
    }

    sealed class PlainBox : ISecretBox { public string Protect(string p) => "锁:" + p; public string? Unprotect(string p) => p[2..]; }
    sealed class FakeNet : HttpMessageHandler
    {
        public Func<string, string, (HttpStatusCode, string)> Reply = (_, _) => (HttpStatusCode.OK, "{\"ok\":true,\"result\":{}}"); public List<string> Sent = [], Urls = []; public bool Down;
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage q, CancellationToken ct) { Urls.Add(q.RequestUri!.ToString()); if (Down) throw new HttpRequestException("bot123:SECRET 断网"); var body = q.Content == null ? "" : await q.Content.ReadAsStringAsync(ct); var (c, s) = Reply(q.RequestUri!.ToString(), body); if (c == HttpStatusCode.OK && body.Length > 0) Sent.Add(JsonNode.Parse(body)!["text"]!.GetValue<string>()); return new(c) { Content = new StringContent(s) }; }
    }

    [Test("Telegram：没填就不联网；断网补发一条不漏；可隐藏文件名；令牌不进日志")]
    static void Telegram()
    {
        using var r = new Rig(); var net = new FakeNet(); using var tg = new TelegramSender(r.Log, r.Set, new PlainBox(), net, r.Time); TimeSpan Step() => tg.StepAsync(default).GetAwaiter().GetResult();
        r.Log.Event("没设置时"); for (int i = 0; i < 5; i++) Step(); T.Eq(net.Urls.Count, 0, "没填令牌不联网"); T.True(!tg.Status().Configured && tg.Status().Ok, "也不算出错");
        r.Set.Update(s => { s.TelegramTokenProtected = "锁:123456:SECRETSECRETSECRETSECRETSECRETSECR"; s.TelegramChatId = 42; s.TelegramSentSeq = r.Log.LastSeq; });
        net.Down = true; for (int i = 0; i < 500; i++) r.Log.Event("第" + i + "件", "秘密文件" + i + ".txt"); for (int i = 0; i < 8; i++) Step(); T.True(!tg.Status().Ok && tg.Status().Waiting == 500, "断网时排队"); T.True(!tg.Status().Message.Contains("SECRET"), "提示里没有令牌");
        r.Restart(); using var tg2 = new TelegramSender(r.Log, r.Set, new PlainBox(), net, r.Time); net.Down = false; int guard = 0; while (tg2.Status().Waiting > 0 && guard++ < 200) tg2.StepAsync(default).GetAwaiter().GetResult();
        var all = string.Join("\n", net.Sent); for (int i = 0; i < 500; i++) T.True(all.Contains($"第{i}件「秘密文件{i}.txt」"), $"补发第 {i} 条"); T.True(net.Sent.All(x => x.Length <= 4096), "每条不超长"); T.Eq(all.Split('\n').Length, 500, "不重复");
        r.Set.Update(s => s.TelegramHideNames = true); net.Sent.Clear(); r.Log.Event("放入文件", "日记.txt"); tg2.StepAsync(default).GetAwaiter().GetResult(); T.True(net.Sent.Single().Contains("已隐藏") && !net.Sent.Single().Contains("日记"), "隐藏文件名");
        net.Reply = (_, _) => ((HttpStatusCode)429, "{\"parameters\":{\"retry_after\":7}}"); r.Log.Event("x"); T.Eq(tg2.StepAsync(default).GetAwaiter().GetResult(), TimeSpan.FromSeconds(7), "听 Telegram 的，等 7 秒");
        net.Reply = (_, _) => (HttpStatusCode.Unauthorized, "{}"); tg2.StepAsync(default).GetAwaiter().GetResult(); int n = net.Urls.Count; for (int i = 0; i < 5; i++) tg2.StepAsync(default).GetAwaiter().GetResult(); T.Eq(net.Urls.Count, n, "令牌不对就停下等人改");
        foreach (var lf in Directory.GetFiles(r.Dir, "*", SearchOption.AllDirectories).Where(x => !x.Contains("settings.json"))) T.True(!File.ReadAllText(lf).Contains("SECRETSECRET"), "令牌泄漏到 " + lf);
    }

    sealed class Shell : IServiceShell { public bool DriveMounted => true; public string? DriveProblem => null; public string WinFspVersion => "2.2.26323"; public IReadOnlyList<string> BrowsersFound => ["firefox"]; public int Remounts; public void RemountDrive() => Remounts++; public void TrustedProgramsChanged() { } }

    [Test("小窗口和管家对话：设置、存入、取出、授权、改名、删除、错密钥、Telegram 配对")]
    static void Talk()
    {
        using var r = new Rig(false); var net = new FakeNet(); using var tg = new TelegramSender(r.Log, r.Set, new PlainBox(), net, r.Time); var shell = new Shell(); var srv = new VaultServer(r.E, r.Set, r.Log, tg, new PlainBox(), shell, r.Time);
        VaultClient Connect() { var n = "fv" + Guid.NewGuid().ToString("N"); var s = new NamedPipeServerStream(n, PipeDirection.InOut, 1, PipeTransmissionMode.Byte, PipeOptions.Asynchronous); var c = new NamedPipeClientStream(".", n, PipeDirection.InOut); var w = s.WaitForConnectionAsync(); c.Connect(3000); w.Wait(); Task.Run(() => { try { srv.Serve(s, default); } catch (IOException) { } finally { s.Dispose(); } }); return new VaultClient(c); }
        using var c = Connect(); T.Eq(c.Call("status")["enabled"]!.GetValue<bool>(), false, "一开始没启用"); T.Throws<VaultException>(() => c.Store("a", new MemoryStream(new byte[3]), null), "没启用不能存");
        T.Throws<VaultException>(() => c.Setup(r.Recipient, _ => null), "测试文件没打开不能启用"); T.Throws<VaultException>(() => c.Setup(r.Recipient, _ => "瞎编的内容，但是够长够长够长够长够长够长够长够长够长"u8.ToArray()), "瞎编内容不能启用"); T.True(!r.Set.Current.Enabled, "仍未启用");
        c.Setup(r.Recipient, t => { using var k = KeyCodec.ToIdentity(r.Key); return AgeBox.OpenBytes(t, k); }); T.True(r.Set.Current.Enabled, "启用"); T.Throws<VaultException>(() => c.Setup(new Rig(false).Recipient, _ => []), "启用后不能换投信口");
        using var c2 = Connect(); var d = Rand(3_000_000); T.Eq(c2.Store("大文件.bin", new MemoryStream(d), DateTime.UtcNow), "大文件.bin", "存"); T.Eq(c2.Store("大文件.bin", new MemoryStream(d), null), "大文件 (1).bin", "重名");
        var rows = c.List(out _); var id = rows.First(x => x.Name == "大文件.bin").Id; T.Eq(rows.First().State, "sealed", "存完已经锁好"); T.Eq(Directory.GetFiles(r.P.Staging, "*.in").Length, 0, "不留中间文件");
        T.Throws<VaultException>(() => c.Fetch(id, new byte[16], Stream.Null), "没输密钥不能取");
        Unlocked Unlock(VaultClient x, string why, params string[] ids) { var q = x.AskAuth(why, ids); T.True(Unlocked.Try(KeyCodec.NewKey(), q.Challenge, q.Headers) == null, "错的密钥解不开题"); var u = Unlocked.Try(r.Key, q.Challenge, q.Headers)!; x.AnswerAuth(u); return u; }
        var u = Unlock(c, "fetch", id); var ms = new MemoryStream(); T.Eq(c.Fetch(id, u.FileKeys[id], ms).Name, "大文件.bin", "取"); T.True(ms.ToArray().AsSpan().SequenceEqual(d), "取出一字不差");
        T.Throws<VaultException>(() => c.Fetch(rows.Last(x => x.Id != id).Id, u.FileKeys[id], Stream.Null), "没选中的不能顺便取"); T.Throws<VaultException>(() => c.Call("rename", new() { ["id"] = id, ["name"] = "x" }), "取的密钥不能拿来改名");
        var g = Unlock(c, "grant", id); c.Call("grant", new() { ["id"] = id, ["browser"] = "firefox", ["fileKey"] = Convert.ToBase64String(g.FileKeys[id]) }); T.True(r.ReadAll(FakeWho.Firefox, "大文件.bin").Item2.AsSpan().SequenceEqual(d), "授权后火狐能读"); T.Eq(c.List(out _).First(x => x.Id == id).GrantBrowser, "firefox", "列表显示授权"); c.Call("revoke", new() { ["id"] = id }); T.Eq(r.ReadAll(FakeWho.Firefox, "大文件.bin").Item1, Nt.AccessDenied, "收回");
        Unlock(c, "rename", id); c.Call("rename", new() { ["id"] = id, ["name"] = "改了.bin" }); T.Throws<VaultException>(() => c.Call("rename", new() { ["id"] = id, ["name"] = "再改.bin" }), "一次密钥只管一次改名");
        T.Throws<VaultException>(() => c.Call("delete", new() { ["ids"] = new JsonArray(id) }), "没密钥不能删"); Unlock(c, "delete", id); c.Call("delete", new() { ["ids"] = new JsonArray(id) }); T.True(!r.Has("改了.bin"), "删了"); c.Call("restore", new() { ["id"] = id }); T.True(r.Has("改了.bin"), "放回来");
        for (int i = 0; i < 5; i++) { c.AskAuth("fetch", [id]); T.Throws<VaultException>(() => c.Call("auth.finish", new() { ["proof"] = Convert.ToBase64String(new byte[32]) }), "错的证明"); } T.True(r.Log.Latest(3).Any(x => x.Kind == "alarm" && x.Op.Contains("连续输错 5 次")), "输错 5 次报警");
        T.Throws<VaultException>(() => c.Call("settings.set", new() { ["grantMinutes"] = 60 }), "改设置要密钥"); Unlock(c, "settings"); c.Call("settings.set", new() { ["grantMinutes"] = 5, ["drive"] = "W", ["extra"] = new JsonArray(@"D:\x\firefox.exe", @"D:\x\evil.exe") }); T.Eq(r.Set.Current.GrantMinutes, 5, "改了"); T.Eq(shell.Remounts, 1, "换盘符"); T.Eq(r.Set.Current.ExtraBrowsers.Count, 1, "只收浏览器");
        string code = ""; net.Reply = (url, _) => url.Contains("getMe") ? (HttpStatusCode.OK, "{\"result\":{\"username\":\"my_bot\"}}") : (HttpStatusCode.OK, "{\"result\":[{\"message\":{\"text\":\"999\",\"chat\":{\"id\":1,\"type\":\"private\",\"first_name\":\"坏人\"}}}" + (code == "" ? "" : ",{\"message\":{\"text\":\"" + code + "\",\"chat\":{\"id\":77,\"type\":\"private\",\"first_name\":\"我\"}}}") + "]}");
        Unlock(c, "settings"); T.Throws<VaultException>(() => c.Call("telegram.token", new() { ["token"] = "不是令牌" }), "怪令牌"); Unlock(c, "settings"); var tk = c.Call("telegram.token", new() { ["token"] = "123456789:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" }); T.Eq(tk["bot"]!.GetValue<string>(), "my_bot", "机器人名"); T.Eq(c.Call("telegram.pair")["found"]!.GetValue<bool>(), false, "别人发的数字不认"); code = tk["code"]!.GetValue<string>(); T.Eq(c.Call("telegram.pair")["name"]!.GetValue<string>(), "我", "配对"); T.Eq(r.Set.Current.TelegramChatId, 77L, "记下对话");
        T.Eq(c.Call("log.verify")["good"]!.GetValue<bool>(), true, "日志"); T.Throws<VaultException>(() => c.Call("乱七八糟"), "不认识的请求"); T.Eq(c.Call("status")["sealed"]!.GetValue<int>(), 2, "还能继续用");
    }

    [Test("存到一半断开：不留残余")]
    static void StoreAbort() { using var r = new Rig(); var s = r.E.BeginStore("x", null); s.Write(Rand(1000)); s.Dispose(); r.E.Tick(); T.Eq(Directory.GetFiles(r.P.Staging).Length, 0, "清掉"); T.Eq(r.E.Rows().Count, 0, "没登记"); }

    [Test("名字处理：重名编号、超长、保留名")]
    static void NameRules()
    {
        T.Eq(Names.Unique("a.tar.gz", n => n is "a.tar.gz" or "a.tar (1).gz"), "a.tar (2).gz", "编号"); T.True(Names.Unique(new string('长', 250) + ".pdf", n => !n.Contains('(')).Length <= 255, "超长"); T.True(Names.IsValid(Names.Sanitize("a/b:c?.txt ")), "清理"); T.True(Names.IsValid(Names.Sanitize("CON.txt")), "保留名"); T.True(Names.IsValid(Names.Sanitize("...")), "全是点");
    }
}

static class MoreTests
{
    [Test("设置全坏时，靠单独存的投信口救回来；连它也没了就停住，不许重新设密钥")]
    static void SlotRescue()
    {
        using var r = new Rig(); foreach (var f in Directory.GetFiles(r.Dir, "settings.json*")) File.WriteAllText(f, "{");
        var s = new SettingsStore(r.Dir); T.True(s.Load(out var p) && p != null && s.Current.Enabled && s.Current.Recipient == r.Recipient, "救回投信口");
        File.WriteAllText(Path.Combine(r.Dir, "recipient.txt"), "坏"); s = new SettingsStore(r.Dir); T.True(!s.Load(out _) && s.Broken, "全坏"); T.Throws<VaultException>(() => s.Update(x => x.Enabled = true), "不许改");
    }
}
