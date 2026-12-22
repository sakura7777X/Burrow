using System.Diagnostics;
using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using Vault.Core;

[AttributeUsage(AttributeTargets.Method)] sealed class TestAttribute(string name) : Attribute { public string Name => name; }

sealed class Fail(string m) : Exception(m);

static class T
{
    public static void True(bool ok, string what) { if (!ok) throw new Fail(what); }
    public static void Eq<A>(A got, A want, string what) { if (!EqualityComparer<A>.Default.Equals(got, want)) throw new Fail($"{what}：得到 {Show(got)}，应该是 {Show(want)}"); }
    static string Show(object? o) => o is int i && i < 0 ? "0x" + i.ToString("X8") : o?.ToString() ?? "null";
    public static void Throws<E>(Action a, string what) where E : Exception { try { a(); } catch (E) { return; } throw new Fail(what + "：应该报错但没有"); }

    public static int Main(string[] args)
    {
        var tests = typeof(T).Assembly.GetTypes().SelectMany(t => t.GetMethods(BindingFlags.Static | BindingFlags.Public | BindingFlags.NonPublic))
            .Select(m => (m, a: m.GetCustomAttribute<TestAttribute>())).Where(x => x.a != null)
            .Where(x => args.Length == 0 || args.Any(f => (x.m.Name + x.a!.Name).Contains(f, StringComparison.OrdinalIgnoreCase))).ToList();
        int bad = 0; var gate = new Lock();
        Parallel.ForEach(tests, new ParallelOptions { MaxDegreeOfParallelism = 4 }, x =>
        {
            var sw = Stopwatch.StartNew(); string? err = null;
            try { x.m.Invoke(null, null); }
            catch (TargetInvocationException e) { err = e.InnerException is Fail f ? f.Message : e.InnerException!.ToString(); }
            lock (gate) { Console.WriteLine($"{(err == null ? "通过" : "没过")}  {x.a!.Name}  ({sw.ElapsedMilliseconds} ms)" + (err == null ? "" : "\n      " + err)); if (err != null) bad++; }
        });
        Console.WriteLine($"\n共 {tests.Count} 项，通过 {tests.Count - bad}，没过 {bad}");
        return bad == 0 ? 0 : 1;
    }
}

sealed class FakeTime : TimeProvider
{
    long _ticks = new DateTime(2026, 12, 23, 1, 0, 0, DateTimeKind.Utc).Ticks; long _mono = 1_000_000_000;
    public override DateTimeOffset GetUtcNow() => new(Interlocked.Read(ref _ticks), TimeSpan.Zero);
    public override long GetTimestamp() => Interlocked.Read(ref _mono);
    public override long TimestampFrequency => TimeSpan.TicksPerSecond;
    public override TimeZoneInfo LocalTimeZone { get; } = TimeZoneInfo.CreateCustomTimeZone("t", TimeSpan.FromHours(9), "t", "t");
    public void Go(double s) { Interlocked.Add(ref _ticks, (long)(s * 1e7)); Interlocked.Add(ref _mono, (long)(s * 1e7)); }
    public void SetWall(DateTime utc) => Interlocked.Exchange(ref _ticks, utc.Ticks);
}

sealed class FakeWho : ICallerResolver
{
    public const int Firefox = 100, Chrome = 200, Defender = 300, Notepad = 400, Share = 4;
    public Caller Resolve(int pid) => pid switch
    {
        Firefox or Firefox + 1 => new(CallerKind.Firefox, pid, @"C:\Program Files\Mozilla Firefox\firefox.exe", ""),
        Chrome => new(CallerKind.Chrome, pid, @"C:\Program Files\Google\Chrome\Application\chrome.exe", ""),
        Defender => new(CallerKind.Defender, pid, @"C:\ProgramData\Microsoft\Windows Defender\Platform\4.18\MsMpEng.exe", ""),
        4 => new(CallerKind.Other, 4, "", "系统或网络共享"),
        666 => throw new InvalidOperationException("认人时出错"),
        _ => new(CallerKind.Other, pid, @"C:\Windows\notepad.exe", "不在名单里"),
    };
}

/// <summary>一整套保险柜，放在临时文件夹里。可以“断电”再重来。</summary>
sealed class Rig : IDisposable
{
    public readonly string Dir = Path.Combine(Path.GetTempPath(), "fv-" + Guid.NewGuid().ToString("N")[..12]);
    public readonly FakeTime Time = new();
    public readonly byte[] Key = KeyCodec.NewKey();
    public readonly string Recipient;
    public VaultEngine E = null!; public LogBook Log = null!; public SettingsStore Set = null!; public VaultPaths P;
    public Rig(bool enabled = true)
    {
        Recipient = KeyCodec.ToIdentity(Key).Recipient.ToString();
        P = new VaultPaths(Dir); P.Create();
        Start();
        if (enabled) Set.Update(s => { s.Recipient = Recipient; s.Enabled = true; });
    }
    public void Start()
    {
        Set = new SettingsStore(Dir); T.True(Set.Load(out _), "设置读不出来");
        Log = new LogBook(P.Logs, Time);
        E = new VaultEngine(P, new FakeWho(), Log, () => Set.Current, Time);
    }
    /// <summary>突然断电：什么收尾都不做，直接从硬盘上重新开始。</summary>
    public void PowerCut() => Start();
    public void Restart() { E.Dispose(); Log.Dispose(); Start(); }

    // ── 照 WinFsp 的 fsop.c 走一遍它会怎么叫我们 ──
    public const uint GR = (uint)(Access.ReadData | Access.ReadAttributes | Access.ReadEa | Access.ReadControl | Access.Synchronize);
    public const uint GW = (uint)(Access.WriteData | Access.AppendData | Access.WriteAttributes | Access.WriteEa | Access.ReadControl | Access.Synchronize);
    public const uint DEL = (uint)Access.Delete, ATTR = (uint)(Access.ReadAttributes | Access.Synchronize);
    public (int St, OpenHandle? H) File(int pid, string name, uint access, uint how = CreateOpt.Open, uint opts = CreateOpt.NonDirectoryFile)
    {
        var path = "\\" + name; uint o = (how << 24) | opts; int st; OpenHandle? h; NodeInfo i;
        switch (how)
        {
            case CreateOpt.Create:
                st = E.Lookup(pid, "\\", out _); if (st != 0) return (st, null);
                return (E.Create(pid, path, o, access, out h, out i), h);
            case CreateOpt.Open:
                st = E.Lookup(pid, path, out _); if (st != 0) return (st, null);
                return (E.Open(pid, path, o, access, out h, out i), h);
            case CreateOpt.OpenIf:
                st = E.Lookup(pid, path, out _);
                if (st == 0) st = E.Open(pid, path, o, access, out h, out i); else h = null;
                if (st != Nt.ObjectNameNotFound) return (st, h);
                return File(pid, name, access, CreateOpt.Create, opts) is var r ? r : default;
            default:
                st = E.Lookup(pid, path, out _);
                if (st == 0) { st = E.Open(pid, path, o, access, out h, out i); if (st == 0) { st = E.Overwrite(h!, out i); if (st != 0) { E.Close(h!); h = null; } } } else h = null;
                if (st != Nt.ObjectNameNotFound || how == CreateOpt.Overwrite) return (st, h);
                return File(pid, name, access, CreateOpt.Create, opts);
        }
    }
    public void Shut(OpenHandle h, bool delete = false) { E.Cleanup(h, delete); E.Close(h); }
    public OpenHandle Ok((int St, OpenHandle? H) r, string what) { T.Eq(r.St, 0, what); return r.H!; }
    public void Write(OpenHandle h, byte[] d, long at) { T.Eq(E.Write(h, d, at, false, false, out int n, out _), 0, "写入"); T.Eq(n, d.Length, "写入长度"); }
    public int Rename(int pid, string from, string to, bool replace)
    {
        var (st, h) = File(pid, from, DEL | ATTR); if (st != 0) return st;
        st = E.Lookup(pid, "\\" + to, out _); if (st != 0 && st != Nt.ObjectNameNotFound) { Shut(h!); return st; }
        st = E.Rename(h!, "\\" + to, replace); Shut(h!); return st;
    }
    public int Delete(int pid, string name)
    {
        var (st, h) = File(pid, name, DEL | ATTR); if (st != 0) return st;
        st = E.CanDelete(h!); Shut(h!, st == 0); return st;
    }
    public (int, byte[]) ReadAll(int pid, string name)
    {
        var (st, h) = File(pid, name, GR); if (st != 0) return (st, []);
        var ms = new MemoryStream(); var buf = new byte[70000]; long at = 0;
        while (true) { st = E.Read(h!, buf, at, out int n); if (st == Nt.EndOfFile) { st = 0; break; } if (st != 0) break; ms.Write(buf, 0, n); at += n; }
        Shut(h!); return (st, ms.ToArray());
    }
    public bool Has(string name) => E.ListDirectory().Any(x => x.Name.Equals(name, StringComparison.OrdinalIgnoreCase));
    public string StateOf(string name) => E.Rows().First(r => r.Name == name && r.State != "trashed").State;
    public string IdOf(string name) => E.Rows().First(r => r.Name == name).Id;

    /// <summary>火狐的下法：先放一个空的正式名字占位，内容写到 .part，下完改名盖过去。</summary>
    public void FirefoxDownload(string name, byte[] data, Action? midway = null)
    {
        Shut(Ok(File(FakeWho.Firefox, name, GR | GW, CreateOpt.Create), "火狐占名字"));
        var part = "aB3xY9." + name + ".part";
        var h = Ok(File(FakeWho.Firefox, part, GR | GW, CreateOpt.Create), "火狐建 .part");
        int half = data.Length / 2;
        Write(h, data[..half], 0); Shut(h);
        midway?.Invoke();
        h = Ok(File(FakeWho.Firefox, part, GR | GW, CreateOpt.OpenIf), "火狐接着写");
        Write(h, data[half..], half); T.Eq(E.Flush(h, out _), 0, "刷盘"); Shut(h);
        T.Eq(Rename(FakeWho.Firefox, part, name, true), 0, "火狐改成正式名字");
    }
    /// <summary>谷歌的下法：.tmp → Unconfirmed N.crdownload → 正式名字。</summary>
    public void ChromeDownload(string name, byte[] data, Action? midway = null)
    {
        var h = Ok(File(FakeWho.Chrome, "5f1c-ab.tmp", GR | GW, CreateOpt.Create), "谷歌建 .tmp");
        Write(h, data[..(data.Length / 3)], 0); Shut(h);
        T.Eq(Rename(FakeWho.Chrome, "5f1c-ab.tmp", "Unconfirmed 7.crdownload", false), 0, "谷歌改成 .crdownload");
        midway?.Invoke();
        h = Ok(File(FakeWho.Chrome, "Unconfirmed 7.crdownload", GR | GW), "谷歌接着写");
        Write(h, data[(data.Length / 3)..], data.Length / 3); Shut(h);
        T.Eq(Rename(FakeWho.Chrome, "Unconfirmed 7.crdownload", name, false), 0, "谷歌改成正式名字");
    }
    public void SealAll() { Time.Go(61); E.Tick(); }
    public byte[] Decrypt(string id)
    {
        using var k = KeyCodec.ToIdentity(Key); using var ms = new MemoryStream(); using var f = System.IO.File.OpenRead(P.Cipher(id));
        Age.AgeEncrypt.Decrypt(f, ms, k); return ms.ToArray();
    }
    public byte[] FileKey(string id) { using var k = KeyCodec.ToIdentity(Key); return AgeBox.UnwrapFileKey(E.HeaderOf(id), k)!; }
    public static byte[] Rand(int n) => RandomNumberGenerator.GetBytes(n);
    public void Dispose() { try { Directory.Delete(Dir, true); } catch { } }
}

static class Tool
{
    public static (int Code, byte[] Out, string Err) Run(string exe, byte[]? stdin, params string[] args)
    {
        var p = new Process { StartInfo = new(exe) { RedirectStandardInput = true, RedirectStandardOutput = true, RedirectStandardError = true } };
        foreach (var a in args) p.StartInfo.ArgumentList.Add(a);
        p.Start();
        var err = p.StandardError.ReadToEndAsync();
        var w = Task.Run(() => { try { if (stdin != null) p.StandardInput.BaseStream.Write(stdin); p.StandardInput.Close(); } catch (IOException) { } });
        var ms = new MemoryStream(); p.StandardOutput.BaseStream.CopyTo(ms); p.WaitForExit(); w.Wait();
        return (p.ExitCode, ms.ToArray(), err.Result);
    }
}
