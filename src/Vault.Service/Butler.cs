using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using Fsp;
using Vault.Core;
using Vault.Win;

namespace Vault.Service;

/// <summary>管家本体：开 V 盘、上锁、记日志、回应小窗口、发 Telegram。任何一样出问题都不连累其他。</summary>
public sealed class Butler : IServiceShell, IDisposable
{
    private readonly VaultPaths _paths;
    private readonly string _installDir, _pipeName;
    private readonly bool _dev;
    private readonly SettingsStore _settings;
    private readonly LogBook _log;
    private readonly VaultEngine? _engine;
    private readonly TelegramSender _telegram;
    private readonly DpapiBox _box = new();
    private readonly TrustedPrograms _trusted;
    private readonly CallerResolver _callers;
    private readonly ProcessProbe _procs = new();
    private readonly CancellationTokenSource _stop = new();
    private readonly List<Thread> _threads = [];
    private readonly Lock _mountLock = new();
    private readonly ManualResetEventSlim _mountNow = new(true);
    private VaultServer? _server;
    private FileSystemHost? _host;
    private VaultFs? _fs;                 // WinFsp 只弱引用它，必须一直拿着
    private volatile bool _mounted;
    private volatile string? _problem;
    private string? _lastLoggedProblem;
    private bool _dllLoaded;

    public Butler(string dataDir, string installDir, string pipeName = Wire.PipeName, bool dev = false, bool testMode = false)
    {
        _installDir = installDir; _pipeName = pipeName; _dev = dev;
        _paths = new VaultPaths(dataDir);
        LockDown(dataDir, dev);
        _paths.Create();

        _settings = new SettingsStore(dataDir);
        bool settingsOk = _settings.Load(out var settingsProblem);
        // 自动测试模式：只有全新的、还没设过密钥的保险柜才能打开
        if (testMode && settingsOk && !_settings.Current.Enabled) _settings.Update(s => s.TestMode = true);
        _log = new LogBook(_paths.Logs) { Trace = m => Program.Note(m) };
        ReportLastExit();
        if (settingsProblem != null) _log.Alarm(settingsProblem);

        _trusted = new TrustedPrograms
        {
            ProgramFiles = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
            ProgramFilesX86 = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86),
            ProgramData = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
            Extra = _settings.Current.ExtraBrowsers,
        };
        _callers = new CallerResolver(_procs, new SignatureProbe(), _trusted);
        _telegram = new TelegramSender(_log, _settings, _box);

        if (!settingsOk) _problem = "设置文件坏了，V 盘没有打开。文件都还在，用钥匙工具可以取出来";
        else _engine = new VaultEngine(_paths, _callers, _log, () => _settings.Current);

        CheckFingerprint();
    }

    /// <summary>卸载前的收尾。只要里面还有任何文件（包括回收站），就原样留着。</summary>
    public static void Goodbye(string dataDir)
    {
        if (!Directory.Exists(dataDir)) return;
        LockDown(dataDir, false);
        var paths = new VaultPaths(dataDir);
        var settings = new SettingsStore(dataDir);
        if (!settings.Load(out _)) return;
        using var log = new LogBook(paths.Logs);
        int left;
        using (var e = new VaultEngine(paths, new Nobody(), log, () => settings.Current))
        {
            if (settings.Current.Recipient != null)
                foreach (var r in e.Rows().Where(r => r.State is not ("sealed" or "trashed")))
                    try { e.SealNow(r.Id); } catch (VaultException x) { log.Alarm("卸载前没能上锁", r.Name, x.Message); }
            e.Tick();
            left = e.Rows().Count;
        }
        log.Event("卸载前收尾", note: left == 0 ? "保险柜是空的，一起清掉" : $"还有 {left} 个文件，都留在金库里");
        if (left > 0) return;
        log.Dispose();
        foreach (var name in new[] { "staging", "vault", "logs" }) { var d = Path.Combine(dataDir, name); if (Directory.Exists(d)) Directory.Delete(d, true); }
        foreach (var f in Directory.GetFiles(dataDir)) File.Delete(f);
        if (!Directory.EnumerateFileSystemEntries(dataDir).Any()) Directory.Delete(dataDir);
    }
    private sealed class Nobody : ICallerResolver { public Caller Resolve(int pid) => new(CallerKind.Other, pid, "", ""); }

    public void Start()
    {
        if (_engine != null)
        {
            _server = new VaultServer(_engine, _settings, _log, _telegram, _box, this);
            Run("开盘", MountLoop);
            Run("上锁", SealLoop);
            Run("到期检查", QuickLoop);
        }
        Run("小窗口接待", PipeLoop);
        Run("Telegram", TelegramLoop);
    }

    private void Run(string name, Action body)
    {
        var t = new Thread(() =>
        {
            while (!_stop.IsCancellationRequested)
            {
                try { body(); }
                catch (OperationCanceledException) { }
                catch (Exception e)
                {
                    // 某一样活儿出错：记下来，歇几秒重来，不让整个管家倒下
                    _log.Alarm($"“{name}”出错，5 秒后重来", note: e.GetType().Name + "：" + e.Message);
                    Program.Note(name + "：" + e);
                    _stop.Token.WaitHandle.WaitOne(5000);
                }
            }
        }) { IsBackground = true, Name = name };
        _threads.Add(t);
        t.Start();
    }

    // ───────────── 文件夹权限：只有 SYSTEM 能进 ─────────────

    private static void LockDown(string dir, bool dev)
    {
        if (dev) { Directory.CreateDirectory(dir); return; }
        var sec = new DirectorySecurity();
        sec.SetSecurityDescriptorSddlForm("O:SYG:SYD:PAI(A;OICI;FA;;;SY)");
        var di = new DirectoryInfo(dir);
        if (!di.Exists) di.Create(sec); // 建出来的那一刻权限就是收紧的
        else
        {
            if ((di.Attributes & FileAttributes.ReparsePoint) != 0) throw new IOException("金库文件夹被换成了指向别处的链接");
            di.SetAccessControl(sec);
        }
    }

    // ───────────── 上次是怎么停的 ─────────────

    private string Marker => Path.Combine(_paths.Root, "running.txt");

    private void ReportLastExit()
    {
        try
        {
            if (File.Exists(Marker))
            {
                var started = DateTime.TryParse(File.ReadAllText(Marker), null, System.Globalization.DateTimeStyles.RoundtripKind, out var t) ? t.ToUniversalTime() : DateTime.MinValue;
                var boot = DateTime.UtcNow - TimeSpan.FromMilliseconds(Environment.TickCount64);
                if (boot > started) _log.Event("电脑重启过，上次没来得及正常收尾（断电、死机或强制关机）");
                else _log.Alarm("我被强行结束过，刚刚自动重新启动");
            }
            File.WriteAllText(Marker, DateTime.UtcNow.ToString("O"));
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { Program.Note(e.Message); }
    }

    private void CheckFingerprint()
    {
        var now = _settings.Current.Recipient is { } r ? KeyCodec.Fingerprint(r) : null;
        const string mark = "投信口指纹 ";
        string? before = null;
        foreach (var line in _log.Latest(5000))
        {
            int i = line.Note?.IndexOf(mark, StringComparison.Ordinal) ?? -1;
            if (i < 0) continue;
            before = line.Note!.Substring(i + mark.Length, Math.Min(19, line.Note.Length - i - mark.Length));
            break;
        }
        if (before != null && now != null && before != now)
            _log.Alarm("投信口被换过！先别往里存东西", note: $"原来是 {before}，现在是 {now}。如果不是你自己重装的，新存的文件可能会被别人打开");
        _log.Event("管家启动了", note: now == null ? "还没设密钥" : mark + now);
    }

    // ───────────── V 盘 ─────────────

    public bool DriveMounted => _mounted;
    public string? DriveProblem => _mounted ? null : _problem;
    public string WinFspVersion { get { try { return Install.FindWinFsp()?.Version.ToString(3) ?? "没装"; } catch (Exception) { return "查不到"; } } }

    public IReadOnlyList<string> BrowsersFound
    {
        get
        {
            var l = new List<string>();
            foreach (var (kind, path) in _trusted.Browsers())
                if (File.Exists(path)) { var k = kind == CallerKind.Firefox ? "firefox" : "chrome"; if (!l.Contains(k)) l.Add(k); }
            return l;
        }
    }

    public void RemountDrive() => ThreadPool.QueueUserWorkItem(_ => { Unmount(); _mountNow.Set(); });
    public void TrustedProgramsChanged() { _trusted.Extra = _settings.Current.ExtraBrowsers; _callers.Clear(); }

    private void MountLoop()
    {
        while (true)
        {
            _mountNow.Wait(5000, _stop.Token);
            _mountNow.Reset();
            _stop.Token.ThrowIfCancellationRequested();
            if (_mounted) continue;
            Unmount(); // 上次的残局
            var bad = TryMount();
            _problem = bad;
            if (bad == null) { _lastLoggedProblem = null; _log.Event($"{_settings.Current.DriveLetter} 盘出来了"); }
            else if (bad != _lastLoggedProblem) { _lastLoggedProblem = bad; _log.Alarm("V 盘没能打开，会一直重试", note: bad); }
        }
    }

    private string? TryMount()
    {
        var fsp = Install.FindWinFsp();
        if (fsp == null) return "还没装 WinFsp。请从官方网页下载安装";
        if (fsp.Value.Version < Install.MinWinFsp) return $"WinFsp 版本太旧（{fsp.Value.Version}），有公开的漏洞。请装 {Install.MinWinFsp} 或更新的";
        if (!_dllLoaded)
        {
            // 用完整位置先载入，免得被同名的假文件钻空子
            if (!NativeLibrary.TryLoad(fsp.Value.Dll, out _)) return "WinFsp 装了但载入不了，请重新安装它";
            _dllLoaded = true;
        }
        return MountWithFsp();
    }

    [System.Runtime.CompilerServices.MethodImpl(System.Runtime.CompilerServices.MethodImplOptions.NoInlining)]
    private string? MountWithFsp()
    {
        lock (_mountLock)
        {
            var letter = _settings.Current.DriveLetter + ":";
            if (!_dev && DriveInfo.GetDrives().Any(d => d.Name.StartsWith(letter, StringComparison.OrdinalIgnoreCase))) return $"{letter} 已经被别的盘占用了，请在设置里换一个盘符";
            _fs = new VaultFs(_engine!)
            {
                Stopped = ok => { if (!ok && !_stop.IsCancellationRequested) { _mounted = false; _log.Alarm("V 盘意外断开，正在重新打开"); _mountNow.Set(); } },
                Oops = e => { _log.Alarm("V 盘处理请求时出错，已拒绝那次请求", note: e.GetType().Name + "：" + e.Message); Program.Note(e.ToString()); },
            };
            _host = new FileSystemHost(_fs);
            int st = _host.Mount(letter);
            if (st < 0)
            {
                _host.Dispose(); _host = null; _fs = null;
                return st == unchecked((int)0xC0000034) || st == unchecked((int)0xC000000E) ? "WinFsp 的驱动没有启动，请重启电脑；还不行就重装 WinFsp" : $"WinFsp 报错 0x{st:X8}";
            }
            _mounted = true;
            return null;
        }
    }

    private void Unmount()
    {
        lock (_mountLock)
        {
            _mounted = false;
            try { _host?.Unmount(); _host?.Dispose(); }
            catch (Exception e) { Program.Note(e.ToString()); }
            _host = null; _fs = null;
        }
    }

    // ───────────── 每秒的杂活 ─────────────

    private void SealLoop() { while (!_stop.Token.WaitHandle.WaitOne(1000)) _engine!.Tick(_stop.Token); }
    private void QuickLoop() { while (!_stop.Token.WaitHandle.WaitOne(500)) { _engine!.QuickTick(); _log.Tick(); } }

    private void TelegramLoop()
    {
        using var more = new SemaphoreSlim(0);
        Action poke = () => { if (more.CurrentCount == 0) more.Release(); };
        _log.Appended += poke;
        try
        {
            while (!_stop.IsCancellationRequested)
            {
                var wait = _telegram.StepAsync(_stop.Token).GetAwaiter().GetResult();
                if (wait < TimeSpan.FromSeconds(4)) more.Wait(wait, _stop.Token); // 有新记录就早点醒
                else _stop.Token.WaitHandle.WaitOne(wait > TimeSpan.FromSeconds(30) ? TimeSpan.FromSeconds(30) : wait);
            }
        }
        finally { _log.Appended -= poke; }
    }

    // ───────────── 小窗口 ─────────────

    private int _connections;

    private void PipeLoop()
    {
        var check = new ClientCheck(_installDir, _procs, _settings.Current.TestMode);
        ReportProgramChange(check.Fingerprint());
        bool first = true;
        while (!_stop.IsCancellationRequested)
        {
            NamedPipeServerStream? p = null;
            try
            {
                p = PipeTools.NewServer(_pipeName, first);
                first = false;
                p.WaitForConnectionAsync(_stop.Token).GetAwaiter().GetResult();
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException && !_stop.IsCancellationRequested)
            {
                p?.Dispose();
                if (first) throw new IOException("说话用的通道被别的程序抢先占了", e);
                Thread.Sleep(100);
                continue;
            }
            catch { p?.Dispose(); throw; }
            var conn = p;
            new Thread(() => Attend(conn, check)) { IsBackground = true, Name = "小窗口" }.Start();
        }
    }

    private void Attend(NamedPipeServerStream p, ClientCheck check)
    {
        int n = Interlocked.Increment(ref _connections);
        try
        {
            var (ok, who) = check.Check(PipeTools.ClientPid(p));
            if (!ok) { _log.Access(WinPath.FileName(who), who, "", "冒充小窗口跟管家说话", false); return; }
            if (n > 16) return;
            if (_server == null) { var w = new Wire(p); while (w.Receive() != null) w.Send(new() { ["ok"] = false, ["error"] = _problem }); return; }
            _server.Serve(p, _stop.Token);
        }
        catch (Exception e) when (e is IOException or ObjectDisposedException or OperationCanceledException) { }
        catch (Exception e) { _log.Alarm("和小窗口说话时出错", note: e.GetType().Name + "：" + e.Message); Program.Note(e.ToString()); }
        finally { Interlocked.Decrement(ref _connections); try { p.Dispose(); } catch (IOException) { } }
    }

    private void ReportProgramChange(string now)
    {
        var f = Path.Combine(_paths.Root, "programs.txt");
        try
        {
            var old = File.Exists(f) ? File.ReadAllText(f).Trim() : null;
            if (old == now) return;
            if (old != null) _log.Alarm("小窗口或管家的程序文件变了", note: "如果你刚装了新版，这是正常的；如果没有，先别输密钥");
            File.WriteAllText(f, now);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { Program.Note(e.Message); }
    }

    public void Dispose() => Stop(false);

    /// <summary>hurry：电脑正在关机。Windows 只给几秒钟，每一步都限时，一定不拖住关机。</summary>
    public void Stop(bool hurry)
    {
        if (_stop.IsCancellationRequested) return;
        var w = System.Diagnostics.Stopwatch.StartNew();
        _stop.Cancel();
        // 先收盘，不留开着的门
        var close = new Thread(Unmount) { IsBackground = true, Name = "收盘" }; close.Start();
        bool closed = close.Join(hurry ? 2000 : 20_000); long drive = w.ElapsedMilliseconds;
        foreach (var t in _threads) t.Join(hurry ? (int)Math.Max(0, 3000 - w.ElapsedMilliseconds) : 3000);
        _engine?.Dispose();
        _log.Event("管家正常停下", note: $"{(hurry ? "电脑在关机，" : "")}收盘{(closed ? "用了" : "没等到，只等了")} {drive} 毫秒，一共 {w.ElapsedMilliseconds} 毫秒");
        _log.Dispose();
        // 停下前给 Telegram 最后一次机会，最多等 3 秒
        if (!hurry) try { using var last = new CancellationTokenSource(3000); _telegram.StepAsync(last.Token).GetAwaiter().GetResult(); } catch (Exception) { }
        _telegram.Dispose();
        try { File.Delete(Marker); } catch (Exception e) when (e is IOException or UnauthorizedAccessException) { }
    }
}
