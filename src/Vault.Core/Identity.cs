namespace Vault.Core;

public enum CallerKind { Other, Firefox, Chrome, Defender }

public sealed record Caller(CallerKind Kind, int Pid, string Path, string Reason)
{
    public bool IsBrowser => Kind is CallerKind.Firefox or CallerKind.Chrome;
    public string OwnerKey => Kind switch { CallerKind.Firefox => "firefox", CallerKind.Chrome => "chrome", _ => "" };
    public string Display => Kind switch
    {
        CallerKind.Firefox => "火狐",
        CallerKind.Chrome => "谷歌浏览器",
        CallerKind.Defender => "Windows 自带杀毒",
        _ => Path.Length == 0 ? Reason : WinPath.FileName(Path),
    };
}

public interface IProcessProbe
{
    /// <summary>查不到就返回 false。path 是程序完整位置，startTime 是启动时刻。</summary>
    bool TryGet(int pid, out string path, out long startTime);
}

public interface ISignatureProbe
{
    /// <summary>签名有效时返回发布者（证书里的 O=），否则返回 null。</summary>
    string? VerifiedPublisher(string path);
    /// <summary>文件的“样子”（大小+修改时间），变了就要重新验签。取不到返回 null。</summary>
    string? Stamp(string path);
}

/// <summary>Windows 路径比较。不用 System.IO.Path，因为要能在别的系统上测试。</summary>
public static class WinPath
{
    public static string Normalize(string p)
    {
        if (p.StartsWith(@"\\?\", StringComparison.Ordinal) && p.Length > 5 && p[5] == ':') p = p[4..];
        return p.Replace('/', '\\');
    }
    public static string FileName(string p) => p[(p.LastIndexOfAny(['\\', '/']) + 1)..];
    public static bool Same(string a, string b) => string.Equals(Normalize(a), Normalize(b), StringComparison.OrdinalIgnoreCase);
}

/// <summary>哪些位置上的哪些程序可以进柜台。位置对了还要验签名。</summary>
public sealed class TrustedPrograms
{
    public required string ProgramFiles { get; init; }
    public required string ProgramFilesX86 { get; init; }
    public required string ProgramData { get; init; }
    /// <summary>用户在设置里额外加的浏览器位置（完整路径）。</summary>
    public IReadOnlyList<string> Extra { get; set; } = [];

    public IEnumerable<(CallerKind Kind, string Path)> Browsers()
    {
        foreach (var root in new[] { ProgramFiles, ProgramFilesX86 })
        {
            if (string.IsNullOrEmpty(root)) continue;
            yield return (CallerKind.Firefox, root + @"\Mozilla Firefox\firefox.exe");
            yield return (CallerKind.Chrome, root + @"\Google\Chrome\Application\chrome.exe");
        }
        foreach (var e in Extra)
        {
            var k = KindByName(e);
            if (k != CallerKind.Other) yield return (k, e);
        }
    }

    public static CallerKind KindByName(string path) => WinPath.FileName(path).ToLowerInvariant() switch
    {
        "firefox.exe" => CallerKind.Firefox,
        "chrome.exe" => CallerKind.Chrome,
        _ => CallerKind.Other,
    };

    public CallerKind Match(string path)
    {
        path = WinPath.Normalize(path);
        if (path.Contains(@"\..\") || path.Contains(@"\.\")) return CallerKind.Other;
        foreach (var (kind, p) in Browsers())
            if (WinPath.Same(p, path)) return kind;

        if (WinPath.Same(path, ProgramFiles + @"\Windows Defender\MsMpEng.exe")) return CallerKind.Defender;
        var platform = ProgramData + @"\Microsoft\Windows Defender\Platform\";
        if (path.StartsWith(platform, StringComparison.OrdinalIgnoreCase))
        {
            var rest = path[platform.Length..].Split('\\');
            if (rest.Length == 2 && rest[0].Length > 0 && rest[1].Equals("MsMpEng.exe", StringComparison.OrdinalIgnoreCase)) return CallerKind.Defender;
        }
        return CallerKind.Other;
    }

    public static string Publisher(CallerKind k) => k switch
    {
        CallerKind.Firefox => "Mozilla Corporation",
        CallerKind.Chrome => "Google LLC",
        CallerKind.Defender => "Microsoft Corporation",
        _ => "\0",
    };
}

public interface ICallerResolver { Caller Resolve(int pid); }

/// <summary>
/// 认人：安装位置 + 有效的数字签名 + 发布者，三样都对才放行。
/// 查不到、出错、超时，一律当成陌生程序拒绝。
/// </summary>
public sealed class CallerResolver(IProcessProbe procs, ISignatureProbe sigs, TrustedPrograms trusted, TimeSpan? timeout = null) : ICallerResolver
{
    private readonly TimeSpan _timeout = timeout ?? TimeSpan.FromSeconds(5);
    private readonly Lock _lock = new();
    private readonly Dictionary<(int, long), (Caller Who, long Until)> _byProcess = [];
    private readonly Dictionary<string, (string Stamp, Task<string?> Publisher, long At)> _byFile = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>可信位置改了以后要清掉旧结论。</summary>
    public void Clear() { lock (_lock) { _byProcess.Clear(); _byFile.Clear(); } }

    public Caller Resolve(int pid)
    {
        if (pid is 0 or 4) return new Caller(CallerKind.Other, pid, "", pid == 4 ? "系统或网络共享" : "来历不明");
        string path; long start;
        try
        {
            if (!procs.TryGet(pid, out path, out start) || path.Length == 0)
                return new Caller(CallerKind.Other, pid, "", "查不到的程序");
        }
        catch (Exception) { return new Caller(CallerKind.Other, pid, "", "查不到的程序"); }

        lock (_lock) if (_byProcess.TryGetValue((pid, start), out var hit) && Environment.TickCount64 < hit.Until) return hit.Who;

        var kind = trusted.Match(path);
        if (kind == CallerKind.Other) return Remember(new Caller(kind, pid, path, "不在名单里"), start);

        string? publisher;
        try
        {
            var task = VerifyOnce(path);
            if (!task.Wait(_timeout)) return new Caller(CallerKind.Other, pid, path, "验签名超时"); // 不记住，下次再试
            publisher = task.Result;
        }
        catch (Exception) { return new Caller(CallerKind.Other, pid, path, "验签名出错"); }

        if (publisher == null) return Remember(new Caller(CallerKind.Other, pid, path, "签名无效"), start);
        if (!string.Equals(publisher, TrustedPrograms.Publisher(kind), StringComparison.Ordinal))
            return Remember(new Caller(CallerKind.Other, pid, path, "发布者不对：" + publisher), start);
        return Remember(new Caller(kind, pid, path, ""), start);
    }

    private Task<string?> VerifyOnce(string path)
    {
        var stamp = sigs.Stamp(path) ?? throw new IOException("读不到程序文件");
        lock (_lock)
        {
            if (_byFile.TryGetValue(path, out var f) && f.Stamp == stamp && !Stale(f)) return f.Publisher;
            var t = Task.Factory.StartNew(() => sigs.VerifiedPublisher(path), CancellationToken.None, TaskCreationOptions.LongRunning, TaskScheduler.Default);
            _byFile[path] = (stamp, t, Environment.TickCount64);
            return t;
        }
    }

    /// <summary>没验过的结论一分钟后作废，免得一时出错就把真浏览器一直关在门外。验过的一直有效，直到文件变了。</summary>
    internal static long RetryMs = 60_000;
    private static bool Stale((string Stamp, Task<string?> Publisher, long At) f) =>
        f.Publisher.IsCompleted && (f.Publisher.IsFaulted || f.Publisher.Result == null) && Environment.TickCount64 - f.At > RetryMs;

    private Caller Remember(Caller c, long start)
    {
        lock (_lock)
        {
            if (_byProcess.Count > 4096) _byProcess.Clear();
            _byProcess[(c.Pid, start)] = (c, c.Kind == CallerKind.Other ? Environment.TickCount64 + RetryMs : long.MaxValue);
        }
        return c;
    }
}
