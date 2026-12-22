using System.Security.Cryptography;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Vault.Core;

/// <summary>日志的一条。Allow 为空表示这不是“放行/拒绝”，只是一件发生了的事。</summary>
public sealed class LogRecord
{
    [JsonPropertyName("n")] public long Seq { get; set; }
    [JsonPropertyName("t")] public DateTimeOffset Time { get; set; }
    /// <summary>access（有人来办事）/ event（发生了一件事）/ alarm（需要留意）</summary>
    [JsonPropertyName("k")] public string Kind { get; set; } = "event";
    [JsonPropertyName("prog")] public string? Program { get; set; }
    [JsonPropertyName("path")] public string? Path { get; set; }
    [JsonPropertyName("file")] public string? File { get; set; }
    [JsonPropertyName("op")] public string Op { get; set; } = "";
    [JsonPropertyName("ok")] public bool? Allow { get; set; }
    [JsonPropertyName("c")] public int Count { get; set; } = 1;
    [JsonPropertyName("note")] public string? Note { get; set; }
    [JsonPropertyName("p")] public string Prev { get; set; } = "";
    [JsonPropertyName("h")] public string? Hash { get; set; }

    public string Describe(bool hideNames = false)
    {
        var sb = new StringBuilder();
        if (Kind == "alarm") sb.Append("⚠️ ");
        if (Allow != null) sb.Append(Allow.Value ? "放行 " : "拒绝 ");
        if (!string.IsNullOrEmpty(Program)) sb.Append(Program).Append(Allow != null ? " 想" : " ");
        sb.Append(Op);
        if (!string.IsNullOrEmpty(File)) sb.Append(hideNames ? "（文件名已隐藏）" : $"「{File}」");
        if (Count > 1) sb.Append($"，共 {Count} 次");
        if (!string.IsNullOrEmpty(Note)) sb.Append("，").Append(Note);
        return sb.ToString();
    }
}

public interface ILogSink
{
    /// <summary>有程序来办事。同一个程序反复敲门会合并。</summary>
    void Access(string program, string path, string file, string op, bool allow, string? note = null);
    void Event(string op, string? file = null, string? note = null, string? program = null);
    void Alarm(string op, string? file = null, string? note = null);
}

/// <summary>
/// 本机日志：只往后加，按月分文件，每条带上一条的指纹。
/// 另有一个小文件记着“最后写到第几条”，被人从尾巴上剪掉也看得出来。
/// </summary>
public sealed class LogBook : ILogSink, IDisposable
{
    public static readonly string Genesis = new('0', 64);
    private static readonly JsonSerializerOptions Json = new()
    {
        Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
    };

    private readonly string _dir;
    private readonly TimeProvider _time;
    private readonly Lock _lock = new();
    private long _seq;
    private string _prev = Genesis;
    private readonly Dictionary<(string, string, bool), Merge> _merge = [];

    public event Action? Appended;

    private sealed class Merge
    {
        public required string Program, Path, Op;
        public required bool Allow;
        public long WindowEnd;
        public int Count, Rounds;
        public string? Note;
        public readonly List<string> Files = [];
        public bool MoreFiles;
    }

    public LogBook(string dir, TimeProvider? time = null)
    {
        _dir = dir;
        _time = time ?? TimeProvider.System;
        Directory.CreateDirectory(dir);
        Resume();
    }

    private string HeadPath => Path.Combine(_dir, "最后一条.txt");
    public long LastSeq { get { lock (_lock) return _seq; } }

    private IEnumerable<string> Files() => Directory.GetFiles(_dir, "????-??.log").Order(StringComparer.Ordinal);

    private void Resume()
    {
        string? problem = null;
        LogRecord? last = null;
        foreach (var f in Files().Reverse())
        {
            RepairTail(f, ref problem);
            foreach (var line in File.ReadLines(f, Encoding.UTF8).Reverse())
            {
                if (line.Length == 0) continue;
                last = Parse(line, out bool good);
                if (last == null || !good) { problem = "日志最后一条对不上，可能被改过"; }
                if (last != null) break;
            }
            if (last != null) break;
        }
        if (last != null) { _seq = last.Seq; _prev = last.Hash ?? Genesis; }
        try
        {
            if (File.Exists(HeadPath))
            {
                var parts = File.ReadAllText(HeadPath).Split(' ');
                long n = long.Parse(parts[0]);
                if (n > _seq)
                {
                    problem = $"日志少了：应该写到第 {n} 条，实际只有 {_seq} 条";
                    _seq = n; // 编号继续往后，不重复
                }
                else if (n == _seq && last != null && parts[1].Trim() != _prev) problem = "日志最后一条被换过";
            }
        }
        catch (Exception e) when (e is FormatException or IndexOutOfRangeException or IOException) { }
        if (problem != null) Alarm("检查日志时发现问题", note: problem);
    }

    /// <summary>断电时最后一行可能只写了一半。把半行单独收好，后面照常写。</summary>
    private static void RepairTail(string file, ref string? problem)
    {
        using var f = new FileStream(file, FileMode.Open, FileAccess.ReadWrite, FileShare.Read);
        if (f.Length == 0) return;
        f.Position = f.Length - 1;
        if (f.ReadByte() == '\n') return;
        long pos = f.Length;
        while (pos > 0) { f.Position = pos - 1; if (f.ReadByte() == '\n') break; pos--; }
        f.Position = pos;
        var tail = new byte[f.Length - pos];
        f.ReadExactly(tail);
        if (Parse(Encoding.UTF8.GetString(tail), out bool good) != null && good) { f.WriteByte((byte)'\n'); return; }
        File.AppendAllText(file + ".半行", Encoding.UTF8.GetString(tail) + "\n");
        f.SetLength(pos);
    }

    private static LogRecord? Parse(string line, out bool good)
    {
        good = false;
        try
        {
            var r = JsonSerializer.Deserialize<LogRecord>(line, Json);
            if (r?.Hash == null) return null;
            var mark = ",\"h\":\"" + r.Hash + "\"}";
            if (!line.EndsWith(mark, StringComparison.Ordinal)) return null;
            good = Hash(line[..^mark.Length] + "}") == r.Hash;
            return r;
        }
        catch (JsonException) { return null; }
    }

    private static string Hash(string s) => Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(s)));

    private void Append(LogRecord r)
    {
        lock (_lock)
        {
            r.Seq = _seq + 1;
            r.Time = _time.GetLocalNow();
            r.Prev = _prev;
            r.Hash = null;
            var body = JsonSerializer.Serialize(r, Json);
            r.Hash = Hash(body);
            var line = body[..^1] + ",\"h\":\"" + r.Hash + "\"}\n";
            try
            {
                using (var f = new FileStream(Path.Combine(_dir, $"{r.Time:yyyy-MM}.log"), FileMode.Append, FileAccess.Write, FileShare.Read))
                {
                    long before = f.Length;
                    try { f.Write(Encoding.UTF8.GetBytes(line)); f.Flush(true); }
                    catch (IOException) { try { f.SetLength(before); } catch (IOException) { } throw; }
                }
                _seq = r.Seq;
                _prev = r.Hash;
                File.WriteAllText(HeadPath, $"{r.Seq} {r.Hash}");
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException)
            {
                // 硬盘满了之类：日志写不进去不能让整个保险柜停摆，规则照样执行
                Trace?.Invoke("日志写不进去：" + e.Message);
                return;
            }
        }
        Appended?.Invoke();
    }

    public Action<string>? Trace { get; set; }

    public void Event(string op, string? file = null, string? note = null, string? program = null) =>
        Append(new LogRecord { Kind = "event", Op = op, File = file, Note = note, Program = program });

    public void Alarm(string op, string? file = null, string? note = null) =>
        Append(new LogRecord { Kind = "alarm", Op = op, File = file, Note = note });

    private const int MinuteRounds = 10;

    public void Access(string program, string path, string file, string op, bool allow, string? note = null)
    {
        LogRecord? now = null;
        lock (_lock)
        {
            var key = (path.Length > 0 ? path.ToUpperInvariant() : program, op, allow);
            if (_merge.TryGetValue(key, out var m))
            {
                m.Count++;
                m.Note = note ?? m.Note;
                if (file.Length > 0 && !m.Files.Contains(file)) { if (m.Files.Count < 3) m.Files.Add(file); else m.MoreFiles = true; }
            }
            else
            {
                if (_merge.Count > 2000) FlushLocked(true);
                _merge[key] = new Merge { Program = program, Path = path, Op = op, Allow = allow, WindowEnd = After(60) };
                now = new LogRecord { Kind = "access", Program = program, Path = path, File = file, Op = op, Allow = allow, Note = note };
            }
        }
        if (now != null) Append(now);
    }

    private long After(double seconds) => _time.GetTimestamp() + (long)(seconds * _time.TimestampFrequency);

    /// <summary>每秒叫一次，把攒够一分钟的重复记录写成一条。</summary>
    public void Tick() { lock (_lock) FlushLocked(false); }

    private void FlushLocked(bool all)
    {
        long now = _time.GetTimestamp();
        foreach (var (key, m) in _merge.ToArray())
        {
            if (!all && now < m.WindowEnd) continue;
            if (m.Count == 0) { _merge.Remove(key); continue; }
            Append(new LogRecord
            {
                Kind = "access", Program = m.Program, Path = m.Path, Op = m.Op, Allow = m.Allow, Count = m.Count,
                File = m.Files.Count == 0 ? null : string.Join("、", m.Files) + (m.MoreFiles ? " 等" : ""),
                Note = (m.Note == null ? "" : m.Note + "，") + "合并记录",
            });
            m.Count = 0; m.Files.Clear(); m.MoreFiles = false; m.Rounds++;
            // 连着敲了 10 分钟还不停的，改成每小时合并一条，免得刷屏
            m.WindowEnd = After(m.Rounds >= MinuteRounds ? 3600 : 60);
            if (all) _merge.Remove(key);
        }
    }

    /// <summary>从第一条查到最后一条，看有没有少、有没有被改。</summary>
    public (bool Ok, long Checked, string Message) Verify()
    {
        lock (_lock)
        {
            string prev = Genesis; long seq = 0, count = 0;
            var problems = new List<string>();
            foreach (var f in Files())
            {
                int lineNo = 0;
                foreach (var line in File.ReadLines(f, Encoding.UTF8))
                {
                    lineNo++;
                    if (line.Length == 0) continue;
                    count++;
                    var r = Parse(line, out bool good);
                    string where = $"{Path.GetFileName(f)} 第 {lineNo} 行";
                    if (r == null || !good) { problems.Add(where + " 被改过"); if (r?.Hash == null) continue; }
                    else if (r.Prev != prev || r.Seq != seq + 1) problems.Add($"{where} 前面少了或被换过记录");
                    prev = r.Hash!; seq = r.Seq;
                }
            }
            if (problems.Count == 0 && seq < _seq) problems.Add($"最后少了 {_seq - seq} 条");
            return problems.Count == 0
                ? (true, count, $"共 {count} 条，一条不少，都没被改过")
                : (false, count, string.Join("；", problems.Take(5)) + (problems.Count > 5 ? $"……共 {problems.Count} 处" : ""));
        }
    }

    /// <summary>读编号大于 after 的记录，最多 max 条，按先后顺序。</summary>
    public List<LogRecord> ReadAfter(long after, int max)
    {
        lock (_lock)
        {
            var list = new List<LogRecord>();
            if (after >= _seq) return list;
            // 从新到旧找到起点所在的月份，避免每次都读全部
            var files = Files().ToList();
            int start = files.Count - 1;
            while (start > 0)
            {
                var first = File.ReadLines(files[start], Encoding.UTF8).Select(l => Parse(l, out _)).FirstOrDefault(r => r != null);
                if (first != null && first.Seq <= after + 1) break;
                start--;
            }
            for (int i = Math.Max(start, 0); i < files.Count; i++)
                foreach (var line in File.ReadLines(files[i], Encoding.UTF8))
                {
                    var r = Parse(line, out _);
                    if (r == null || r.Seq <= after) continue;
                    list.Add(r);
                    if (list.Count >= max) return list;
                }
            return list;
        }
    }

    public List<LogRecord> Latest(int max)
    {
        lock (_lock)
        {
            var list = new List<LogRecord>();
            foreach (var f in Files().Reverse())
            {
                var lines = File.ReadAllLines(f, Encoding.UTF8);
                for (int i = lines.Length - 1; i >= 0 && list.Count < max; i--)
                    if (Parse(lines[i], out _) is { } r) list.Add(r);
                if (list.Count >= max) break;
            }
            return list;
        }
    }

    public void Dispose() { lock (_lock) FlushLocked(true); }
}
