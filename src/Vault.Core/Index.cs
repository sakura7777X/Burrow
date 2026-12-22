using System.Security.Cryptography;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Vault.Core;

[JsonConverter(typeof(JsonStringEnumConverter<FileState>))]
public enum FileState { Unsealed, Sealed, Trashed }

public sealed class Entry
{
    public required string Id { get; init; }
    public required string Name { get; set; }
    public FileState State { get; set; }
    public long Size { get; set; }
    public string? Sha256 { get; set; }
    /// <summary>firefox / chrome / app</summary>
    public string Owner { get; set; } = "";
    public DateTime CreatedUtc { get; set; }
    public DateTime ModifiedUtc { get; set; }
    public DateTime? SealedUtc { get; set; }
    public DateTime? TrashedUtc { get; set; }
    /// <summary>金库里的锁好的文件不见了或大小不对。</summary>
    public string? Problem { get; set; }

    // 下面只在运行时用，不存盘
    [JsonIgnore] public int DataHandles;
    [JsonIgnore] public int AnyHandles;
    [JsonIgnore] public long IdleSince;   // 单调时钟
    [JsonIgnore] public long RetryAt;
    [JsonIgnore] public bool Sealing;
    [JsonIgnore] public bool ForceSeal;
    [JsonIgnore] public readonly Lock SizeLock = new();
}

/// <summary>
/// 对照表：哪个随机编号对应哪个文件名。
/// 每次整份写到新文件再替换，旧的一份留作 .bak；每份自带指纹，断电写坏了就用上一份。
/// </summary>
public sealed class IndexStore(string dir)
{
    private sealed class Doc { public long Rev { get; set; } public List<Entry> Files { get; set; } = []; }

    internal static readonly JsonSerializerOptions Json = new()
    {
        Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
    };

    private string Main => Path.Combine(dir, "index.json");
    private string Bak => Path.Combine(dir, "index.json.bak");
    private string Tmp => Path.Combine(dir, "index.json.new");
    public long Rev { get; private set; }

    /// <returns>null 表示曾经有对照表但全都读不出来。</returns>
    public List<Entry>? Load(out string? warning)
    {
        warning = null;
        Doc? best = null;
        bool anyFile = false;
        foreach (var p in new[] { Main, Bak, Tmp })
        {
            if (!File.Exists(p)) continue;
            anyFile = true;
            var d = TryRead(p);
            if (d != null && (best == null || d.Rev > best.Rev)) best = d;
            else if (d == null && p != Tmp) warning = "对照表有一份读不出来，已改用另一份";
        }
        if (best == null) { Rev = 0; return anyFile ? null : []; }
        Rev = best.Rev;
        return best.Files;
    }

    private static Doc? TryRead(string path)
    {
        try
        {
            var text = File.ReadAllText(path, Encoding.UTF8);
            int nl = text.IndexOf('\n');
            if (nl != 64) return null;
            var body = text[(nl + 1)..];
            if (Hash(body) != text[..nl]) return null;
            return JsonSerializer.Deserialize<Doc>(body, Json);
        }
        catch (Exception e) when (e is IOException or JsonException or UnauthorizedAccessException) { return null; }
    }

    private static string Hash(string s) => Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(s)));

    public void Save(IEnumerable<Entry> files)
    {
        var body = JsonSerializer.Serialize(new Doc { Rev = Rev + 1, Files = files.ToList() }, Json);
        SafeFile.WriteDurable(Tmp, Encoding.UTF8.GetBytes(Hash(body) + "\n" + body));
        Faults.Hit("index:before-replace");
        if (File.Exists(Main)) SafeFile.Move(Main, Bak);
        Faults.Hit("index:between");
        SafeFile.Move(Tmp, Main);
        Rev++;
    }
}

public static class SafeFile
{
    public static void WriteDurable(string path, ReadOnlySpan<byte> data)
    {
        using var f = new FileStream(path, FileMode.Create, FileAccess.Write, FileShare.None);
        f.Write(data);
        f.Flush(true);
    }

    /// <summary>改名并替换。杀毒软件可能正好占着文件，等一等再试。</summary>
    public static void Move(string from, string to)
    {
        for (int i = 0; ; i++)
        {
            try { File.Move(from, to, true); return; }
            catch (Exception e) when (i < 40 && e is (IOException and not FileNotFoundException) or UnauthorizedAccessException) { Thread.Sleep(25); }
        }
    }

    /// <summary>写到旁边再替换，任何时候断电都不会留下写了一半的文件。</summary>
    public static void Replace(string path, ReadOnlySpan<byte> data)
    {
        WriteDurable(path + ".new", data);
        Move(path + ".new", path);
    }

    /// <summary>先用零盖一遍再删，让“恢复已删除文件”的软件捞不到明文。固态硬盘内部的残留管不到。</summary>
    public static void Erase(string path)
    {
        try
        {
            using var f = new FileStream(path, FileMode.Open, FileAccess.Write, FileShare.ReadWrite | FileShare.Delete, 1);
            var zero = new byte[1 << 20];
            long left = f.Length;
            while (left > 0) { int n = (int)Math.Min(left, zero.Length); f.Write(zero, 0, n); left -= n; }
            f.Flush(true);
        }
        catch (FileNotFoundException) { return; }
        catch (IOException) { }
        File.Delete(path);
    }
}

/// <summary>只给测试用：在指定的位置模拟突然断电。正式运行时什么也不做。</summary>
internal sealed class SimulatedCrash : Exception;

internal static class Faults
{
    [ThreadStatic] internal static Action<string>? Hook;
    internal static void Hit(string point) => Hook?.Invoke(point);
}
