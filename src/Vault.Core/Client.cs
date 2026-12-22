using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Nodes;
using Age.Recipients;

namespace Vault.Core;

/// <summary>输入正确密钥后得到的东西：一份“我有密钥”的证明，加上选中的那几个文件各自的钥匙。主密钥此时已经清掉。</summary>
public sealed class Unlocked : IDisposable
{
    public required byte[] Proof { get; init; }
    public required Dictionary<string, byte[]> FileKeys { get; init; }
    public void Dispose()
    {
        CryptographicOperations.ZeroMemory(Proof);
        foreach (var k in FileKeys.Values) CryptographicOperations.ZeroMemory(k);
    }

    /// <summary>试着用这把密钥解题。不对返回 null。master 由调用方清零。</summary>
    public static Unlocked? Try(ReadOnlySpan<byte> master, byte[] challenge, IReadOnlyDictionary<string, byte[]> headers)
    {
        using var id = KeyCodec.ToIdentity(master);
        var proof = AgeBox.OpenBytes(challenge, id);
        if (proof == null) return null;
        var keys = new Dictionary<string, byte[]>();
        foreach (var (k, h) in headers)
            keys[k] = AgeBox.UnwrapFileKey(h, id) ?? throw new VaultException("有一个文件不是用这把密钥锁的");
        return new Unlocked { Proof = proof, FileKeys = keys };
    }
}

public sealed record AuthQuestion(byte[] Challenge, Dictionary<string, byte[]> Headers);

/// <summary>小窗口这一头。一次只做一件事；传大文件时请另开一个。</summary>
public sealed class VaultClient(Stream stream) : IDisposable
{
    private readonly Wire _w = new(stream);
    private readonly Lock _lock = new();

    public JsonObject Call(string op, JsonObject? args = null)
    {
        lock (_lock)
        {
            var o = args ?? [];
            o["op"] = op;
            _w.Send(o);
            return Check(_w.ReceiveJson());
        }
    }

    private static JsonObject Check(JsonObject r) =>
        r["ok"]?.GetValue<bool>() == true ? r : throw new VaultException(r["error"]?.GetValue<string>() ?? "管家没说原因");

    public List<FileRow> List(out long rev)
    {
        var r = Call("list");
        rev = r["rev"]!.GetValue<long>();
        return r["files"].Deserialize<List<FileRow>>()!;
    }

    /// <summary>第一次设置：交出投信口，拿回测试文件，用重新输入的密钥打开它。</summary>
    public void Setup(string recipient, Func<byte[], byte[]?> openTestFile)
    {
        var test = Convert.FromBase64String(Call("setup.begin", new() { ["recipient"] = recipient })["test"]!.GetValue<string>());
        var text = openTestFile(test) ?? throw new VaultException("测试文件没有打开，不能启用");
        Call("setup.finish", new() { ["text"] = System.Text.Encoding.UTF8.GetString(text) });
    }

    public AuthQuestion AskAuth(string purpose, IEnumerable<string> ids)
    {
        var r = Call("auth.begin", new() { ["purpose"] = purpose, ["ids"] = new JsonArray(ids.Select(i => (JsonNode)i!).ToArray()) });
        return new(Convert.FromBase64String(r["challenge"]!.GetValue<string>()),
            r["headers"]!.AsObject().ToDictionary(k => k.Key, k => Convert.FromBase64String(k.Value!.GetValue<string>())));
    }
    public void AnswerAuth(Unlocked u) => Call("auth.finish", new() { ["proof"] = Convert.ToBase64String(u.Proof) });

    /// <summary>存入一个文件。返回实际用的名字。内容在两头各算一遍指纹，对不上就报错。</summary>
    public string Store(string name, Stream content, DateTime? modifiedUtc, Action<long>? progress = null, CancellationToken ct = default)
    {
        lock (_lock)
        {
            var o = new JsonObject { ["op"] = "store", ["name"] = name };
            if (modifiedUtc != null) o["modified"] = modifiedUtc.Value;
            _w.Send(o);
            Check(_w.ReceiveJson());
            using var sha = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
            var buf = new byte[256 * 1024];
            long total = 0;
            int n;
            while ((n = content.Read(buf)) > 0)
            {
                ct.ThrowIfCancellationRequested(); // 半路取消后这个连接就不能再用了，请丢掉
                sha.AppendData(buf, 0, n);
                _w.SendData(buf.AsSpan(0, n));
                total += n;
                progress?.Invoke(total);
            }
            CryptographicOperations.ZeroMemory(buf);
            _w.SendEnd();
            var r = Check(_w.ReceiveJson());
            if (r["sha"]!.GetValue<string>() != Convert.ToHexStringLower(sha.GetHashAndReset())) throw new VaultException("存进去的内容和原件对不上，请重试，原件先别删");
            return r["name"]!.GetValue<string>();
        }
    }

    /// <summary>取出一个文件，解开写到 output。</summary>
    public (string Name, DateTime Modified) Fetch(string id, byte[] fileKey, Stream output, Action<long>? progress = null, CancellationToken ct = default)
    {
        lock (_lock)
        {
            _w.Send(new JsonObject { ["op"] = "fetch", ["id"] = id });
            var r = Check(_w.ReceiveJson());
            using var frames = new FrameStream(_w);
            var got = AgeBox.DecryptWithFileKey(frames, output, fileKey, progress, ct);
            frames.DrainToEnd();
            var sha = r["sha"]?.GetValue<string>();
            if (sha != null && sha != got.Sha256) throw new VaultException("取出来的内容和当初存的对不上");
            return (r["name"]!.GetValue<string>(), r["modified"]!.GetValue<DateTime>());
        }
    }

    public void Dispose() => stream.Dispose();

    private sealed class FrameStream(Wire w) : Stream
    {
        private byte[] _cur = [];
        private int _pos;
        private bool _end;
        public override int Read(Span<byte> b)
        {
            while (_pos == _cur.Length)
            {
                if (_end) return 0;
                var f = w.Receive() ?? throw new IOException("管家断开了连接");
                if (f.Kind == Wire.Kind.End) { _end = true; return 0; }
                if (f.Kind != Wire.Kind.Data) throw new IOException("收到看不懂的内容");
                _cur = f.Body; _pos = 0;
            }
            int n = Math.Min(b.Length, _cur.Length - _pos);
            _cur.AsSpan(_pos, n).CopyTo(b);
            _pos += n;
            return n;
        }
        public void DrainToEnd() { Span<byte> t = stackalloc byte[4096]; while (Read(t) > 0) { } }
        public override int Read(byte[] b, int o, int c) => Read(b.AsSpan(o, c));
        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
        public override void Flush() { }
        public override long Seek(long o, SeekOrigin s) => throw new NotSupportedException();
        public override void SetLength(long v) => throw new NotSupportedException();
        public override void Write(byte[] b, int o, int c) => throw new NotSupportedException();
    }
}
