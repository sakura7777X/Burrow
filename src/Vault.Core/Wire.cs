using System.Buffers.Binary;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Vault.Core;

/// <summary>小窗口和管家之间的传话格式：1 字节种类 + 4 字节长度 + 内容。</summary>
public sealed class Wire(Stream s)
{
    public const string PipeName = "FolderVault.v1";
    public const int MaxJson = 32 << 20, MaxData = 1 << 20;
    public enum Kind : byte { Json = 1, Data = 2, End = 3 }
    private readonly byte[] _head = new byte[5];

    public void Send(JsonObject o) => SendRaw(Kind.Json, JsonSerializer.SerializeToUtf8Bytes(o));
    public void SendData(ReadOnlySpan<byte> d) => SendRaw(Kind.Data, d);
    public void SendEnd() => SendRaw(Kind.End, default);

    private void SendRaw(Kind k, ReadOnlySpan<byte> body)
    {
        var buf = new byte[5 + body.Length];
        buf[0] = (byte)k;
        BinaryPrimitives.WriteInt32LittleEndian(buf.AsSpan(1), body.Length);
        body.CopyTo(buf.AsSpan(5));
        s.Write(buf);
        s.Flush();
    }

    /// <summary>对方关了连接时返回 null。</summary>
    public (Kind Kind, byte[] Body)? Receive()
    {
        int n = s.ReadAtLeast(_head, 5, false);
        if (n == 0) return null;
        if (n < 5) throw new IOException("连接断在半路");
        var kind = (Kind)_head[0];
        int len = BinaryPrimitives.ReadInt32LittleEndian(_head.AsSpan(1));
        int max = kind switch { Kind.Json => MaxJson, Kind.Data => MaxData, Kind.End => 0, _ => -1 };
        if (len < 0 || len > max) throw new IOException("收到看不懂的内容");
        var body = new byte[len];
        s.ReadExactly(body);
        return (kind, body);
    }

    public JsonObject ReceiveJson()
    {
        var f = Receive() ?? throw new IOException("管家断开了连接");
        if (f.Kind != Kind.Json) throw new IOException("收到看不懂的内容");
        return JsonNode.Parse(f.Body)?.AsObject() ?? throw new IOException("收到看不懂的内容");
    }
}
