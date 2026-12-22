using System.Security.Cryptography;
using Age;
using Age.Format;
using Age.Recipients;

namespace Vault.Core;

/// <summary>只认“这一个文件的钥匙”的身份。主密钥不用离开小窗口，管家只拿到单个文件的钥匙。</summary>
public sealed class FileKeyIdentity : IIdentity, IDisposable
{
    private readonly byte[] _key;
    public FileKeyIdentity(ReadOnlySpan<byte> fileKey) => _key = fileKey.ToArray();
    public byte[]? Unwrap(Stanza stanza) => (byte[])_key.Clone();
    public void Dispose() => CryptographicOperations.ZeroMemory(_key);
}

public readonly record struct SealResult(long Size, string Sha256);

/// <summary>上锁、开锁。格式是公开的 age v1（X25519），没有自创算法。</summary>
public static class AgeBox
{
    public const int FileKeySize = 16;
    private const int Chunk = 64 * 1024, Tag = 16, Nonce = 16;

    /// <summary>
    /// 把明文锁成 cipherPath。锁完用一次性的临时钥匙从头到尾读一遍，核对指纹，一致才算成功。
    /// </summary>
    public static SealResult SealFile(string plainPath, string cipherPath, string recipient, CancellationToken ct = default)
    {
        var master = X25519Recipient.Parse(recipient);
        using var once = X25519Identity.Generate();
        long size; string sha;
        using (var plain = new FileStream(plainPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, 1 << 16, FileOptions.SequentialScan))
        using (var hashing = new HashingReadStream(plain, ct))
        {
            using (var cipher = new FileStream(cipherPath, FileMode.Create, FileAccess.Write, FileShare.None, 1 << 16))
            {
                AgeEncrypt.Encrypt(hashing, cipher, master, once.Recipient);
                cipher.Flush(true);
            }
            size = hashing.Total;
            sha = hashing.FinishHex();
            if (plain.Length != size) throw new IOException("上锁时文件还在变化");
        }
        using (var cipher = new FileStream(cipherPath, FileMode.Open, FileAccess.Read, FileShare.Read, 1 << 16, FileOptions.SequentialScan))
        using (var back = AgeEncrypt.DecryptReader(cipher, once))
        {
            var (size2, sha2) = HashStream(back, ct);
            if (size2 != size || sha2 != sha) throw new IOException("上锁后核对不一致");
        }
        return new SealResult(size, sha);
    }

    public static byte[] SealBytes(ReadOnlySpan<byte> data, string recipient)
    {
        using var input = new MemoryStream(data.ToArray());
        using var output = new MemoryStream();
        AgeEncrypt.Encrypt(input, output, X25519Recipient.Parse(recipient));
        return output.ToArray();
    }

    /// <summary>用主密钥打开一小段数据。钥匙不对返回 null。</summary>
    public static byte[]? OpenBytes(byte[] cipher, IIdentity identity)
    {
        try
        {
            using var input = new MemoryStream(cipher);
            using var output = new MemoryStream();
            AgeEncrypt.Decrypt(input, output, identity);
            return output.ToArray();
        }
        catch (NoIdentityMatchException) { return null; }
    }

    /// <summary>读出锁头部分（不含内容）。锁头是公开信息，没有主密钥解不开。</summary>
    public static byte[] ReadHeader(string cipherPath)
    {
        using var f = new FileStream(cipherPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
        long len = AgeHeader.Parse(f).PayloadOffset;
        var b = new byte[len];
        f.Position = 0;
        f.ReadExactly(b);
        return b;
    }

    /// <summary>用主密钥从锁头里取出这个文件自己的钥匙。钥匙不对返回 null。</summary>
    public static byte[]? UnwrapFileKey(byte[] header, IIdentity master)
    {
        var h = AgeHeader.Parse(new MemoryStream(header));
        foreach (var s in h.Recipients)
        {
            var k = master.Unwrap(s);
            if (k != null) return k;
        }
        return null;
    }

    /// <summary>用单个文件的钥匙解到 output，返回大小和指纹。内容被改过会抛异常。</summary>
    public static SealResult DecryptWithFileKey(Stream cipher, Stream output, ReadOnlySpan<byte> fileKey, Action<long>? progress = null, CancellationToken ct = default)
    {
        using var id = new FileKeyIdentity(fileKey);
        using var plain = AgeEncrypt.DecryptReader(cipher, id);
        using var sha = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        var buf = new byte[1 << 16];
        long total = 0;
        int n;
        try
        {
            while ((n = plain.Read(buf, 0, buf.Length)) > 0)
            {
                ct.ThrowIfCancellationRequested();
                sha.AppendData(buf, 0, n);
                output.Write(buf, 0, n);
                total += n;
                progress?.Invoke(total);
            }
        }
        finally { CryptographicOperations.ZeroMemory(buf); }
        return new SealResult(total, Hex(sha.GetHashAndReset()));
    }

    /// <summary>不用钥匙，光看锁好的文件算出原文大小。</summary>
    public static long PlainSize(string cipherPath)
    {
        using var f = new FileStream(cipherPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
        long payload = f.Length - AgeHeader.Parse(f).PayloadOffset - Nonce;
        if (payload < Tag) return 0;
        long chunks = (payload + Chunk + Tag - 1) / (Chunk + Tag);
        return payload - chunks * Tag;
    }

    public static (long, string) HashStream(Stream s, CancellationToken ct = default)
    {
        using var sha = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        var buf = new byte[1 << 16];
        long total = 0;
        int n;
        while ((n = s.Read(buf, 0, buf.Length)) > 0) { ct.ThrowIfCancellationRequested(); sha.AppendData(buf, 0, n); total += n; }
        CryptographicOperations.ZeroMemory(buf);
        return (total, Hex(sha.GetHashAndReset()));
    }

    internal static string Hex(byte[] b) => Convert.ToHexStringLower(b);
}

/// <summary>一边读一边算指纹。</summary>
internal sealed class HashingReadStream(Stream inner, CancellationToken ct) : Stream
{
    private readonly IncrementalHash _sha = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
    public long Total { get; private set; }
    public string FinishHex() => AgeBox.Hex(_sha.GetHashAndReset());
    public override int Read(byte[] buffer, int offset, int count) => Read(buffer.AsSpan(offset, count));
    public override int Read(Span<byte> buffer)
    {
        ct.ThrowIfCancellationRequested();
        int n = inner.Read(buffer);
        _sha.AppendData(buffer[..n]);
        Total += n;
        return n;
    }
    public override bool CanRead => true;
    public override bool CanSeek => false;
    public override bool CanWrite => false;
    public override long Length => throw new NotSupportedException();
    public override long Position { get => Total; set => throw new NotSupportedException(); }
    public override void Flush() { }
    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
    public override void SetLength(long value) => throw new NotSupportedException();
    public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    protected override void Dispose(bool d) { if (d) _sha.Dispose(); base.Dispose(d); }
}
