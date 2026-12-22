using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;

namespace Vault.VmTest;

/// <summary>只在本机开的小网站：给浏览器下载用，也接收浏览器上传。内容由种子算出来，不占硬盘。</summary>
internal sealed class Site : IDisposable
{
    private readonly TcpListener _l = new(IPAddress.Loopback, 0);
    private readonly CancellationTokenSource _stop = new();
    /// <summary>下载时每秒最多给多少字节，0 表示不限。暂停续传测试时用。</summary>
    public long SlowBytesPerSecond;
    public ConcurrentDictionary<string, string> Uploads { get; } = new();
    public ConcurrentQueue<string> Ranges { get; } = new();
    public int Port => ((IPEndPoint)_l.LocalEndpoint).Port;

    public Site() { _l.Start(); _ = Task.Run(Loop); }
    public string Link(string name, long size, int seed) => $"http://127.0.0.1:{Port}/dl/{seed}/{size}/{Uri.EscapeDataString(name)}";
    public string PageUrl => $"http://127.0.0.1:{Port}/page";

    /// <summary>第 pos 字节开始的内容。每 64 KB 一块，块内用种子和块号算出来。开头 32 字节是可读的暗号。</summary>
    public static void Fill(int seed, long pos, Span<byte> b)
    {
        const int B = 65536;
        Span<byte> block = new byte[B];
        for (int done = 0; done < b.Length;)
        {
            long at = pos + done, n = at / B; int off = (int)(at % B);
            Block(seed, n, block);
            int k = Math.Min(B - off, b.Length - done);
            block.Slice(off, k).CopyTo(b[done..]);
            done += k;
        }
    }
    private static void Block(int seed, long n, Span<byte> b)
    {
        ulong x = (ulong)(uint)seed * 0x9E3779B97F4A7C15UL + (ulong)n * 0xD1B54A32D192ED03UL + 1;
        var u = System.Runtime.InteropServices.MemoryMarshal.Cast<byte, ulong>(b);
        for (int i = 0; i < u.Length; i++) { x ^= x << 13; x ^= x >> 7; x ^= x << 17; u[i] = x; }
        if (n == 0) { b[..64].Fill((byte)' '); Encoding.ASCII.GetBytes(Mark(seed), b); }
    }
    public static string Mark(int seed) => $"FVTEST-MARK-{seed:D10}-OK";
    public static string Sha(int seed, long size)
    {
        using var h = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        var b = new byte[1 << 20];
        for (long p = 0; p < size; p += b.Length) { int n = (int)Math.Min(b.Length, size - p); Fill(seed, p, b.AsSpan(0, n)); h.AppendData(b, 0, n); }
        return Convert.ToHexStringLower(h.GetHashAndReset());
    }

    private async Task Loop()
    {
        while (!_stop.IsCancellationRequested)
        {
            TcpClient c;
            try { c = await _l.AcceptTcpClientAsync(_stop.Token); } catch (Exception) { return; }
            _ = Task.Run(async () => { try { using (c) await Serve(c.GetStream()); } catch (Exception e) when (e is IOException or SocketException or OperationCanceledException or FormatException) { } });
        }
    }

    private async Task Serve(NetworkStream s)
    {
        var head = new StringBuilder();
        var one = new byte[1];
        while (!head.ToString().EndsWith("\r\n\r\n") && head.Length < 32768) { if (await s.ReadAsync(one, _stop.Token) == 0) return; head.Append((char)one[0]); }
        var lines = head.ToString().Split("\r\n");
        var first = lines[0].Split(' ');
        var hs = lines.Skip(1).Select(x => x.Split(':', 2)).Where(x => x.Length == 2).GroupBy(x => x[0].Trim().ToLowerInvariant()).ToDictionary(g => g.Key, g => g.First()[1].Trim());
        var parts = first[1].Trim('/').Split('/');
        if (first[0] == "GET" && parts is ["dl", var seedS, var sizeS, var name])
        {
            int seed = int.Parse(seedS); long size = long.Parse(sizeS), from = 0;
            if (hs.TryGetValue("range", out var r) && r.StartsWith("bytes=")) { from = long.Parse(r[6..].Split('-')[0]); Ranges.Enqueue(r); }
            var h = $"HTTP/1.1 {(from > 0 ? "206 Partial Content" : "200 OK")}\r\nContent-Type: application/octet-stream\r\nContent-Length: {size - from}\r\nAccept-Ranges: bytes\r\nETag: \"{seed}-{size}\"\r\nLast-Modified: Wed, 01 Jan 2025 00:00:00 GMT\r\nContent-Disposition: attachment; filename*=UTF-8''{name}\r\n{(from > 0 ? $"Content-Range: bytes {from}-{size - 1}/{size}\r\n" : "")}Connection: close\r\n\r\n";
            await s.WriteAsync(Encoding.ASCII.GetBytes(h), _stop.Token);
            var b = new byte[1 << 18];
            for (long p = from; p < size;)
            {
                int n = (int)Math.Min(b.Length, size - p);
                Fill(seed, p, b.AsSpan(0, n));
                await s.WriteAsync(b.AsMemory(0, n), _stop.Token);
                p += n;
                if (SlowBytesPerSecond > 0) await Task.Delay((int)(1000L * n / SlowBytesPerSecond), _stop.Token);
            }
            return;
        }
        if (first[0] == "POST" && parts is ["up", var tag])
        {
            long left = long.Parse(hs["content-length"]);
            using var sha = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
            var b = new byte[1 << 16];
            while (left > 0) { int n = await s.ReadAsync(b.AsMemory(0, (int)Math.Min(b.Length, left)), _stop.Token); if (n == 0) return; sha.AppendData(b, 0, n); left -= n; }
            Uploads[tag] = Convert.ToHexStringLower(sha.GetHashAndReset());
            await Text(s, "text/plain", "got");
            return;
        }
        if (parts is ["page"]) await Text(s, "text/html; charset=utf-8", "<!doctype html><title>t</title><p>保险柜自动测试，别关这个窗口</p><input type=file id=f>");
        else await s.WriteAsync("HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"u8.ToArray(), _stop.Token);
    }
    private async Task Text(NetworkStream s, string type, string body)
    {
        var b = Encoding.UTF8.GetBytes(body);
        await s.WriteAsync(Encoding.ASCII.GetBytes($"HTTP/1.1 200 OK\r\nContent-Type: {type}\r\nContent-Length: {b.Length}\r\nConnection: close\r\n\r\n"), _stop.Token);
        await s.WriteAsync(b, _stop.Token);
    }
    public void Dispose() { _stop.Cancel(); _l.Stop(); }
}
