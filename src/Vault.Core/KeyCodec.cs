using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using System.Text;
using Age.Recipients;

namespace Vault.Core;

/// <summary>
/// 64 位十六进制密钥 与 age 身份 之间的换算。
/// 密钥就是 32 个随机字节，也就是 X25519 私钥；age 身份只是同一把钥匙的另一种写法（Bech32）。
/// </summary>
public static class KeyCodec
{
    public const int HexLength = 64;
    private const string Charset = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
    private const string Hrp = "age-secret-key-";

    public static byte[] NewKey() => RandomNumberGenerator.GetBytes(32);

    /// <summary>把用户输入的字读成密钥。空格、横线、换行会被忽略；有任何别的字或长度不对就返回 null。</summary>
    public static byte[]? ParseHex(ReadOnlySpan<char> text)
    {
        var key = new byte[32];
        int n = 0;
        foreach (char c0 in text)
        {
            char c = c0;
            if (c is ' ' or '-' or '\r' or '\n' or '\t' or '\u3000' or '\u00a0') continue;
            if (c >= '\uFF01' && c <= '\uFF5E') c = (char)(c - 0xFEE0); // 全角转半角
            int v = c switch
            {
                >= '0' and <= '9' => c - '0',
                >= 'a' and <= 'f' => c - 'a' + 10,
                >= 'A' and <= 'F' => c - 'A' + 10,
                _ => -1,
            };
            if (v < 0 || n >= HexLength) { CryptographicOperations.ZeroMemory(key); return null; }
            key[n >> 1] = (byte)((key[n >> 1] << 4) | v);
            n++;
        }
        if (n != HexLength) { CryptographicOperations.ZeroMemory(key); return null; }
        return key;
    }

    /// <summary>数一数输入里有几个有效的十六进制字，给界面提示用。</summary>
    public static (int Digits, bool HasBad) Count(ReadOnlySpan<char> text)
    {
        int n = 0; bool bad = false;
        foreach (char c0 in text)
        {
            char c = c0;
            if (c is ' ' or '-' or '\r' or '\n' or '\t' or '\u3000' or '\u00a0') continue;
            if (c >= '\uFF01' && c <= '\uFF5E') c = (char)(c - 0xFEE0);
            if (char.IsAsciiHexDigit(c)) n++; else bad = true;
        }
        return (n, bad);
    }

    public static char[] ToHex(ReadOnlySpan<byte> key)
    {
        const string digits = "0123456789abcdef";
        var r = new char[key.Length * 2];
        for (int i = 0; i < key.Length; i++)
        {
            r[i * 2] = digits[key[i] >> 4];
            r[i * 2 + 1] = digits[key[i] & 15];
        }
        return r;
    }

    /// <summary>写成 age 官方工具认识的样子：AGE-SECRET-KEY-1……。用完请清零返回的数组。</summary>
    public static char[] ToAgeIdentity(ReadOnlySpan<byte> key)
    {
        if (key.Length != 32) throw new ArgumentException("密钥必须是 32 字节");
        // 8 位一组改成 5 位一组
        var data = new byte[52];
        int acc = 0, bits = 0, n = 0;
        foreach (byte b in key)
        {
            acc = ((acc << 8) | b) & 0xfff;
            bits += 8;
            while (bits >= 5) { bits -= 5; data[n++] = (byte)((acc >> bits) & 31); }
        }
        if (bits > 0) data[n++] = (byte)((acc << (5 - bits)) & 31);

        uint chk = 1;
        foreach (char c in Hrp) chk = Step(chk) ^ (uint)(c >> 5);
        chk = Step(chk);
        foreach (char c in Hrp) chk = Step(chk) ^ (uint)(c & 31);
        for (int i = 0; i < n; i++) chk = Step(chk) ^ data[i];
        for (int i = 0; i < 6; i++) chk = Step(chk);
        chk ^= 1;

        var result = new char[Hrp.Length + 1 + n + 6];
        int p = 0;
        foreach (char c in Hrp) result[p++] = char.ToUpperInvariant(c);
        result[p++] = '1';
        for (int i = 0; i < n; i++) result[p++] = char.ToUpperInvariant(Charset[data[i]]);
        for (int i = 0; i < 6; i++) result[p++] = char.ToUpperInvariant(Charset[(int)((chk >> (5 * (5 - i))) & 31)]);
        CryptographicOperations.ZeroMemory(data);
        return result;
    }

    private static uint Step(uint pre)
    {
        uint b = pre >> 25;
        return ((pre & 0x1ffffff) << 5)
            ^ ((b & 1) != 0 ? 0x3b6a57b2u : 0) ^ ((b & 2) != 0 ? 0x26508e6du : 0)
            ^ ((b & 4) != 0 ? 0x1ea119fau : 0) ^ ((b & 8) != 0 ? 0x3d4233ddu : 0)
            ^ ((b & 16) != 0 ? 0x2a1462b3u : 0);
    }

    /// <summary>
    /// 直接用 32 字节做出身份对象，不经过文字，免得密钥以字符串形式留在内存里抹不掉。
    /// 传进来的数组会被复制；返回的对象 Dispose 时会清零。
    /// </summary>
    public static X25519Identity ToIdentity(ReadOnlySpan<byte> key)
    {
        if (key.Length != 32) throw new ArgumentException("密钥必须是 32 字节");
        return NewIdentity(key.ToArray());
    }

    [UnsafeAccessor(UnsafeAccessorKind.Constructor)]
    private static extern X25519Identity NewIdentity(byte[] raw);

    /// <summary>“投信口”的指纹。公开信息，用来核对投信口有没有被人换掉。</summary>
    public static string Fingerprint(string recipient)
    {
        var h = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(recipient)));
        return $"{h[..4]}-{h[4..8]}-{h[8..12]}-{h[12..16]}";
    }
}
