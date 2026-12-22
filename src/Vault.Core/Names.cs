using System.Text;

namespace Vault.Core;

public static class Names
{
    public const int MaxLength = 255;
    private static readonly HashSet<string> Reserved = new(StringComparer.OrdinalIgnoreCase)
    {
        "CON","PRN","AUX","NUL","CONIN$","CONOUT$",
        "COM1","COM2","COM3","COM4","COM5","COM6","COM7","COM8","COM9",
        "LPT1","LPT2","LPT3","LPT4","LPT5","LPT6","LPT7","LPT8","LPT9",
    };

    public static bool IsValid(string name)
    {
        if (string.IsNullOrEmpty(name) || name.Length > MaxLength) return false;
        if (name is "." or ".." || name[^1] is ' ' or '.') return false;
        foreach (char c in name)
            if (c < 32 || "\\/:*?\"<>|".Contains(c)) return false;
        int dot = name.IndexOf('.');
        return !Reserved.Contains((dot < 0 ? name : name[..dot]).TrimEnd());
    }

    public static string Sanitize(string name)
    {
        var sb = new StringBuilder(name.Length);
        foreach (char c in name) sb.Append(c < 32 || "\\/:*?\"<>|".Contains(c) ? '_' : c);
        var s = sb.ToString().TrimEnd(' ', '.');
        if (s.Length > MaxLength)
        {
            var ext = Ext(s);
            if (ext.Length > 32) ext = "";
            s = CutTo(s[..^ext.Length], MaxLength - ext.Length) + ext;
        }
        if (s.Length == 0) s = "未命名";
        return IsValid(s) ? s : "_" + CutTo(s, MaxLength - 1);
    }

    public static string Ext(string name)
    {
        int i = name.LastIndexOf('.');
        return i <= 0 ? "" : name[i..];
    }

    /// <summary>重名时加 (1)、(2)……，绝不盖掉旧文件。</summary>
    public static string Unique(string name, Func<string, bool> exists)
    {
        if (!exists(name)) return name;
        var ext = Ext(name);
        if (ext.Length > 32) ext = "";
        var stem = name[..^ext.Length];
        for (int i = 1; ; i++)
        {
            var tail = $" ({i}){ext}";
            var candidate = CutTo(stem, MaxLength - tail.Length) + tail;
            if (!exists(candidate)) return candidate;
        }
    }

    private static string CutTo(string s, int max)
    {
        if (s.Length <= max) return s;
        if (char.IsHighSurrogate(s[max - 1])) max--;
        return s[..max];
    }

    /// <summary>浏览器还没下完的临时文件。不封存，断了还能接着下。</summary>
    public static bool IsPartial(string name) =>
        name.EndsWith(".part", StringComparison.OrdinalIgnoreCase) || name.EndsWith(".crdownload", StringComparison.OrdinalIgnoreCase);

    /// <summary>谷歌浏览器刚开始下载时会先用 .tmp，随后很快改名。</summary>
    public static bool IsSoftPartial(string name) => name.EndsWith(".tmp", StringComparison.OrdinalIgnoreCase);
}
