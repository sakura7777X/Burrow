using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Vault.Core;

public sealed class Settings
{
    /// <summary>投信口（公钥）。不是秘密。钥匙本身从不保存。</summary>
    public string? Recipient { get; set; }
    /// <summary>重新输过密钥并打开了测试文件，才会变成 true。</summary>
    public bool Enabled { get; set; }
    public int SealDelaySeconds { get; set; } = 60;
    public int GrantMinutes { get; set; } = 10;
    public int TrashDays { get; set; } = 30;
    public string DriveLetter { get; set; } = "V";
    public List<string> ExtraBrowsers { get; set; } = [];

    // Telegram：全部可选，不填就完全不联网
    public string? TelegramTokenProtected { get; set; }
    public long? TelegramChatId { get; set; }
    public string? TelegramChatName { get; set; }
    public bool TelegramHideNames { get; set; }
    public long TelegramSentSeq { get; set; }

    /// <summary>只有虚拟机自动测试会打开；打开时小窗口顶上会一直显示红字。</summary>
    public bool TestMode { get; set; }

    public void Clamp()
    {
        SealDelaySeconds = Math.Clamp(SealDelaySeconds, TestMode ? 1 : 10, 3600);
        GrantMinutes = Math.Clamp(GrantMinutes, 1, 60);
        TrashDays = Math.Clamp(TrashDays, TestMode ? 0 : 1, 365);
        DriveLetter = DriveLetter.Length == 1 && char.IsAsciiLetter(DriveLetter[0]) && char.ToUpperInvariant(DriveLetter[0]) > 'C'
            ? DriveLetter.ToUpperInvariant() : "V";
        ExtraBrowsers = ExtraBrowsers.Where(p => TrustedPrograms.KindByName(p) != CallerKind.Other).Distinct(StringComparer.OrdinalIgnoreCase).Take(8).ToList();
    }
}

public sealed class SettingsStore(string dir)
{
    private static readonly JsonSerializerOptions Json = new() { WriteIndented = true, Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping, DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull };
    private readonly Lock _lock = new();
    private string FilePath => Path.Combine(dir, "settings.json");
    private string SlotPath => Path.Combine(dir, "recipient.txt");

    /// <summary>设置全坏了又救不回来。这时什么都不许改，更不许重新设密钥。</summary>
    public bool Broken { get; private set; }

    public Settings Current { get; private set; } = new();

    /// <summary>读不出来时返回 false；这时不能当成“第一次使用”，否则会给已有的金库换投信口。</summary>
    public bool Load(out string? problem)
    {
        problem = null;
        lock (_lock)
        {
            if (!File.Exists(FilePath) && !File.Exists(FilePath + ".bak") && !File.Exists(SlotPath)) { Current = new(); return true; }
            foreach (var p in new[] { FilePath, FilePath + ".bak" })
            {
                try
                {
                    var s = JsonSerializer.Deserialize<Settings>(File.ReadAllText(p, Encoding.UTF8), Json);
                    if (s == null) continue;
                    s.Clamp();
                    Current = s;
                    if (p != FilePath) problem = "设置文件坏了，已改用上一份";
                    return true;
                }
                catch (Exception e) when (e is IOException or JsonException or UnauthorizedAccessException) { }
            }
            // 投信口另外单独存了一份。只要它还在，保险柜就能照常工作，只是别的设置回到默认
            try
            {
                var slot = File.ReadAllText(SlotPath, Encoding.UTF8).Trim();
                _ = Age.Recipients.X25519Recipient.Parse(slot);
                Current = new Settings { Recipient = slot, Enabled = true };
                problem = "设置文件坏了，已恢复成默认设置。密钥不变，Telegram 要重新接一次";
                return true;
            }
            catch (Exception e) when (e is IOException or FormatException or UnauthorizedAccessException) { }
            problem = "设置文件坏了，几份都读不出来";
            Broken = true;
            return false;
        }
    }

    public void Update(Action<Settings> change)
    {
        lock (_lock)
        {
            if (Broken) throw new VaultException("设置文件坏了，现在什么都不能改");
            var copy = JsonSerializer.Deserialize<Settings>(JsonSerializer.Serialize(Current, Json), Json)!;
            change(copy);
            copy.Clamp();
            var bytes = Encoding.UTF8.GetBytes(JsonSerializer.Serialize(copy, Json));
            SafeFile.Replace(FilePath, bytes);
            SafeFile.Replace(FilePath + ".bak", bytes);
            if (copy.Enabled && copy.Recipient != null && copy.Recipient != Current.Recipient) SafeFile.Replace(SlotPath, Encoding.UTF8.GetBytes(copy.Recipient));
            Current = copy;
        }
    }
}
