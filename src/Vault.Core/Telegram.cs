using System.Net;
using System.Net.Http.Json;
using System.Text;
using System.Text.Json;

namespace Vault.Core;

/// <summary>把令牌锁起来保存。Windows 上用系统的 DPAPI，只有本机的 SYSTEM 账户能解开。</summary>
public interface ISecretBox
{
    string Protect(string plain);
    string? Unprotect(string protectedText);
}

public sealed record TelegramStatus(bool Configured, bool Ok, string Message, long Waiting);

/// <summary>
/// Telegram 副本。没填令牌就完全不联网。
/// 本机日志本身就是“待发队列”：只记着发到第几条，断网多久都不会漏。
/// </summary>
public sealed class TelegramSender(LogBook log, SettingsStore settings, ISecretBox box, HttpMessageHandler? handler = null, TimeProvider? time = null) : IDisposable
{
    public const int MaxText = 3800;
    private readonly HttpClient _http = new(handler ?? new SocketsHttpHandler { PooledConnectionLifetime = TimeSpan.FromMinutes(5), ConnectTimeout = TimeSpan.FromSeconds(15) }) { Timeout = TimeSpan.FromSeconds(40) };
    private readonly TimeProvider _time = time ?? TimeProvider.System;
    private int _failures;
    private bool _ok = true;
    private string _message = "";
    private string? _refusedToken;

    public TelegramStatus Status()
    {
        var s = settings.Current;
        if (s.TelegramTokenProtected == null || s.TelegramChatId == null) return new(false, true, "没有设置（可以不设）", 0);
        return new(true, _ok, _ok ? "正常" : _message, Math.Max(0, log.LastSeq - s.TelegramSentSeq));
    }

    /// <summary>发一批。返回下次该隔多久再叫。</summary>
    public async Task<TimeSpan> StepAsync(CancellationToken ct)
    {
        var s = settings.Current;
        if (s.TelegramTokenProtected == null || s.TelegramChatId == null) return TimeSpan.FromSeconds(30);
        if (_refusedToken == s.TelegramTokenProtected) return TimeSpan.FromMinutes(1); // 令牌不对，等用户重填
        var token = box.Unprotect(s.TelegramTokenProtected);
        if (token == null) { Fail("令牌读不出来，请重新填一次"); _refusedToken = s.TelegramTokenProtected; return TimeSpan.FromMinutes(1); }

        long from = s.TelegramSentSeq;
        if (from > log.LastSeq) { settings.Update(x => x.TelegramSentSeq = log.LastSeq); return TimeSpan.FromSeconds(1); }
        var batch = log.ReadAfter(from, 200);
        if (batch.Count == 0)
        {
            if (log.LastSeq > from) settings.Update(x => x.TelegramSentSeq = log.LastSeq); // 这些记录本机已经没有了
            return TimeSpan.FromSeconds(3);
        }
        var sb = new StringBuilder();
        long upTo = from;
        foreach (var r in batch)
        {
            var line = Line(r, s.TelegramHideNames);
            if (sb.Length > 0 && sb.Length + line.Length + 1 > MaxText) break;
            if (sb.Length > 0) sb.Append('\n');
            sb.Append(line);
            upTo = r.Seq;
        }
        var (result, wait) = await SendAsync(token, s.TelegramChatId.Value, sb.ToString(), ct).ConfigureAwait(false);
        switch (result)
        {
            case Result.Sent:
                _failures = 0; _ok = true; _message = "";
                settings.Update(x => { if (x.TelegramChatId == s.TelegramChatId) x.TelegramSentSeq = upTo; });
                return upTo < log.LastSeq ? TimeSpan.FromSeconds(1.2) : TimeSpan.FromSeconds(3);
            case Result.BadToken:
                _refusedToken = s.TelegramTokenProtected;
                return TimeSpan.FromMinutes(1);
            default:
                _failures++;
                return wait ?? TimeSpan.FromSeconds(Math.Min(300, 5 * Math.Pow(2, Math.Min(_failures - 1, 6))));
        }
    }

    private static string Line(LogRecord r, bool hide)
    {
        var text = $"{r.Time:MM-dd HH:mm:ss} {r.Describe(hide)}  #{r.Seq} {r.Hash?[..8]}";
        return text.Length <= 900 ? text : text[..900] + "…";
    }

    private enum Result { Sent, Retry, BadToken }

    private async Task<(Result, TimeSpan?)> SendAsync(string token, long chat, string text, CancellationToken ct)
    {
        try
        {
            using var resp = await _http.PostAsJsonAsync($"https://api.telegram.org/bot{token}/sendMessage",
                new { chat_id = chat, text, disable_web_page_preview = true, link_preview_options = new { is_disabled = true } }, ct).ConfigureAwait(false);
            if (resp.IsSuccessStatusCode) return (Result.Sent, null);
            var body = await resp.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
            switch (resp.StatusCode)
            {
                case HttpStatusCode.Unauthorized or HttpStatusCode.NotFound:
                    Fail("Telegram 说令牌不对，请重新填一次");
                    return (Result.BadToken, null);
                case HttpStatusCode.TooManyRequests:
                    int after = 30;
                    try { after = JsonDocument.Parse(body).RootElement.GetProperty("parameters").GetProperty("retry_after").GetInt32(); }
                    catch (Exception e) when (e is JsonException or KeyNotFoundException or InvalidOperationException) { }
                    Fail("Telegram 让我们慢一点，稍后自动补发");
                    return (Result.Retry, TimeSpan.FromSeconds(Math.Clamp(after, 1, 3600)));
                case HttpStatusCode.Forbidden:
                    Fail("机器人被你拉黑或删掉了对话，请在 Telegram 里重新点“开始”");
                    return (Result.Retry, TimeSpan.FromMinutes(10));
                default:
                    Fail($"Telegram 没收下（{(int)resp.StatusCode}），稍后自动补发");
                    return (Result.Retry, null);
            }
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
        catch (Exception e) when (e is HttpRequestException or OperationCanceledException or IOException)
        {
            // 不能把异常原文写出来，里面可能带着令牌
            Fail("连不上 Telegram，连上后自动补发");
            return (Result.Retry, null);
        }
    }

    private void Fail(string m) { _ok = false; _message = m; }

    /// <summary>核对令牌，返回机器人的名字。</summary>
    public async Task<string> CheckTokenAsync(string token, CancellationToken ct)
    {
        if (!LooksLikeToken(token)) throw new VaultException("这不像机器人的令牌。它应该是“一串数字:一串字母”的样子");
        var r = await CallAsync(token, "getMe", ct).ConfigureAwait(false);
        return r.GetProperty("username").GetString() ?? "";
    }

    public static bool LooksLikeToken(string t)
    {
        int c = t.IndexOf(':');
        return c is >= 5 and <= 20 && t.Length - c is >= 30 and <= 80 && t[..c].All(char.IsAsciiDigit) && t[(c + 1)..].All(x => char.IsAsciiLetterOrDigit(x) || x is '_' or '-');
    }

    /// <summary>找到发来这个配对数字的人。只认这个数字，别人给机器人发消息没用。</summary>
    public async Task<(long ChatId, string Name)?> FindPairAsync(string token, string code, CancellationToken ct)
    {
        var updates = await CallAsync(token, "getUpdates?timeout=0&allowed_updates=%5B%22message%22%5D", ct).ConfigureAwait(false);
        foreach (var u in updates.EnumerateArray().Reverse())
        {
            if (!u.TryGetProperty("message", out var m) || !m.TryGetProperty("text", out var t)) continue;
            if (t.GetString()?.Trim() != code) continue;
            var chat = m.GetProperty("chat");
            if (chat.GetProperty("type").GetString() != "private") continue;
            var name = chat.TryGetProperty("first_name", out var f) ? f.GetString() ?? "" : "";
            return (chat.GetProperty("id").GetInt64(), name);
        }
        return null;
    }

    private async Task<JsonElement> CallAsync(string token, string method, CancellationToken ct)
    {
        try
        {
            using var resp = await _http.GetAsync($"https://api.telegram.org/bot{token}/{method}", ct).ConfigureAwait(false);
            if (resp.StatusCode is HttpStatusCode.Unauthorized or HttpStatusCode.NotFound) throw new VaultException("Telegram 说令牌不对，请检查有没有抄漏");
            if (resp.StatusCode == HttpStatusCode.Conflict) throw new VaultException("这个机器人正被别的程序用着。请新建一个机器人，专门给保险柜用");
            if (!resp.IsSuccessStatusCode) throw new VaultException($"Telegram 没有正常回应（{(int)resp.StatusCode}），请稍后再试");
            using var doc = JsonDocument.Parse(await resp.Content.ReadAsStringAsync(ct).ConfigureAwait(false));
            return doc.RootElement.GetProperty("result").Clone();
        }
        catch (Exception e) when (e is HttpRequestException or IOException or JsonException || (e is OperationCanceledException && !ct.IsCancellationRequested))
        {
            throw new VaultException("连不上 Telegram，请检查网络");
        }
    }

    public DateTimeOffset NowLocal => _time.GetLocalNow();
    public void Dispose() => _http.Dispose();
}
