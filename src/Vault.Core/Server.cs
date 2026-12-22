using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Nodes;
using Age.Recipients;

namespace Vault.Core;

/// <summary>管家外壳告诉核心的一些情况（V 盘有没有出来之类）。</summary>
public interface IServiceShell
{
    bool DriveMounted { get; }
    string? DriveProblem { get; }
    string WinFspVersion { get; }
    /// <summary>已装好、能认出来的浏览器：firefox / chrome。</summary>
    IReadOnlyList<string> BrowsersFound { get; }
    void RemountDrive();
    void TrustedProgramsChanged();
}

/// <summary>
/// 回应小窗口的请求。要密钥的操作分两步：管家出一道只有真密钥才解得开的题，小窗口解开了才放行。
/// 主密钥自始至终不离开小窗口，管家收到的最多是“某一个文件的钥匙”。
/// </summary>
public sealed class VaultServer(VaultEngine engine, SettingsStore settings, LogBook log, TelegramSender telegram, ISecretBox box, IServiceShell shell, TimeProvider? time = null)
{
    private readonly TimeProvider _time = time ?? TimeProvider.System;
    private int _wrongKeys;

    private sealed class Session
    {
        public string? Purpose; public string[] Ids = []; public byte[]? Answer; public long AskedAt;
        public string? Ticket; public HashSet<string> TicketIds = []; public long TicketUntil;
        public string? PendingRecipient; public string? PendingAnswer;
        public string? PairToken, PairCode;
    }

    private static readonly HashSet<string> Purposes = ["fetch", "grant", "rename", "delete", "settings"];

    public void Serve(Stream stream, CancellationToken ct)
    {
        var w = new Wire(stream);
        var ses = new Session();
        while (!ct.IsCancellationRequested)
        {
            var f = w.Receive();
            if (f == null) return;
            if (f.Value.Kind != Wire.Kind.Json) throw new IOException("收到看不懂的内容");
            JsonObject reply;
            try
            {
                var req = JsonNode.Parse(f.Value.Body)!.AsObject();
                var r = Handle(req, ses, w, ct);
                if (r == null) continue; // 已经自己回过了
                r["ok"] = true;
                reply = r;
            }
            catch (VaultException e) { reply = new JsonObject { ["ok"] = false, ["error"] = e.Message }; }
            catch (Exception e) when (e is JsonException or InvalidOperationException or KeyNotFoundException or FormatException or ArgumentException or NullReferenceException)
            {
                reply = new JsonObject { ["ok"] = false, ["error"] = "请求的内容不对" };
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException)
            {
                reply = new JsonObject { ["ok"] = false, ["error"] = VaultEngine.IsDiskFull(e) ? "硬盘满了" : "读写文件时出错：" + e.Message };
            }
            w.Send(reply);
        }
    }

    private static string Str(JsonObject o, string k) => o[k]?.GetValue<string>() ?? throw new VaultException("请求里少了 " + k);
    private static string[] Ids(JsonObject o) => o["ids"]?.AsArray().Select(x => x!.GetValue<string>()).ToArray() ?? [];
    private long After(double s) => _time.GetTimestamp() + (long)(s * _time.TimestampFrequency);

    private void NeedTicket(Session s, string purpose, string? id = null, bool consume = true)
    {
        if (s.Ticket != purpose || _time.GetTimestamp() > s.TicketUntil || (id != null && !s.TicketIds.Contains(id)))
            throw new VaultException("这一步要先输入密钥");
        if (consume) s.Ticket = null; else s.TicketUntil = After(600);
    }

    private JsonObject? Handle(JsonObject q, Session ses, Wire w, CancellationToken ct)
    {
        var set = settings.Current;
        switch (Str(q, "op"))
        {
            case "status":
            {
                var c = engine.Counts();
                var t = telegram.Status();
                return new JsonObject
                {
                    ["version"] = typeof(VaultServer).Assembly.GetName().Version?.ToString(3),
                    ["enabled"] = set.Enabled, ["testMode"] = set.TestMode, ["rev"] = engine.Revision,
                    ["fingerprint"] = set.Recipient == null ? null : KeyCodec.Fingerprint(set.Recipient),
                    ["drive"] = set.DriveLetter, ["trashDays"] = set.TrashDays, ["mounted"] = shell.DriveMounted, ["driveProblem"] = shell.DriveProblem, ["winfsp"] = shell.WinFspVersion,
                    ["browsers"] = new JsonArray(shell.BrowsersFound.Select(b => (JsonNode)b!).ToArray()),
                    ["sealed"] = c.Sealed, ["unsealed"] = c.Unsealed, ["trashed"] = c.Trashed, ["lastLog"] = log.LastSeq,
                    ["tgConfigured"] = t.Configured, ["tgOk"] = t.Ok, ["tgMessage"] = t.Message, ["tgWaiting"] = t.Waiting,
                };
            }
            case "list":
                return new JsonObject { ["rev"] = engine.Revision, ["files"] = JsonSerializer.SerializeToNode(engine.Rows()) };

            // ── 第一次设置 ──
            case "setup.begin":
            {
                if (set.Enabled || settings.Broken) throw new VaultException(settings.Broken ? "设置文件坏了，不能重新设密钥" : "保险柜已经设好密钥了，不能再换投信口");
                var recipient = Str(q, "recipient");
                _ = X25519Recipient.Parse(recipient); // 格式不对会抛异常
                ses.PendingRecipient = recipient;
                ses.PendingAnswer = Convert.ToHexString(RandomNumberGenerator.GetBytes(16));
                return new JsonObject { ["test"] = Convert.ToBase64String(AgeBox.SealBytes(System.Text.Encoding.UTF8.GetBytes("这是测试文件，能看到这行字说明密钥是对的。" + ses.PendingAnswer), recipient)) };
            }
            case "setup.finish":
            {
                if (set.Enabled) throw new VaultException("保险柜已经设好密钥了");
                if (ses.PendingRecipient == null || !Str(q, "text").EndsWith(ses.PendingAnswer!, StringComparison.Ordinal) || Str(q, "text").Length < 32)
                    throw new VaultException("测试文件没有打开，不能启用");
                var rec = ses.PendingRecipient;
                settings.Update(s => { if (s.Enabled) throw new VaultException("保险柜已经设好密钥了"); s.Recipient = rec; s.Enabled = true; });
                ses.PendingRecipient = null;
                log.Event("密钥设好了，保险柜正式启用", note: "投信口指纹 " + KeyCodec.Fingerprint(rec));
                return [];
            }

            // ── 证明手里有密钥 ──
            case "auth.begin":
            {
                if (!set.Enabled) throw new VaultException("还没设好密钥");
                var purpose = Str(q, "purpose");
                if (!Purposes.Contains(purpose)) throw new VaultException("不认识的操作");
                ses.Ticket = null;
                ses.Purpose = purpose;
                ses.Ids = Ids(q);
                ses.Answer = RandomNumberGenerator.GetBytes(32);
                ses.AskedAt = _time.GetTimestamp();
                var headers = new JsonObject();
                if (purpose is "fetch" or "grant")
                    foreach (var id in ses.Ids) headers[id] = Convert.ToBase64String(engine.HeaderOf(id));
                return new JsonObject { ["challenge"] = Convert.ToBase64String(AgeBox.SealBytes(ses.Answer, set.Recipient!)), ["headers"] = headers };
            }
            case "auth.finish":
            {
                var proof = Convert.FromBase64String(Str(q, "proof"));
                var want = ses.Answer; ses.Answer = null;
                if (want == null || _time.GetElapsedTime(ses.AskedAt) > TimeSpan.FromMinutes(10)) throw new VaultException("等太久了，请重新来一次");
                if (!CryptographicOperations.FixedTimeEquals(want, proof)) { CountWrongKey(); throw new VaultException("密钥不对"); }
                Interlocked.Exchange(ref _wrongKeys, 0);
                ses.Ticket = ses.Purpose; ses.TicketIds = [.. ses.Ids]; ses.TicketUntil = After(600);
                return [];
            }
            case "auth.wrong":
                CountWrongKey();
                return [];

            // ── 文件 ──
            case "store":
                return Store(q, w, ct);
            case "fetch":
            {
                var id = Str(q, "id");
                NeedTicket(ses, "fetch", id, consume: false);
                using var f = engine.OpenCipher(id, out var name, out var sha, out var size, out var modified);
                w.Send(new JsonObject { ["ok"] = true, ["name"] = name, ["sha"] = sha, ["size"] = size, ["modified"] = modified });
                var buf = new byte[256 * 1024];
                int n;
                while ((n = f.Read(buf)) > 0) { ct.ThrowIfCancellationRequested(); w.SendData(buf.AsSpan(0, n)); }
                w.SendEnd();
                return null;
            }
            case "fetch.done":
            {
                var id = Str(q, "id");
                NeedTicket(ses, "fetch", id, consume: false);
                engine.NoteTakenOut(id);
                return [];
            }
            case "grant":
            {
                var id = Str(q, "id");
                NeedTicket(ses, "grant", id);
                var key = Convert.FromBase64String(Str(q, "fileKey"));
                try { engine.AddGrant(id, Str(q, "browser") == "firefox" ? CallerKind.Firefox : CallerKind.Chrome, key); }
                finally { CryptographicOperations.ZeroMemory(key); }
                return [];
            }
            case "revoke": engine.RevokeGrant(Str(q, "id")); return []; // 收回不用密钥
            case "rename":
            {
                var id = Str(q, "id");
                NeedTicket(ses, "rename", id);
                return new JsonObject { ["name"] = engine.RenameByOwner(id, Str(q, "name")) };
            }
            case "delete":
            {
                var ids = Ids(q);
                foreach (var id in ids) NeedTicket(ses, "delete", id, consume: false);
                ses.Ticket = null;
                foreach (var id in ids) engine.Trash(id, ct);
                return [];
            }
            case "restore": engine.Restore(Str(q, "id")); return [];
            case "seal": engine.SealNow(Str(q, "id"), ct); return []; // 提前上锁不用密钥

            // ── 设置 ──
            case "settings.get":
                return new JsonObject
                {
                    ["sealDelay"] = set.SealDelaySeconds, ["grantMinutes"] = set.GrantMinutes, ["trashDays"] = set.TrashDays, ["drive"] = set.DriveLetter,
                    ["extra"] = new JsonArray(set.ExtraBrowsers.Select(b => (JsonNode)b!).ToArray()),
                    ["hideNames"] = set.TelegramHideNames, ["tgName"] = set.TelegramChatId == null ? null : set.TelegramChatName ?? "",
                };
            case "settings.set":
            {
                NeedTicket(ses, "settings");
                bool drive = false, extra = false;
                settings.Update(s =>
                {
                    if (q["sealDelay"] is { } a) s.SealDelaySeconds = a.GetValue<int>();
                    if (q["grantMinutes"] is { } b) s.GrantMinutes = b.GetValue<int>();
                    if (q["trashDays"] is { } c) s.TrashDays = c.GetValue<int>();
                    if (q["hideNames"] is { } h) s.TelegramHideNames = h.GetValue<bool>();
                    if (q["drive"] is { } d) { var v = d.GetValue<string>(); drive = v != s.DriveLetter; s.DriveLetter = v; }
                    if (q["extra"] is JsonArray x) { extra = true; s.ExtraBrowsers = x.Select(y => WinPath.Normalize(y!.GetValue<string>())).ToList(); }
                });
                log.Event("改了设置（用了密钥）", program: "小窗口");
                if (extra) shell.TrustedProgramsChanged();
                if (drive) shell.RemountDrive();
                return [];
            }
            case "telegram.token":
            {
                NeedTicket(ses, "settings");
                var token = Str(q, "token").Trim();
                var bot = telegram.CheckTokenAsync(token, ct).GetAwaiter().GetResult();
                ses.PairToken = token;
                ses.PairCode = RandomNumberGenerator.GetInt32(100000, 1000000).ToString();
                return new JsonObject { ["bot"] = bot, ["code"] = ses.PairCode };
            }
            case "telegram.pair":
            {
                if (ses.PairToken == null) throw new VaultException("请先填令牌");
                var hit = telegram.FindPairAsync(ses.PairToken, ses.PairCode!, ct).GetAwaiter().GetResult();
                if (hit == null) return new JsonObject { ["found"] = false };
                var protectedToken = box.Protect(ses.PairToken);
                settings.Update(s =>
                {
                    s.TelegramTokenProtected = protectedToken; s.TelegramChatId = hit.Value.ChatId; s.TelegramChatName = hit.Value.Name;
                    s.TelegramSentSeq = log.LastSeq; // 只发从现在开始的，不翻旧账
                });
                ses.PairToken = ses.PairCode = null;
                log.Event("接上了 Telegram，以后日志会另发一份到这里", note: set.Recipient == null ? null : "投信口指纹 " + KeyCodec.Fingerprint(set.Recipient));
                return new JsonObject { ["found"] = true, ["name"] = hit.Value.Name };
            }
            case "telegram.off":
                NeedTicket(ses, "settings");
                log.Event("关掉了 Telegram 副本（用了密钥）", program: "小窗口");
                settings.Update(s => { s.TelegramTokenProtected = null; s.TelegramChatId = null; s.TelegramChatName = null; });
                return [];

            // ── 日志 ──
            case "log":
                return new JsonObject
                {
                    ["lines"] = new JsonArray(log.Latest(Math.Clamp(q["max"]?.GetValue<int>() ?? 200, 1, 2000)).Select(r => (JsonNode)new JsonObject
                    { ["n"] = r.Seq, ["t"] = r.Time, ["kind"] = r.Kind, ["ok"] = r.Allow, ["text"] = r.Describe(), ["path"] = r.Path }).ToArray()),
                };
            case "log.verify":
            {
                var v = log.Verify();
                return new JsonObject { ["good"] = v.Ok, ["message"] = v.Message };
            }
            default: throw new VaultException("不认识的操作");
        }
    }

    private void CountWrongKey()
    {
        int n = Interlocked.Increment(ref _wrongKeys);
        if (n % 5 == 0) log.Alarm($"密钥连续输错 {n} 次");
        else log.Event($"密钥输错（连续第 {n} 次）");
    }

    private JsonObject Store(JsonObject q, Wire w, CancellationToken ct)
    {
        DateTime? modified = q["modified"]?.GetValue<DateTime>().ToUniversalTime();
        using var inc = engine.BeginStore(Str(q, "name"), modified);
        w.Send(new JsonObject { ["ok"] = true });
        Exception? bad = null;
        while (true)
        {
            var f = w.Receive() ?? throw new IOException("存到一半断开了");
            if (f.Kind == Wire.Kind.End) break;
            if (f.Kind != Wire.Kind.Data) throw new IOException("收到看不懂的内容");
            if (bad != null) continue; // 出错后把剩下的收完丢掉，再告诉对方
            try { inc.Write(f.Body); } catch (IOException e) { bad = e; }
        }
        if (bad != null) throw bad;
        var (name, sha) = engine.FinishStore(inc, ct);
        log.Event("存入文件，已上锁", name, program: "小窗口");
        return new JsonObject { ["name"] = name, ["sha"] = sha };
    }
}
