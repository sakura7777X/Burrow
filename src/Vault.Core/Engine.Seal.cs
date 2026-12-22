using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Age;

namespace Vault.Core;

/// <summary>给小窗口看的一行。</summary>
public sealed record FileRow(string Id, string Name, string State, long Size, DateTime CreatedUtc, DateTime? SealedUtc, DateTime? TrashedUtc,
    string? GrantBrowser, int GrantSecondsLeft, string? Problem);

public sealed partial class VaultEngine
{
    private const double SoftHoldSeconds = 24 * 3600;

    /// <summary>
    /// 每秒叫一次。到点的封存、到期的授权收回、过了 30 天的回收站清空，都在这里做。
    /// 封存大文件会花时间，所以要在专门的后台线程里叫。
    /// </summary>
    public void Tick(CancellationToken ct = default)
    {
        ExpireGrants();
        DrainErase(ct);
        while (!ct.IsCancellationRequested && NextToSeal() is { } e) SealOne(e, ct);
        DrainErase(ct);
        if (Now >= _nextPurge) { _nextPurge = Now + Secs(600); PurgeTrash(); }
        if (Now >= _nextCheck) { _nextCheck = Now + Secs(600); CheckVault(); }
    }

    /// <summary>到期的授权立刻收回并清掉钥匙。单独叫，免得被正在上锁的大文件拖住。</summary>
    public void QuickTick() => ExpireGrants();

    private Entry? NextToSeal()
    {
        var set = _settings();
        if (set.Recipient == null) return null;
        lock (_lock)
        {
            if (_stopping) return null;
            foreach (var e in _byId.Values)
            {
                if (e.State != FileState.Unsealed || e.Sealing || e.DataHandles > 0 || Now < e.RetryAt) continue;
                if (!e.ForceSeal)
                {
                    if (Names.IsPartial(e.Name)) continue;
                    // 火狐下载时会先放一个 0 字节的文件占名字，下大文件时它会空等很久；
                    // 这种空文件和 .tmp 先不锁，过一天还没动静才锁。
                    double wait = e.Size == 0 || Names.IsSoftPartial(e.Name) ? Math.Max(SoftHoldSeconds, set.SealDelaySeconds) : set.SealDelaySeconds;
                    if (Now - e.IdleSince < Secs(wait)) continue;
                }
                e.Sealing = true; // 从这一刻起浏览器也读不了
                return e;
            }
            return null;
        }
    }

    private bool SealOne(Entry e, CancellationToken ct, bool quiet = false)
    {
        var tmp = _paths.Cipher(e.Id) + ".tmp";
        try
        {
            var recipient = _settings().Recipient!;
            var r = AgeBox.SealFile(_paths.Plain(e.Id), tmp, recipient, ct); // 内含完整回读核对
            Faults.Hit("seal:before-move");
            SafeFile.Move(tmp, _paths.Cipher(e.Id));
            WriteNameCard(e, e.Name, r.Size, r.Sha256);
            Faults.Hit("seal:before-save");
            lock (_lock)
            {
                var old = (e.Size, e.Sha256);
                e.Size = r.Size; e.Sha256 = r.Sha256; e.State = FileState.Sealed; e.SealedUtc = UtcNow; e.ForceSeal = false;
                try { SaveLocked(); }
                catch { e.State = FileState.Unsealed; e.SealedUtc = null; (e.Size, e.Sha256) = old; throw; }
                e.Sealing = false;
                _erase.Enqueue(_paths.Plain(e.Id));
            }
            Faults.Hit("seal:after-save");
            if (!quiet) _log.Event("上好锁了", e.Name);
            return true;
        }
        catch (OperationCanceledException) { TryDelete(tmp); lock (_lock) e.Sealing = false; return false; }
        catch (Exception x) when (x is not SimulatedCrash)
        {
            TryDelete(tmp);
            lock (_lock) { e.Sealing = false; e.RetryAt = Now + Secs(300); }
            _log.Alarm("上锁没成功，5 分钟后再试", e.Name, IsDiskFull(x) ? "硬盘满了" : x.Message);
            return false;
        }
    }

    private void WriteNameCard(Entry e, string name, long size, string? sha)
    {
        var card = JsonSerializer.SerializeToUtf8Bytes(new NameCard(name, size, sha, e.CreatedUtc, e.ModifiedUtc), IndexStore.Json);
        SafeFile.Replace(_paths.NameCard(e.Id), AgeBox.SealBytes(card, _settings().Recipient!));
    }

    private void DrainErase(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            string p;
            lock (_lock) { if (!_erase.TryDequeue(out p!)) return; }
            try { SafeFile.Erase(p); }
            catch (Exception x) when (x is IOException or UnauthorizedAccessException)
            {
                // 多半是杀毒软件正占着，放回去过会儿再删；重启后也会再清一次
                lock (_lock) _erase.Enqueue(p);
                return;
            }
        }
    }

    private void ExpireGrants()
    {
        List<OpenHandle> dead = [];
        List<string> names = [];
        lock (_lock)
        {
            foreach (var (id, g) in _grants.ToArray())
                if (!Alive(g))
                {
                    g.Dispose(); _grants.Remove(id);
                    if (_byId.TryGetValue(id, out var e)) names.Add(e.Name);
                    Interlocked.Increment(ref _rev);
                }
            foreach (var h in _granted) if (!Alive(h.Grant!)) dead.Add(h);
            foreach (var h in dead) _granted.Remove(h);
        }
        foreach (var h in dead) lock (h.ReadLock) { h.Cipher?.Dispose(); h.Cipher = null; h.CipherFile?.Dispose(); }
        foreach (var n in names) _log.Event("上传时间到，已收回", n);
    }

    private void PurgeTrash()
    {
        var limit = UtcNow.AddDays(-_settings().TrashDays);
        List<Entry> old;
        lock (_lock)
        {
            old = _byId.Values.Where(e => e.State == FileState.Trashed && e.TrashedUtc < limit).ToList();
            if (old.Count == 0) return;
            foreach (var e in old) _byId.Remove(e.Id);
            try { SaveLocked(); }
            catch (Exception x) when (x is IOException or UnauthorizedAccessException) { foreach (var e in old) _byId[e.Id] = e; return; }
        }
        foreach (var e in old)
        {
            TryDelete(_paths.Cipher(e.Id)); TryDelete(_paths.NameCard(e.Id));
            _log.Event("回收站到期，彻底删除", e.Name);
        }
    }

    /// <summary>看看金库里锁好的文件是不是都还在。</summary>
    private void CheckVault()
    {
        List<Entry> all;
        lock (_lock) all = _byId.Values.Where(e => e.State != FileState.Unsealed).ToList();
        foreach (var e in all)
        {
            bool there = File.Exists(_paths.Cipher(e.Id));
            var problem = there ? null : "锁好的文件不见了";
            if (problem == e.Problem) continue;
            lock (_lock) { if (!_byId.ContainsKey(e.Id)) continue; e.Problem = problem; Interlocked.Increment(ref _rev); }
            if (problem != null) _log.Alarm("金库里的文件不见了", e.Name);
        }
    }

    // ───────────────────────── 小窗口用的功能 ─────────────────────────

    public List<FileRow> Rows()
    {
        lock (_lock)
            return _byId.Values.OrderBy(e => e.Name, StringComparer.CurrentCultureIgnoreCase).Select(e =>
            {
                _grants.TryGetValue(e.Id, out var g);
                bool on = g != null && Alive(g);
                string state = e.State switch
                {
                    FileState.Trashed => "trashed",
                    FileState.Sealed => "sealed",
                    _ => e.Sealing ? "sealing" : Names.IsPartial(e.Name) || e.Size == 0 ? "partial" : "waiting",
                };
                return new FileRow(e.Id, e.Name, state, e.Size, e.CreatedUtc, e.SealedUtc, e.TrashedUtc,
                    on ? (g!.Browser == CallerKind.Firefox ? "firefox" : "chrome") : null,
                    on ? (int)((g!.ExpiresAt - Now) / _time.TimestampFrequency) : 0, e.Problem);
            }).ToList();
    }

    public (int Sealed, int Unsealed, int Trashed) Counts()
    {
        lock (_lock) return (_byId.Values.Count(e => e.State == FileState.Sealed), _byId.Values.Count(e => e.State == FileState.Unsealed), _byId.Values.Count(e => e.State == FileState.Trashed));
    }

    public string? NameOf(string id) { lock (_lock) return _byId.TryGetValue(id, out var e) ? e.Name : null; }

    /// <summary>从小窗口存入新文件：先收到暂存区，收完立刻上锁，不等 60 秒。</summary>
    public sealed class Incoming : IDisposable
    {
        internal VaultEngine Owner = null!;
        internal string Id = "", Name = "";
        internal FileStream File = null!;
        internal DateTime? Modified;
        internal bool Done;
        public void Write(ReadOnlySpan<byte> data) => File.Write(data);
        public void Dispose()
        {
            File.Dispose();
            if (!Done) lock (Owner._lock) Owner._erase.Enqueue(Owner._paths.Incoming(Id));
        }
    }

    public Incoming BeginStore(string name, DateTime? modifiedUtc)
    {
        var set = _settings();
        if (!set.Enabled || set.Recipient == null) throw new VaultException("还没设好密钥，不能存文件");
        var id = NewId();
        return new Incoming { Owner = this, Id = id, Name = Names.Sanitize(name), Modified = modifiedUtc, File = new FileStream(_paths.Incoming(id), FileMode.CreateNew, FileAccess.Write, FileShare.None, 1 << 16) };
    }

    /// <returns>最后用的名字（重名会自动加编号）和内容指纹。</returns>
    public (string Name, string Sha256) FinishStore(Incoming s, CancellationToken ct = default)
    {
        s.File.Flush(true);
        long size = s.File.Length;
        s.File.Dispose();
        Entry e;
        lock (_lock)
        {
            if (_stopping) throw new VaultException("管家正在关闭");
            var now = UtcNow;
            e = new Entry
            {
                Id = s.Id, Name = Names.Unique(s.Name, _byName.ContainsKey), State = FileState.Unsealed, Owner = "app",
                Size = size, CreatedUtc = now, ModifiedUtc = s.Modified ?? now, IdleSince = Now, Sealing = true,
            };
            SafeFile.Move(_paths.Incoming(s.Id), _paths.Plain(e.Id));
            s.Done = true;
            _byId[e.Id] = e; _byName[e.Name] = e;
            SaveLocked();
        }
        if (!SealOne(e, ct, quiet: true))
        {
            // 没锁成就当没存过，原件还在用户手里；留一份没锁的反而危险
            lock (_lock)
            {
                _byId.Remove(e.Id); _byName.Remove(e.Name);
                _erase.Enqueue(_paths.Plain(e.Id));
                try { SaveLocked(); } catch (IOException) { }
            }
            throw new VaultException("没能上锁，这个文件没有存进来。请看日志里的原因");
        }
        return (e.Name, e.Sha256!);
    }

    private Entry Need(string id, params FileState[] states)
    {
        if (!_byId.TryGetValue(id, out var e)) throw new VaultException("找不到这个文件，可能刚被删掉");
        if (states.Length > 0 && !states.Contains(e.State)) throw new VaultException(e.State == FileState.Unsealed ? $"「{e.Name}」还没上锁，请等一会儿" : $"「{e.Name}」现在不能这样操作");
        return e;
    }

    public byte[] HeaderOf(string id)
    {
        lock (_lock) { Need(id, FileState.Sealed, FileState.Trashed); }
        return AgeBox.ReadHeader(_paths.Cipher(id));
    }

    public FileStream OpenCipher(string id, out string name, out string? sha, out long size, out DateTime modified)
    {
        lock (_lock)
        {
            var e = Need(id, FileState.Sealed);
            name = e.Name; sha = e.Sha256; size = e.Size; modified = e.ModifiedUtc;
        }
        return new FileStream(_paths.Cipher(id), FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, 1 << 16, FileOptions.SequentialScan);
    }

    public void NoteTakenOut(string id) => _log.Event("取出了文件（用了密钥）", NameOf(id), program: "小窗口");

    public void AddGrant(string id, CallerKind browser, ReadOnlySpan<byte> fileKey)
    {
        if (browser is not (CallerKind.Firefox or CallerKind.Chrome)) throw new VaultException("只能授权给火狐或谷歌浏览器");
        if (fileKey.Length != AgeBox.FileKeySize) throw new VaultException("文件钥匙不对");
        // 先试一下真能打开，免得给了一把没用的钥匙
        using (var cf = new FileStream(_paths.Cipher(id), FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, 1))
        using (var key = new FileKeyIdentity(fileKey))
        {
            try { using var ra = new AgeRandomAccess(cf, key); }
            catch (AgeException) { throw new VaultException("文件钥匙不对"); }
        }
        int minutes = _settings().GrantMinutes;
        string name;
        lock (_lock)
        {
            name = Need(id, FileState.Sealed).Name;
            if (_grants.Remove(id, out var old)) old.Dispose();
            _grants[id] = new Grant { Browser = browser, ExpiresAt = Now + Secs(minutes * 60), FileKey = fileKey.ToArray() };
            Interlocked.Increment(ref _rev);
        }
        _log.Event($"允许{(browser == CallerKind.Firefox ? "火狐" : "谷歌浏览器")}上传 {minutes} 分钟（用了密钥）", name, program: "小窗口");
    }

    public void RevokeGrant(string id)
    {
        string? name = null;
        lock (_lock)
        {
            if (_grants.TryGetValue(id, out var g)) { g.Dispose(); name = NameOfLocked(id); }
        }
        if (name != null) { _log.Event("提前收回上传授权", name, program: "小窗口"); ExpireGrantsQuiet(); }
    }
    private string NameOfLocked(string id) => _byId.TryGetValue(id, out var e) ? e.Name : id;

    private void ExpireGrantsQuiet()
    {
        lock (_lock)
        {
            foreach (var (id, g) in _grants.ToArray()) if (g.Revoked) _grants.Remove(id);
            Interlocked.Increment(ref _rev);
        }
        ExpireGrants();
    }

    public string RenameByOwner(string id, string newName)
    {
        newName = newName.Trim();
        if (!Names.IsValid(newName)) throw new VaultException("这个名字不能用，请去掉 \\ / : * ? \" < > | 这些符号");
        string old;
        lock (_lock)
        {
            var e = Need(id, FileState.Sealed);
            if (_byName.TryGetValue(newName, out var t) && t != e) throw new VaultException("已经有同名的文件了");
            old = e.Name;
            if (old == newName) return newName;
            WriteNameCard(e, newName, e.Size, e.Sha256);
            _byName.Remove(old); e.Name = newName; _byName[newName] = e;
            try { SaveLocked(); }
            catch { _byName.Remove(newName); e.Name = old; _byName[old] = e; throw; }
        }
        _log.Event("改名（用了密钥）", newName, "原来叫 " + old, "小窗口");
        return newName;
    }

    /// <summary>放进回收站。还没上锁的先上锁再放，回收站里也只有乱码。</summary>
    public void Trash(string id, CancellationToken ct = default)
    {
        SealNow(id, ct);
        string name;
        lock (_lock)
        {
            var e = Need(id, FileState.Sealed);
            name = e.Name;
            if (_grants.TryGetValue(id, out var g)) g.Dispose();
            _byName.Remove(e.Name);
            e.State = FileState.Trashed; e.TrashedUtc = UtcNow;
            try { SaveLocked(); }
            catch { e.State = FileState.Sealed; e.TrashedUtc = null; _byName[e.Name] = e; throw; }
        }
        ExpireGrantsQuiet();
        _log.Event($"删除（用了密钥），先在回收站留 {_settings().TrashDays} 天", name, program: "小窗口");
    }

    public void Restore(string id)
    {
        string name;
        lock (_lock)
        {
            var e = Need(id, FileState.Trashed);
            name = Names.Unique(e.Name, _byName.ContainsKey);
            var old = (e.Name, e.TrashedUtc);
            if (name != e.Name) WriteNameCard(e, name, e.Size, e.Sha256);
            e.Name = name; e.State = FileState.Sealed; e.TrashedUtc = null; _byName[name] = e;
            try { SaveLocked(); }
            catch { _byName.Remove(name); (e.Name, e.TrashedUtc) = old; e.State = FileState.Trashed; throw; }
        }
        _log.Event("从回收站放回来", name, program: "小窗口");
    }

    /// <summary>不等了，马上上锁（比如下到一半不要了的文件）。已经锁好的什么也不做。</summary>
    public void SealNow(string id, CancellationToken ct = default)
    {
        Entry e;
        var until = DateTime.UtcNow.AddSeconds(60);
        while (true)
        {
            lock (_lock)
            {
                e = Need(id);
                if (e.State != FileState.Unsealed) return;
                if (e.DataHandles > 0) throw new VaultException($"「{e.Name}」正被浏览器用着，请先在浏览器里取消下载");
                if (!e.Sealing) { e.Sealing = true; break; }
            }
            if (DateTime.UtcNow > until) throw new VaultException("正在上锁，请稍后再试");
            Thread.Sleep(50);
        }
        if (!SealOne(e, ct)) throw new VaultException("没能上锁，请看日志里的原因");
    }
}

/// <summary>可以直接给用户看的错误。</summary>
public sealed class VaultException(string message) : Exception(message);
