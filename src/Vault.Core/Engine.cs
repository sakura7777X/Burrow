using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Age;
using Microsoft.Win32.SafeHandles;

namespace Vault.Core;

public readonly record struct NodeInfo(uint Attributes, long Size, DateTime CreatedUtc, DateTime ModifiedUtc);

public sealed class VaultPaths(string root)
{
    public string Root => root;
    /// <summary>还没上锁的文件（正在下载、下完不到 60 秒）。</summary>
    public string Staging => Path.Combine(root, "staging");
    /// <summary>金库：只有锁好的文件。</summary>
    public string Vault => Path.Combine(root, "vault");
    public string Logs => Path.Combine(root, "logs");
    public string Plain(string id) => Path.Combine(Staging, id + ".bin");
    public string Doomed(string id) => Path.Combine(Staging, id + ".del");
    public string Incoming(string id) => Path.Combine(Staging, id + ".in");
    public string Cipher(string id) => Path.Combine(Vault, id + ".age");
    public string NameCard(string id) => Path.Combine(Vault, id + ".name.age");
    public void Create()
    {
        Directory.CreateDirectory(root);
        Directory.CreateDirectory(Staging);
        Directory.CreateDirectory(Vault);
        Directory.CreateDirectory(Logs);
    }
}

/// <summary>跟着每个锁好的文件走的“名片”，同样上了锁。对照表丢了，也能凭密钥找回文件名。</summary>
public sealed record NameCard(string Name, long Size, string? Sha256, DateTime CreatedUtc, DateTime ModifiedUtc);

/// <summary>一次“打开”的凭证。身份只在打开时认定，之后的读写删改都只看它。</summary>
public sealed class OpenHandle
{
    internal Caller Caller = null!;
    internal Entry? Entry;              // null = V 盘本身
    internal bool CanRead, CanWrite, CanDelete;
    internal bool Counted, Cleaned;
    internal SafeFileHandle? File;
    internal Grant? Grant;
    internal AgeRandomAccess? Cipher;
    internal FileStream? CipherFile;
    internal readonly Lock ReadLock = new();
    /// <summary>列目录时的快照，保证翻页前后一致。</summary>
    public object? DirState;
    public bool IsRoot => Entry == null;
}

/// <summary>上传授权：某一个文件 + 某一种浏览器 + 到期时间。</summary>
internal sealed class Grant : IDisposable
{
    public required CallerKind Browser;
    public required long ExpiresAt;     // 单调时钟，改系统时间也延长不了
    public required byte[] FileKey;
    public volatile bool Revoked;
    public void Dispose() { Revoked = true; CryptographicOperations.ZeroMemory(FileKey); }
}

/// <summary>
/// 柜台规则、暂存、封存、回收站。这里不碰任何 Windows 专有的东西，所以能在别处把规则真正跑一遍。
/// 任何拿不准的情况都按“拒绝”处理。
/// </summary>
public sealed partial class VaultEngine : IDisposable
{
    private readonly VaultPaths _paths;
    private readonly ICallerResolver _who;
    private readonly ILogSink _log;
    private readonly TimeProvider _time;
    private readonly Func<Settings> _settings;
    private readonly IndexStore _store;
    private readonly Lock _lock = new();
    private readonly Dictionary<string, Entry> _byId = [];
    private readonly Dictionary<string, Entry> _byName = new(StringComparer.OrdinalIgnoreCase); // 不含回收站
    private readonly Dictionary<string, Grant> _grants = [];
    private readonly HashSet<OpenHandle> _granted = [];
    private readonly Queue<string> _erase = new();
    private long _nextPurge, _nextCheck;
    private bool _stopping;
    private long _rev;

    public VaultEngine(VaultPaths paths, ICallerResolver who, ILogSink log, Func<Settings> settings, TimeProvider? time = null)
    {
        _paths = paths; _who = who; _log = log; _settings = settings;
        _time = time ?? TimeProvider.System;
        _store = new IndexStore(paths.Root);
        paths.Create();
        Recover();
    }

    private long Now => _time.GetTimestamp();
    private long Secs(double s) => (long)(s * _time.TimestampFrequency);
    private DateTime UtcNow => _time.GetUtcNow().UtcDateTime;
    /// <summary>内容一变就加一，小窗口据此决定要不要刷新。</summary>
    public long Revision => Interlocked.Read(ref _rev);

    private void SaveLocked() { _store.Save(_byId.Values); Interlocked.Increment(ref _rev); }

    // ───────────────────────── 开机恢复 ─────────────────────────

    private void Recover()
    {
        var files = _store.Load(out var warning);
        if (warning != null) _log.Alarm("恢复对照表", note: warning);
        bool lost = files == null;
        if (lost) _log.Alarm("对照表坏了", note: "文件都还在，名字要用密钥才能找回");

        foreach (var p in Directory.GetFiles(_paths.Staging))
            if (p.EndsWith(".del") || p.EndsWith(".in")) _erase.Enqueue(p);
        foreach (var p in Directory.GetFiles(_paths.Vault))
            if (p.EndsWith(".tmp") || p.EndsWith(".new")) File.Delete(p);

        bool dirty = false;
        foreach (var e in files ?? [])
        {
            e.IdleSince = Now;
            bool plain = File.Exists(_paths.Plain(e.Id)), cipher = File.Exists(_paths.Cipher(e.Id));
            if (e.State == FileState.Unsealed)
            {
                if (!plain)
                {
                    _log.Event("没下完的文件不见了，需要重新下载", e.Name);
                    dirty = true;
                    continue;
                }
                e.Size = new FileInfo(_paths.Plain(e.Id)).Length;
                if (cipher) File.Delete(_paths.Cipher(e.Id)); // 上次锁到一半，没登记，重新锁
            }
            else
            {
                if (plain) _erase.Enqueue(_paths.Plain(e.Id)); // 已经锁好并登记过，只是没来得及清掉明文
                e.Problem = cipher ? null : "锁好的文件不见了";
                if (!cipher) _log.Alarm("金库里的文件不见了", e.Name);
            }
            if (e.State != FileState.Trashed && _byName.ContainsKey(e.Name)) { e.Name = Names.Unique(e.Name, _byName.ContainsKey); dirty = true; }
            Add(e);
        }

        // 对照表里没有、但东西还在的，一律找回来，不删
        foreach (var p in Directory.GetFiles(_paths.Vault, "*.age"))
        {
            var file = Path.GetFileName(p);
            if (file.EndsWith(".name.age")) continue;
            var id = file[..^4];
            if (_byId.ContainsKey(id)) continue;
            long size;
            try { size = AgeBox.PlainSize(p); } catch (Exception) { continue; }
            var at = File.GetLastWriteTimeUtc(p);
            Add(new Entry { Id = id, Name = RescuedName(id), State = FileState.Sealed, Size = size, CreatedUtc = at, ModifiedUtc = at, SealedUtc = at });
            _log.Event("找回一个没登记的锁好的文件", RescuedName(id));
            dirty = true;
        }
        foreach (var p in Directory.GetFiles(_paths.Staging, "*.bin"))
        {
            var id = Path.GetFileNameWithoutExtension(p);
            if (_byId.ContainsKey(id) || _erase.Contains(p)) continue;
            var fi = new FileInfo(p);
            if (fi.Length == 0) { _erase.Enqueue(p); continue; }
            Add(new Entry { Id = id, Name = RescuedName(id), State = FileState.Unsealed, Size = fi.Length, Owner = "app", CreatedUtc = fi.CreationTimeUtc, ModifiedUtc = fi.LastWriteTimeUtc, IdleSince = Now });
            _log.Event("找回一个没登记的文件，马上给它上锁", RescuedName(id));
            dirty = true;
        }
        if (dirty || lost) SaveLocked();
        _nextPurge = Now; _nextCheck = Now + Secs(600);

        void Add(Entry e) { _byId[e.Id] = e; if (e.State != FileState.Trashed) _byName[e.Name] = e; }
        string RescuedName(string id) => Names.Unique("找回的文件-" + id[..Math.Min(8, id.Length)], _byName.ContainsKey);
    }

    // ───────────────────────── 柜台：认人和放行 ─────────────────────────

    private static string? LeafOf(string path)
    {
        if (path.Length < 2 || path[0] != '\\') return null;
        var leaf = path[1..];
        return leaf.Contains('\\') || leaf.Contains(':') ? null : leaf;
    }
    private static bool IsRootPath(string path) => path == "\\";

    private int Deny(Caller c, string file, string op, string? note = null)
    {
        _log.Access(c.Display, c.Path, file, op, false, note ?? (c.Kind == CallerKind.Other && c.Reason.Length > 0 && c.Path.Length > 0 && c.Reason != "不在名单里" ? c.Reason : null));
        return Nt.AccessDenied;
    }

    private Caller Resolve(int pid)
    {
        try { return _who.Resolve(pid); }
        catch (Exception) { return new Caller(CallerKind.Other, pid, "", "认不出的程序"); }
    }

    /// <summary>
    /// WinFsp 在真正打开之前会先来问“这个名字存在吗”。陌生程序在这里就要拒绝，
    /// 不然它能靠“找不到”和“拒绝访问”的区别猜出里面有什么文件。
    /// </summary>
    public int Lookup(int pid, string path, out uint attributes)
    {
        attributes = 0;
        var c = Resolve(pid);
        if (c.Kind == CallerKind.Other) return Deny(c, IsRootPath(path) ? "" : path.TrimStart('\\'), IsRootPath(path) ? "打开 V 盘" : "碰文件");
        if (IsRootPath(path)) { attributes = Attr.Directory; return Nt.Success; }
        var leaf = LeafOf(path);
        if (leaf == null) return path.Contains(':') ? Nt.ObjectNameInvalid : Nt.ObjectPathNotFound;
        lock (_lock)
        {
            if (!_byName.ContainsKey(leaf)) return Nt.ObjectNameNotFound;
            attributes = Attr.Archive;
            return Nt.Success;
        }
    }

    public int Open(int pid, string path, uint options, uint access, out OpenHandle? handle, out NodeInfo info)
    {
        handle = null; info = default;
        var c = Resolve(pid);
        var want = (Access)access;
        uint how = CreateOpt.Disposition(options);
        bool root = IsRootPath(path);
        string shown = root ? "" : path.TrimStart('\\');

        bool wantDelete = (want & Access.Delete) != 0 || (options & CreateOpt.DeleteOnClose) != 0 || how == CreateOpt.Supersede;
        bool wantWrite = (want & Access.AnyWrite) != 0 || how is CreateOpt.Supersede or CreateOpt.Overwrite or CreateOpt.OverwriteIf;
        bool wantRead = (want & Access.AnyRead) != 0;

        if (c.Kind == CallerKind.Other)
            return Deny(c, shown, root ? "打开 V 盘" : wantDelete && !wantWrite && !wantRead ? "删除或改名" : wantWrite ? "改写" : wantRead ? "读取" : "碰文件");

        if (root)
        {
            if ((options & CreateOpt.NonDirectoryFile) != 0) return Nt.FileIsADirectory;
            if ((options & CreateOpt.DeleteOnClose) != 0) return Deny(c, "", "删除 V 盘");
            handle = new OpenHandle { Caller = c };
            info = RootInfo();
            return Nt.Success;
        }

        var leaf = LeafOf(path);
        if (leaf == null) return Nt.ObjectPathNotFound;

        lock (_lock)
        {
            if (_stopping) return Nt.DeviceNotReady;
            if (!_byName.TryGetValue(leaf, out var e)) return Nt.ObjectNameNotFound;
            if ((options & CreateOpt.DirectoryFile) != 0) return Nt.NotADirectory;
            info = InfoOf(e);

            if (!wantRead && !wantWrite && !wantDelete) // 只看名字和大小
            {
                handle = new OpenHandle { Caller = c, Entry = e };
                e.AnyHandles++;
                return Nt.Success;
            }

            if (e.State == FileState.Unsealed && !e.Sealing)
            {
                bool mine = c.IsBrowser && e.Owner == c.OwnerKey;
                if (c.Kind == CallerKind.Defender)
                {
                    if (wantWrite || wantDelete) return Deny(c, e.Name, wantDelete ? "删除或改名" : "改写");
                }
                else if (!mine)
                    return Deny(c, e.Name, wantRead ? "读取" : wantWrite ? "改写" : "删除或改名", "不是它自己下载的");

                var h = new OpenHandle { Caller = c, Entry = e, CanRead = wantRead, CanWrite = mine && wantWrite, CanDelete = mine && wantDelete };
                if (wantRead || wantWrite)
                {
                    try { h.File = OpenPlain(e, h.CanWrite); }
                    catch (Exception x) when (x is IOException or UnauthorizedAccessException) { return StatusOf(x); }
                }
                h.Counted = true;
                e.DataHandles++; e.AnyHandles++;
                handle = h;
                return Nt.Success;
            }

            // 已封存（或正在封存）
            if (wantWrite || wantDelete) return Deny(c, e.Name, wantDelete && !wantWrite ? "删除或改名" : "改写", "文件已上锁");
            if (_grants.TryGetValue(e.Id, out var g) && Alive(g) && g.Browser == c.Kind && e.State == FileState.Sealed)
            {
                FileStream? cf = null;
                try
                {
                    cf = new FileStream(_paths.Cipher(e.Id), FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, 1);
                    using var id = new FileKeyIdentity(g.FileKey);
                    var ra = new AgeRandomAccess(cf, id);
                    var h = new OpenHandle { Caller = c, Entry = e, CanRead = true, Grant = g, Cipher = ra, CipherFile = cf };
                    e.AnyHandles++;
                    _granted.Add(h);
                    handle = h;
                    _log.Access(c.Display, c.Path, e.Name, "读取", true, "你授权过");
                    return Nt.Success;
                }
                catch (Exception x) when (x is IOException or UnauthorizedAccessException or AgeException)
                {
                    cf?.Dispose();
                    _log.Alarm("锁好的文件读不出来", e.Name, x.Message);
                    return Nt.UnexpectedIoError;
                }
            }
            return Deny(c, e.Name, "读取", "文件已上锁");
        }
    }

    public int Create(int pid, string path, uint options, uint access, out OpenHandle? handle, out NodeInfo info)
    {
        handle = null; info = default;
        var c = Resolve(pid);
        string shown = path.TrimStart('\\');
        if (!c.IsBrowser) return Deny(c, shown, "放入文件");
        if ((options & CreateOpt.DirectoryFile) != 0) return Deny(c, shown, "建文件夹", "V 盘里不能建文件夹");
        var leaf = LeafOf(path);
        if (leaf == null) return path.Contains(':') ? Nt.ObjectNameInvalid : Nt.ObjectPathNotFound;
        if (!Names.IsValid(leaf)) return Nt.ObjectNameInvalid;
        var set = _settings();
        if (!set.Enabled || set.Recipient == null) return Deny(c, shown, "放入文件", "还没设好密钥");

        lock (_lock)
        {
            if (_stopping) return Nt.DeviceNotReady;
            if (_byName.ContainsKey(leaf)) return Nt.ObjectNameCollision;
            var now = UtcNow;
            var e = new Entry { Id = NewId(), Name = leaf, State = FileState.Unsealed, Owner = c.OwnerKey, CreatedUtc = now, ModifiedUtc = now, IdleSince = Now };
            SafeFileHandle? f = null;
            try
            {
                f = File.OpenHandle(_paths.Plain(e.Id), FileMode.CreateNew, FileAccess.ReadWrite, FileShare.ReadWrite | FileShare.Delete);
                _byId[e.Id] = e; _byName[e.Name] = e;
                Faults.Hit("create:before-save");
                SaveLocked();
            }
            catch (Exception x) when (x is IOException or UnauthorizedAccessException)
            {
                _byId.Remove(e.Id); _byName.Remove(e.Name);
                f?.Dispose();
                TryDelete(_paths.Plain(e.Id));
                return StatusOf(x);
            }
            handle = new OpenHandle { Caller = c, Entry = e, CanRead = true, CanWrite = true, CanDelete = true, File = f, Counted = true };
            e.DataHandles++; e.AnyHandles++;
            info = InfoOf(e);
        }
        _log.Access(c.Display, c.Path, leaf, "放入文件", true);
        return Nt.Success;
    }

    /// <summary>打开的凭证还算不算数：文件还没封存，才能继续读写。</summary>
    private static bool StillPlain(OpenHandle h) => h.Entry is { State: FileState.Unsealed, Sealing: false } && h.File is { IsClosed: false };

    public int Read(OpenHandle h, Span<byte> buffer, long offset, out int read)
    {
        read = 0;
        if (h.Entry == null) return Nt.InvalidDeviceRequest;
        if (!h.CanRead) return Nt.AccessDenied;
        if (h.Grant != null)
        {
            lock (h.ReadLock)
            {
                if (!Alive(h.Grant) || h.Cipher == null) return Nt.AccessDenied; // 到期后，开着的也不能再读
                if (offset >= h.Cipher.PlaintextLength) return Nt.EndOfFile;
                try { read = h.Cipher.ReadAt(offset, buffer); }
                catch (Exception x) when (x is AgeException or IOException) { read = 0; _log.Alarm("锁好的文件读不出来", h.Entry.Name, x.Message); return Nt.UnexpectedIoError; }
                return Nt.Success;
            }
        }
        if (!StillPlain(h)) return Nt.AccessDenied;
        try
        {
            read = RandomAccess.Read(h.File!, buffer, offset);
            return read == 0 && buffer.Length > 0 ? Nt.EndOfFile : Nt.Success;
        }
        catch (ObjectDisposedException) { return Nt.AccessDenied; }
        catch (Exception x) when (x is IOException or UnauthorizedAccessException) { return StatusOf(x); }
    }

    public int Write(OpenHandle h, ReadOnlySpan<byte> data, long offset, bool toEnd, bool constrained, out int written, out NodeInfo info)
    {
        written = 0; info = default;
        if (h.Entry is not { } e) return Nt.InvalidDeviceRequest;
        if (!h.CanWrite || !StillPlain(h)) return Nt.AccessDenied;
        try
        {
            lock (e.SizeLock)
            {
                long size = RandomAccess.GetLength(h.File!);
                if (toEnd) offset = size;
                if (constrained)
                {
                    if (offset >= size) { info = InfoOf(e); return Nt.Success; }
                    if (offset + data.Length > size) data = data[..(int)(size - offset)];
                }
                RandomAccess.Write(h.File!, data, offset);
                e.Size = Math.Max(size, offset + data.Length);
                e.ModifiedUtc = UtcNow;
            }
            written = data.Length;
            info = InfoOf(e);
            return Nt.Success;
        }
        catch (ObjectDisposedException) { return Nt.AccessDenied; }
        catch (Exception x) when (x is IOException or UnauthorizedAccessException) { return StatusOf(x); }
    }

    public int SetSize(OpenHandle h, long newSize, bool allocationOnly, out NodeInfo info)
    {
        info = default;
        if (h.Entry is not { } e) return Nt.InvalidDeviceRequest;
        if (!h.CanWrite || !StillPlain(h)) return Nt.AccessDenied;
        if (newSize < 0) return Nt.InvalidParameter;
        try
        {
            lock (e.SizeLock)
            {
                long size = RandomAccess.GetLength(h.File!);
                if (!allocationOnly || size > newSize) { RandomAccess.SetLength(h.File!, newSize); e.Size = newSize; }
            }
            info = InfoOf(e);
            return Nt.Success;
        }
        catch (ObjectDisposedException) { return Nt.AccessDenied; }
        catch (Exception x) when (x is IOException or UnauthorizedAccessException) { return StatusOf(x); }
    }

    /// <summary>覆盖打开时清空内容。能不能覆盖已经在 Open 里判过了，这里再核对一次。</summary>
    public int Overwrite(OpenHandle h, out NodeInfo info)
    {
        info = default;
        return h.Entry == null || !h.CanWrite ? Nt.AccessDenied : SetSize(h, 0, false, out info);
    }

    public int SetTimes(OpenHandle h, DateTime? created, DateTime? modified, out NodeInfo info)
    {
        info = default;
        if (h.Entry is not { } e) { info = RootInfo(); return h.Caller.IsBrowser ? Nt.Success : Nt.AccessDenied; }
        if (!h.CanWrite || e.State != FileState.Unsealed || e.Sealing) return Nt.AccessDenied;
        if (created != null) e.CreatedUtc = created.Value;
        if (modified != null) e.ModifiedUtc = modified.Value;
        info = InfoOf(e);
        return Nt.Success;
    }

    public int Flush(OpenHandle? h, out NodeInfo info)
    {
        info = default;
        if (h?.Entry == null) return Nt.Success;
        try { if (h.CanWrite && StillPlain(h)) RandomAccess.FlushToDisk(h.File!); }
        catch (ObjectDisposedException) { return Nt.AccessDenied; }
        catch (Exception x) when (x is IOException or UnauthorizedAccessException) { return StatusOf(x); }
        info = InfoOf(h.Entry);
        return Nt.Success;
    }

    public int GetInfo(OpenHandle h, out NodeInfo info)
    {
        info = h.Entry == null ? RootInfo() : InfoOf(h.Entry);
        return Nt.Success;
    }

    /// <summary>有人想把文件标成“待删除”。这里只回答行不行，真删在 Cleanup。</summary>
    public int CanDelete(OpenHandle h)
    {
        if (h.Entry is not { } e) return Deny(h.Caller, "", "删除 V 盘");
        lock (_lock)
        {
            if (h.CanDelete && e.State == FileState.Unsealed && !e.Sealing) return Nt.Success;
            return Deny(h.Caller, e.Name, "删除或改名", e.State == FileState.Unsealed ? null : "文件已上锁");
        }
    }

    public int Rename(OpenHandle h, string newPath, bool replace)
    {
        if (h.Entry is not { } e) return Nt.AccessDenied;
        var leaf = LeafOf(newPath);
        string oldName, op;
        lock (_lock)
        {
            if (_stopping) return Nt.DeviceNotReady;
            if (!h.CanDelete || e.State != FileState.Unsealed || e.Sealing || !_byId.ContainsKey(e.Id))
                return Deny(h.Caller, e.Name, "删除或改名", e.State == FileState.Unsealed ? null : "文件已上锁");
            if (leaf == null) return Nt.ObjectPathNotFound;
            if (!Names.IsValid(leaf)) return Nt.ObjectNameInvalid;
            oldName = e.Name;
            Entry? target = null;
            if (_byName.TryGetValue(leaf, out var t) && t != e)
            {
                if (!replace) return Nt.ObjectNameCollision;
                // 只许盖掉自己刚放的、还没封存的（火狐会先放一个空文件占名字）
                if (t.State != FileState.Unsealed || t.Sealing) return Deny(h.Caller, leaf, "盖掉文件", "文件已上锁");
                if (t.Owner != h.Caller.OwnerKey) return Deny(h.Caller, leaf, "盖掉文件", "不是它自己下载的");
                if (t.DataHandles > 0) return Nt.AccessDenied;
                target = t;
            }
            try
            {
                if (target != null)
                {
                    SafeFile.Move(_paths.Plain(target.Id), _paths.Doomed(target.Id));
                    _byId.Remove(target.Id); _byName.Remove(target.Name);
                }
                Faults.Hit("rename:before-save");
                _byName.Remove(e.Name);
                e.Name = leaf;
                e.IdleSince = Now;
                _byName[leaf] = e;
                SaveLocked();
            }
            catch (Exception x) when (x is IOException or UnauthorizedAccessException)
            {
                _byName.Remove(leaf); e.Name = oldName; _byName[oldName] = e;
                if (target != null)
                {
                    try
                    {
                        if (File.Exists(_paths.Doomed(target.Id))) SafeFile.Move(_paths.Doomed(target.Id), _paths.Plain(target.Id));
                        _byId[target.Id] = target; _byName[target.Name] = target;
                    }
                    catch (IOException) { }
                }
                return StatusOf(x);
            }
            if (target != null) _erase.Enqueue(_paths.Doomed(target.Id));
            op = Names.IsPartial(oldName) || Names.IsSoftPartial(oldName) ? "下载好了，改成正式名字" : "改名";
        }
        if (!Names.IsPartial(leaf)) _log.Event(op, leaf, "原来叫 " + oldName, h.Caller.Display);
        return Nt.Success;
    }

    /// <summary>最后一个句柄关上了。delete 表示这时候真的要删。</summary>
    public void Cleanup(OpenHandle h, bool delete)
    {
        if (h.Entry is not { } e) return;
        string? gone = null;
        lock (_lock)
        {
            Release(h);
            if (delete && h.CanDelete && e.State == FileState.Unsealed && !e.Sealing && _byId.ContainsKey(e.Id))
            {
                try
                {
                    h.File?.Dispose();
                    SafeFile.Move(_paths.Plain(e.Id), _paths.Doomed(e.Id));
                    _byId.Remove(e.Id); _byName.Remove(e.Name);
                    Faults.Hit("delete:before-save");
                    _erase.Enqueue(_paths.Doomed(e.Id));
                    gone = e.Name;
                    SaveLocked();
                }
                catch (Exception x) when (x is IOException or UnauthorizedAccessException)
                {
                    _log.Event("删除时出了点问题", e.Name, x.Message, h.Caller.Display);
                }
            }
        }
        if (gone != null) _log.Event("删掉了自己没下完或刚下好的文件", gone, program: h.Caller.Display);
    }

    private void Release(OpenHandle h)
    {
        if (h.Cleaned || h.Entry is not { } e) return;
        h.Cleaned = true;
        e.AnyHandles--;
        if (h.Counted) { e.DataHandles--; e.IdleSince = Now; }
    }

    public void Close(OpenHandle h)
    {
        lock (_lock) { Release(h); _granted.Remove(h); }
        h.File?.Dispose();
        lock (h.ReadLock) { h.Cipher?.Dispose(); h.Cipher = null; h.CipherFile?.Dispose(); }
    }

    /// <summary>V 盘里的文件清单（按名字排好序）。</summary>
    public List<(string Name, NodeInfo Info)> ListDirectory()
    {
        lock (_lock)
            return _byName.Values.OrderBy(e => e.Name, StringComparer.OrdinalIgnoreCase).Select(e => (e.Name, InfoOf(e))).ToList();
    }

    public (long Total, long Free) Volume()
    {
        try { var d = new DriveInfo(Path.GetPathRoot(Path.GetFullPath(_paths.Root))!); return (d.TotalSize, d.AvailableFreeSpace); }
        catch (Exception x) when (x is IOException or UnauthorizedAccessException or ArgumentException) { return (0, 0); }
    }

    // ───────────────────────── 小工具 ─────────────────────────

    private static string NewId() => Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(16));
    private readonly DateTime _born = DateTime.UtcNow;
    private NodeInfo RootInfo() => new(Attr.Directory, 0, _born, _born);
    private static NodeInfo InfoOf(Entry e) => new(Attr.Archive, e.Size, e.CreatedUtc, e.ModifiedUtc);
    private bool Alive(Grant g) => !g.Revoked && Now < g.ExpiresAt;
    private SafeFileHandle OpenPlain(Entry e, bool write) =>
        File.OpenHandle(_paths.Plain(e.Id), FileMode.Open, write ? FileAccess.ReadWrite : FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);

    private static void TryDelete(string p) { try { File.Delete(p); } catch (Exception x) when (x is IOException or UnauthorizedAccessException) { } }

    public static bool IsDiskFull(Exception x) => (x.HResult & 0xFFFF) is 0x70 or 0x27 || x.HResult == 28 /* Linux ENOSPC，测试用 */;
    private static int StatusOf(Exception x) => x switch
    {
        UnauthorizedAccessException => Nt.AccessDenied,
        FileNotFoundException => Nt.ObjectNameNotFound,
        _ when IsDiskFull(x) => Nt.DiskFull,
        _ => Nt.UnexpectedIoError,
    };

    public void Dispose()
    {
        lock (_lock)
        {
            _stopping = true;
            foreach (var g in _grants.Values) g.Dispose();
            _grants.Clear();
            try { SaveLocked(); } catch (Exception x) when (x is IOException or UnauthorizedAccessException) { }
        }
    }
}
