using System.Runtime.InteropServices;
using System.Security.AccessControl;
using Fsp;
using Fsp.Interop;
using Vault.Core;
using FileInfo = Fsp.Interop.FileInfo;
using VolumeInfo = Fsp.Interop.VolumeInfo;

namespace Vault.Service;

/// <summary>
/// V 盘和规则之间的接头。这里只做“翻译”，所有判断都在 VaultEngine 里。
///
/// 照着 WinFsp 2.2 的源码核对过的几件事：
/// 1. 真正打开之前，WinFsp 会先叫 GetSecurityByName（和打开是同一个请求，进程号有效），所以在那里就把陌生程序拒掉。
/// 2. 夹带“关闭即删除”（FILE_DELETE_ON_CLOSE）时，GrantedAccess 里不一定有删除权，要另看 CreateOptions。
/// 3. 覆盖打开时先叫 Open 再叫 Overwrite，GrantedAccess 里不一定有写权限，要看 CreateOptions 最高 8 位。
/// 4. PostCleanupWhenModifiedOnly 必须是 false：我们靠每一次 Cleanup 知道“句柄关了”，来计算 60 秒。
/// 5. WinFsp 只弱引用 FileSystemBase，外面必须一直拿着它，否则会被回收。
/// </summary>
public sealed class VaultFs(VaultEngine engine) : FileSystemBase
{
    private const int Unit = 4096;
    // 宽松的安全描述符：谁都“看起来”能进，真正的判断在 Lookup/Open/Create
    private static readonly byte[] Loose = MakeLoose();
    private static byte[] MakeLoose()
    {
        var sd = new RawSecurityDescriptor("O:SYG:SYD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;WD)");
        var b = new byte[sd.BinaryLength];
        sd.GetBinaryForm(b, 0);
        return b;
    }

    public Action<bool>? Stopped { get; set; }
    public Action<Exception>? Oops { get; set; }

    public override int ExceptionHandler(Exception ex)
    {
        Oops?.Invoke(ex);
        return Nt.AccessDenied; // 出了意料之外的错，一律当拒绝处理
    }

    public override int Init(object host0)
    {
        var h = (FileSystemHost)host0;
        h.SectorSize = Unit;
        h.SectorsPerAllocationUnit = 1;
        h.MaxComponentLength = 255;
        h.FileInfoTimeout = 0;          // 不让系统缓存内容，授权一到期立刻读不到
        h.VolumeInfoTimeout = 0;
        h.DirInfoTimeout = 0;
        h.SecurityTimeout = 0;
        h.CaseSensitiveSearch = false;
        h.CasePreservedNames = true;
        h.UnicodeOnDisk = true;
        h.PersistentAcls = false;
        h.NamedStreams = false;         // 像 U 盘一样不支持附带流，“来自网络”的标记取出时再补
        h.ReparsePoints = false;
        h.ExtendedAttributes = false;
        h.PostCleanupWhenModifiedOnly = false;
        h.PassQueryDirectoryPattern = false;
        h.FlushAndPurgeOnCleanup = true;
        h.AllowOpenInKernelMode = false;
        h.VolumeCreationTime = (ulong)new DateTime(2026, 12, 23, 0, 0, 0, DateTimeKind.Utc).ToFileTimeUtc();
        h.VolumeSerialNumber = 0x5641554C;
        h.FileSystemName = "FolderVault";
        return Nt.Success;
    }

    public override void DispatcherStopped(bool normally) => Stopped?.Invoke(normally);

    private static FileInfo Info(NodeInfo n)
    {
        ulong c = Ft(n.CreatedUtc), m = Ft(n.ModifiedUtc);
        return new FileInfo
        {
            FileAttributes = n.Attributes,
            FileSize = (ulong)n.Size,
            AllocationSize = (ulong)((n.Size + Unit - 1) / Unit * Unit),
            CreationTime = c, LastWriteTime = m, ChangeTime = m, LastAccessTime = m,
        };
    }
    private static ulong Ft(DateTime t) => t.Year < 1602 ? 0UL : (ulong)DateTime.SpecifyKind(t, DateTimeKind.Utc).ToFileTimeUtc();
    private static DateTime? FromFt(ulong v) => v is 0 or ulong.MaxValue || v > long.MaxValue / 2 ? null : DateTime.FromFileTimeUtc((long)v);

    public override int GetVolumeInfo(out VolumeInfo v)
    {
        v = default;
        var (total, free) = engine.Volume();
        v.TotalSize = (ulong)total; v.FreeSize = (ulong)free;
        v.SetVolumeLabel("保险柜");
        return Nt.Success;
    }

    public override int GetSecurityByName(string name, out uint attributes, ref byte[] sd)
    {
        int st = engine.Lookup(GetOperationProcessId(), name, out attributes);
        if (st == Nt.Success && sd != null) sd = Loose;
        return st;
    }

    public override int Create(string name, uint options, uint access, uint attributes, byte[] sd, ulong allocation,
        out object node, out object desc, out FileInfo info, out string normalized)
    {
        node = null!; normalized = null!;
        int st = engine.Create(GetOperationProcessId(), name, options, access, out var h, out var n);
        desc = h!; info = Info(n);
        return st;
    }

    public override int Open(string name, uint options, uint access, out object node, out object desc, out FileInfo info, out string normalized)
    {
        node = null!; normalized = null!;
        int st = engine.Open(GetOperationProcessId(), name, options, access, out var h, out var n);
        desc = h!; info = Info(n);
        return st;
    }

    public override int Overwrite(object node, object desc, uint attributes, bool replace, ulong allocation, out FileInfo info)
    {
        int st = engine.Overwrite((OpenHandle)desc, out var n);
        info = Info(n);
        return st;
    }

    public override void Cleanup(object node, object desc, string name, uint flags) => engine.Cleanup((OpenHandle)desc, (flags & CleanupDelete) != 0);
    public override void Close(object node, object desc) => engine.Close((OpenHandle)desc);

    public override unsafe int Read(object node, object desc, IntPtr buffer, ulong offset, uint length, out uint done)
    {
        int st = engine.Read((OpenHandle)desc, new Span<byte>((void*)buffer, checked((int)length)), checked((long)offset), out int n);
        done = (uint)n;
        return st;
    }

    public override unsafe int Write(object node, object desc, IntPtr buffer, ulong offset, uint length, bool toEnd, bool constrained, out uint done, out FileInfo info)
    {
        int st = engine.Write((OpenHandle)desc, new ReadOnlySpan<byte>((void*)buffer, checked((int)length)), toEnd ? 0 : checked((long)offset), toEnd, constrained, out int n, out var i);
        done = (uint)n; info = Info(i);
        return st;
    }

    public override int Flush(object node, object desc, out FileInfo info)
    {
        int st = engine.Flush(desc as OpenHandle, out var n);
        info = Info(n);
        return st;
    }

    public override int GetFileInfo(object node, object desc, out FileInfo info)
    {
        int st = engine.GetInfo((OpenHandle)desc, out var n);
        info = Info(n);
        return st;
    }

    public override int SetBasicInfo(object node, object desc, uint attributes, ulong created, ulong accessed, ulong written, ulong changed, out FileInfo info)
    {
        int st = engine.SetTimes((OpenHandle)desc, FromFt(created), FromFt(written), out var n);
        info = Info(n);
        return st;
    }

    public override int SetFileSize(object node, object desc, ulong size, bool allocation, out FileInfo info)
    {
        int st = engine.SetSize((OpenHandle)desc, checked((long)size), allocation, out var n);
        info = Info(n);
        return st;
    }

    public override int CanDelete(object node, object desc, string name) => engine.CanDelete((OpenHandle)desc);
    public override int Rename(object node, object desc, string name, string newName, bool replace) => engine.Rename((OpenHandle)desc, newName, replace);

    public override int GetSecurity(object node, object desc, ref byte[] sd) { sd = Loose; return Nt.Success; }
    /// <summary>火狐下完会顺手“继承上级权限”。我们不认权限，收下但不理会。</summary>
    public override int SetSecurity(object node, object desc, AccessControlSections sections, byte[] sd) => Nt.Success;

    public override bool ReadDirectoryEntry(object node, object desc, string pattern, string marker, ref object context, out string name, out FileInfo info)
    {
        var h = (OpenHandle)desc;
        if (context is not int at)
        {
            if (!h.IsRoot) { name = null!; info = default; return false; }
            // 从头列（marker 为空）时拍一张新快照；接着上次往下列时沿用原来那张
            if (marker == null || h.DirState == null) h.DirState = engine.ListDirectory();
            var all = (List<(string Name, NodeInfo Info)>)h.DirState;
            at = 0;
            if (marker != null)
                while (at < all.Count && StringComparer.OrdinalIgnoreCase.Compare(all[at].Name, marker) <= 0) at++;
        }
        var list = (List<(string Name, NodeInfo Info)>)h.DirState!;
        if (at >= list.Count) { name = null!; info = default; return false; }
        name = list[at].Name;
        info = Info(list[at].Info);
        context = at + 1;
        return true;
    }
}
