using System.Runtime.InteropServices;
using Vault.Core;
using Vault.Win;

namespace Vault.App;

/// <summary>小窗口要做的几件大事。和界面分开，方便看清每一步。</summary>
internal static class Ops
{
    public static Func<VaultClient> Open = () => Connector.Open();

    /// <summary>切到干净桌面问密钥。取消返回 null。答对以后，管家那边也已经认可。</summary>
    public static Unlocked? Unlock(IWin32Window owner, VaultClient c, string purpose, IReadOnlyCollection<string> ids, string what, string detail)
    {
        var q = c.AskAuth(purpose, ids);
        Unlocked? got = null;
        void Wrong() { try { c.Call("auth.wrong"); } catch (Exception e) when (e is VaultException or IOException) { } }
        Form Make() { var f = new AskKeyForm(what, detail, q, Wrong); f.FormClosed += (_, _) => got = f.Result; return f; }
        if (!ShowSafely(owner, Make)) return null;
        if (got == null) return null;
        try { c.AnswerAuth(got); return got; }
        catch { got.Dispose(); throw; }
    }

    /// <summary>干净桌面打不开时，明说风险再问要不要在普通桌面上输。</summary>
    public static bool ShowSafely(IWin32Window owner, Func<Form> make, bool ask = true)
    {
        bool plain = false;
        if (ask && SecureDesk.LastTimeStuck)
        {
            var w = MessageBox.Show(owner, "上一次输完密钥，好像没有顺利回到桌面。\n\n这次要不要就在普通桌面上输？\n\n选“是”：不切换整个屏幕，肯定回得来，但别的软件更容易偷看到。\n选“否”：再试一次单独的干净桌面。", "文件夹保险柜", MessageBoxButtons.YesNoCancel, MessageBoxIcon.Warning);
            if (w == DialogResult.Cancel) return false;
            if (!(plain = w == DialogResult.Yes)) SecureDesk.ForgetStuck();
        }
        if (!plain && SecureDesk.Show(make)) return true;
        if (!ask) return false;
        var r = plain ? DialogResult.Yes : MessageBox.Show(owner, "干净桌面打不开，可能被别的软件拦住了。\n\n要在普通桌面上输密钥吗？这样别的软件更容易偷看到。\n拿不准就选“否”，重启电脑再试。", "文件夹保险柜", MessageBoxButtons.YesNo, MessageBoxIcon.Warning, MessageBoxDefaultButton.Button2);
        if (r != DialogResult.Yes) return false;
        using var f = make();
        f.ShowDialog(owner);
        return true;
    }

    public static string StoreOne(string path, Action<long, long> progress, CancellationToken ct)
    {
        using var f = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read, 1 << 16, FileOptions.SequentialScan);
        long total = f.Length;
        using var c = Open();
        return c.Store(Path.GetFileName(path), f, File.GetLastWriteTimeUtc(path), n => progress(n, total), ct);
    }

    /// <summary>解开一个文件放到 folder。先写成临时名字，核对完才改成正式名字，不会留下半截的文件冒充完整的。</summary>
    public static string TakeOut(VaultClient c, FileRow row, byte[] fileKey, string folder, Action<long> progress, CancellationToken ct)
    {
        var name = Names.Unique(Names.Sanitize(row.Name), n => File.Exists(Path.Combine(folder, n)) || Directory.Exists(Path.Combine(folder, n)));
        var final = Path.Combine(folder, name);
        var temp = Path.Combine(folder, "取出中-" + Guid.NewGuid().ToString("N")[..8] + ".tmp");
        try
        {
            DateTime modified;
            using (var o = new FileStream(temp, FileMode.CreateNew, FileAccess.Write, FileShare.None, 1 << 16))
            {
                modified = c.Fetch(row.Id, fileKey, o, progress, ct).Modified;
                o.Flush(true);
            }
            // 补上“来自网络”的标记，打开时 Windows 会照常提醒。U 盘等不支持的就算了
            try { File.WriteAllText(temp + ":Zone.Identifier", "[ZoneTransfer]\r\nZoneId=3\r\n"); } catch (Exception e) when (e is IOException or UnauthorizedAccessException or NotSupportedException or ArgumentException) { }
            try { File.SetLastWriteTimeUtc(temp, modified); } catch (Exception e) when (e is IOException or ArgumentException) { }
            File.Move(temp, final);
            c.Call("fetch.done", new() { ["id"] = row.Id });
            return final;
        }
        catch { try { File.Delete(temp); } catch (IOException) { } throw; }
    }

    public static bool IsElevated() => Environment.IsPrivilegedProcess;

    public static string Explain(Exception e) => e switch
    {
        VaultException => e.Message,
        OperationCanceledException => "已取消",
        UnauthorizedAccessException => "没有权限读写那个位置，换个地方试试",
        IOException when VaultEngine.IsDiskFull(e) => "硬盘满了",
        IOException => e.Message,
        _ => e.GetType().Name + "：" + e.Message,
    };
}
