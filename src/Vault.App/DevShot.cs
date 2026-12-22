#if DEVSHOT
using System.Security.Cryptography;
using Vault.Core;
using Vault.Win;

namespace Vault.App;

/// <summary>只在开发时编译，用来给界面拍照和在没有干净桌面的地方走流程。正式版里没有这段代码。</summary>
internal static class DevShot
{
    public static bool Run(string[] a)
    {
        if (a.Length < 2 || a[0] != "--shot") return false;
        Ops.Open = () => Connector.Open(false);
        switch (a[1])
        {
            case "setup": { using var c = Ops.Open(); var k = KeyCodec.ParseHex(a[2])!; using var id = KeyCodec.ToIdentity(k); c.Setup(id.Recipient.ToString(), t => AgeBox.OpenBytes(t, id)); foreach (var f in a[3..]) { using var x = Ops.Open(); x.Store(Path.GetFileName(f), new MemoryStream(RandomNumberGenerator.GetBytes(Random.Shared.Next(3000, 9_000_000))), null); } return true; }
            case "new": { using var c = Ops.Open(); Application.Run(new NewKeyForm((r, o) => c.Setup(r, o))); return true; }
            case "ask": { using var c = Ops.Open(); var rows = c.List(out _); Application.Run(new AskKeyForm($"取出「{rows[0].Name}」", "取出来的那份就不受保护了，用完记得删。", c.AskAuth("fetch", [rows[0].Id]), () => c.Call("auth.wrong"))); return true; }
            case "take": { using var c = Ops.Open(); var rows = c.List(out _); var q = c.AskAuth("fetch", rows.Select(r => r.Id)); using var u = Unlocked.Try(KeyCodec.ParseHex(a[2])!, q.Challenge, q.Headers)!; c.AnswerAuth(u); foreach (var r in rows) File.AppendAllText(a[4], Ops.TakeOut(c, r, u.FileKeys[r.Id], a[3], _ => { }, default) + "\n"); return true; }
            case "desk": { bool ok = SecureDesk.Show(() => { var f = new Form { Text = "desk" }; f.Shown += (_, _) => f.BeginInvoke(f.Close); return f; }); File.WriteAllText(a[2], "secure desktop shown=" + ok); return true; }
            default: { var f = new MainForm(); f.Shown += async (_, _) => { await Task.Delay(2500); f.Controls.OfType<Panel>().SelectMany(p => p.Controls.OfType<TabControl>()).First().SelectedIndex = int.Parse(a[1]); }; Application.Run(f); return true; }
        }
    }
}
#endif
