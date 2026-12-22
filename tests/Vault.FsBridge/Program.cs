using System.Runtime.InteropServices;
using Fsp;
using Vault.Core;
using Vault.Service;

// 用法：bridge.exe 假WinFsp的dll 金库文件夹 密钥hex 上锁等几秒
NativeLibrary.Load(args[0]);
var paths = new VaultPaths(args[1]); paths.Create();
var set = new SettingsStore(args[1]); set.Load(out _);
var key = KeyCodec.ParseHex(args[2])!;
set.Update(s => { s.TestMode = true; s.Recipient = KeyCodec.ToIdentity(key).Recipient.ToString(); s.Enabled = true; s.SealDelaySeconds = int.Parse(args[3]); });
var log = new LogBook(paths.Logs);
var engine = new VaultEngine(paths, new Who(), log, () => set.Current);
var fs = new VaultFs(engine) { Oops = e => Console.WriteLine("OOPS " + e), Stopped = n => Console.WriteLine("stopped normally=" + n) };
var host = new FileSystemHost(fs);
int st = host.Mount("V:");
Console.WriteLine(st < 0 ? $"mount failed 0x{st:X8}" : "ready");
if (st < 0) return 1;
var stop = new CancellationTokenSource();
var t = new Thread(() => { while (!stop.IsCancellationRequested) { engine.Tick(); engine.QuickTick(); log.Tick(); GC.Collect(); Thread.Sleep(200); } }); t.Start();
while (Console.ReadLine() is { } line && line != "quit")
{
    var p = line.Split(' ', 3);
    try
    {
        var id = engine.Rows().First(r => r.Name == p[1]).Id;
        if (p[0] == "grant") { using var k = KeyCodec.ToIdentity(key); engine.AddGrant(id, p[2] == "firefox" ? CallerKind.Firefox : CallerKind.Chrome, AgeBox.UnwrapFileKey(engine.HeaderOf(id), k)!); Console.WriteLine("ok"); }
        else if (p[0] == "revoke") { engine.RevokeGrant(id); Console.WriteLine("ok"); }
        else if (p[0] == "state") Console.WriteLine(engine.Rows().First(r => r.Id == id).State + " " + id);
    }
    catch (Exception e) { Console.WriteLine("err " + e.Message); }
}
stop.Cancel(); t.Join(); host.Unmount(); engine.Dispose(); log.Dispose();
Console.WriteLine("bye");
return 0;

sealed class Who : ICallerResolver
{
    public Caller Resolve(int pid) => pid switch
    {
        1000 => new(CallerKind.Firefox, pid, "ff", ""), 2000 => new(CallerKind.Chrome, pid, "gc", ""), 3000 => new(CallerKind.Defender, pid, "av", ""),
        _ => new(CallerKind.Other, pid, "np", "不在名单里"),
    };
}
