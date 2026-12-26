using System.Diagnostics;
using System.ServiceProcess;
using Vault.Win;

namespace Vault.Service;

public static class Program
{
    private static readonly Lock NoteLock = new();

    /// <summary>给修程序的人看的技术细节，写到 Windows 事件日志（不含文件名以外的内容）。</summary>
    public static void Note(string m)
    {
        try
        {
            if (Environment.GetEnvironmentVariable("FOLDERVAULT_DEV") == "1") { lock (NoteLock) Console.Error.WriteLine(m); return; }
            EventLog.WriteEntry("Application", "FolderVault: " + (m.Length > 8000 ? m[..8000] : m), EventLogEntryType.Warning, 1000);
        }
        catch (Exception) { }
    }

    public static int Main(string[] args)
    {
        // 开发测试用：--dev 金库文件夹 管道名。正式安装走下面的服务方式
        if (args is ["--dev", var data, var pipe])
        {
            Environment.SetEnvironmentVariable("FOLDERVAULT_DEV", "1");
            using var b = new Butler(data, AppContext.BaseDirectory.TrimEnd('\\'), pipe, dev: true);
            b.Start();
            Console.WriteLine("ready");
            while (Console.ReadLine() is { } line && line != "quit") { }
            return 0;
        }
        AppDomain.CurrentDomain.UnhandledException += (_, e) => Note("管家倒下了：" + e.ExceptionObject);
        ServiceBase.Run(new VaultService());
        return 0;
    }
}

public sealed class VaultService : ServiceBase
{
    private Butler? _butler;
    public VaultService()
    {
        ServiceName = Install.ServiceName;
        CanShutdown = true;
        CanStop = true;
        AutoLog = false;
    }

    protected override void OnStart(string[] args)
    {
        RequestAdditionalTime(60_000); // 开机时硬盘忙，恢复对照表可能慢一点
        try
        {
            var dir = Install.DataDir();
            if (args.Contains("goodbye"))
            {
                // 卸载前的收尾：把还没上锁的都锁好；一个文件都没有就把空的金库文件夹一起清掉
                // （放到后台做：文件多的时候要很久，不能让 Windows 以为启动卡死了）
                new Thread(() =>
                {
                    Thread.Sleep(1000); // 等“启动”这一步报告完
                    try { Butler.Goodbye(dir); } catch (Exception e) { Program.Note("收尾没做完：" + e); }
                    Stop();
                }) { Name = "收尾" }.Start();
                return;
            }
            _butler = new Butler(dir, AppContext.BaseDirectory.TrimEnd('\\'), testMode: args.Contains("test-mode"));
            _butler.Start();
        }
        catch (Exception e) { Program.Note("管家没能启动：" + e); throw; }
    }

    protected override void OnStop() { RequestAdditionalTime(30_000); _butler?.Dispose(); }
    protected override void OnShutdown() => _butler?.Stop(hurry: true);
}
