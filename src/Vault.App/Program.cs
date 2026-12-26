using Vault.Core;

namespace Vault.App;

internal static class Program
{
    [STAThread]
    private static void Main(string[] args)
    {
        if (args.Length > 0 && args[0].StartsWith("--desk-")) { ApplicationConfiguration.Initialize(); if (args[0] == "--desk-back") SecureDesk.HelperMain(args); else DeskCheck.Run(args); return; }
        using var one = new Mutex(true, @"Local\FolderVault.App", out bool first);
        ApplicationConfiguration.Initialize();
        Application.SetUnhandledExceptionMode(UnhandledExceptionMode.CatchException);
        Application.ThreadException += (_, e) => MessageBox.Show("出了点问题：" + e.Exception.Message, "文件夹保险柜", MessageBoxButtons.OK, MessageBoxIcon.Warning);
#if DEVSHOT
        if (DevShot.Run(args)) return;
#endif
        if (!first) { MessageBox.Show("小窗口已经开着了，请在任务栏里找一找。", "文件夹保险柜"); return; }
        Application.Run(new MainForm());
    }
}
