using System.Diagnostics;
using System.Runtime.InteropServices;
using System.ServiceProcess;
using Microsoft.Win32;
using Vault.Win;

namespace Vault.Setup;

/// <summary>安装和卸载的每一步。界面和自动测试共用。</summary>
internal static class Worker
{
    private const string Arp = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\FolderVault";
    private const string Name = "文件夹保险柜";
    private static string Dir => Install.DefaultDir;
    private static string StartLnk => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonPrograms), Name + ".lnk");
    private static string DeskLnk => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonDesktopDirectory), Name + ".lnk");
    public static string AppPath => Path.Combine(Dir, Install.AppExe);

    /// <returns>null 表示 WinFsp 没问题，否则是要告诉用户的话。</returns>
    public static string? WinFspProblem()
    {
        var f = Install.FindWinFsp();
        if (f == null) return "还没有装 WinFsp。它是做出 V 盘用的官方驱动，要先装好它。";
        if (f.Value.Version < Install.MinWinFsp) return $"你装的 WinFsp 是 {f.Value.Version}，太旧了，有公开的漏洞。请装 {Install.MinWinFsp} 或更新的版本。";
        return null;
    }

    public static bool AlreadyInstalled => ServiceExists();
    private static bool ServiceExists() => ServiceController.GetServices().Any(s => s.ServiceName == Install.ServiceName);

    public static void DoInstall(string? dataDir, bool test, Action<string> say)
    {
        if (!Environment.Is64BitOperatingSystem || RuntimeInformation.OSArchitecture != Architecture.X64) throw new InvalidOperationException("这台电脑不是普通的 64 位 Windows（x64），装不了。");
        if (test && !VmGuard.LooksLikeVm(out var pc)) throw new InvalidOperationException($"自动测试只能在虚拟机里做，这台看起来是真电脑（{pc}）。");
        if (WinFspProblem() is { } p) throw new InvalidOperationException(p);
        var from = AppContext.BaseDirectory.TrimEnd('\\');
        foreach (var need in new[] { Install.ServiceExe, Install.AppExe, "coreclr.dll" })
            if (!File.Exists(Path.Combine(from, need))) throw new InvalidOperationException("安装文件不全。请先把压缩包完整解压出来，再运行安装。");

        say("停掉旧的管家（如果有）");
        StopService();
        CloseApp();

        say("复制程序文件");
        if (!string.Equals(from, Dir, StringComparison.OrdinalIgnoreCase))
        {
            if (Directory.Exists(Dir)) ClearInstallDir();
            CopyTree(from, Dir, f => test || !Path.GetFileName(f).StartsWith("VaultVmTest", StringComparison.OrdinalIgnoreCase));
        }

        say("登记金库的位置");
        using (var k = Registry.LocalMachine.CreateSubKey(Install.RegKey))
            if (k.GetValue("DataDir") == null) k.SetValue("DataDir", dataDir ?? Install.DefaultData); // 以前装过就沿用原来的，免得找不到老文件

        say("登记后台管家，开机自动启动");
        var exe = Path.Combine(Dir, Install.ServiceExe);
        Scm.CreateOrUpdate(Install.ServiceName, Install.ServiceDisplay, exe, "负责 V 盘、上锁和记日志。停掉后 V 盘会消失，文件仍锁在金库里。");

        say("启动管家");
        StartService(test ? ["test-mode"] : []);

        say("放好快捷方式");
        Shortcut(StartLnk); Shortcut(DeskLnk);
        using (var k = Registry.LocalMachine.CreateSubKey(Arp))
        {
            k.SetValue("DisplayName", Name); k.SetValue("DisplayVersion", typeof(Worker).Assembly.GetName().Version!.ToString(3)); k.SetValue("Publisher", "个人自用");
            k.SetValue("DisplayIcon", AppPath); k.SetValue("InstallLocation", Dir);
            k.SetValue("UninstallString", $"\"{Path.Combine(Dir, Install.SetupExe)}\" /uninstall");
            k.SetValue("NoModify", 1); k.SetValue("NoRepair", 1);
        }
        say("装好了");
    }

    /// <returns>true：空的金库也一起清掉了；false：里面还有文件，原样留着。</returns>
    public static bool DoUninstall(Action<string> say)
    {
        var data = Install.DataDir();
        CloseApp();
        say("停掉管家，V 盘会消失");
        StopService();
        if (ServiceExists())
        {
            say("把还没上锁的文件锁好");
            try { StartService(["goodbye"], waitRunning: false); WaitStopped(TimeSpan.FromMinutes(30)); }
            catch (Exception e) when (e is InvalidOperationException or System.ServiceProcess.TimeoutException) { say("收尾没做完：" + e.Message); StopService(); }
            say("取消登记");
            Scm.Delete(Install.ServiceName);
        }
        foreach (var l in new[] { StartLnk, DeskLnk }) if (File.Exists(l)) File.Delete(l);
        Registry.LocalMachine.DeleteSubKeyTree(Arp, false);
        bool clean = !Directory.Exists(data);
        if (clean) Registry.LocalMachine.DeleteSubKeyTree(Install.RegKey, false); // 还有文件就留着位置，重装后能接着用
        say("清理程序文件");
        CleanWhenLeaving = true;
        return clean;
    }

    /// <summary>卸载完、窗口也关掉以后，才能删掉自己所在的文件夹。</summary>
    public static bool CleanWhenLeaving;

    private static void CloseApp()
    {
        foreach (var x in Process.GetProcessesByName(Path.GetFileNameWithoutExtension(Install.AppExe))) using (x) try { x.CloseMainWindow(); if (!x.WaitForExit(4000)) x.Kill(); } catch (Exception e) when (e is InvalidOperationException or System.ComponentModel.Win32Exception) { }
    }

    private static void StopService()
    {
        if (!ServiceExists()) return;
        using var s = new ServiceController(Install.ServiceName);
        if (s.Status == ServiceControllerStatus.Stopped) return;
        try { s.Stop(); } catch (InvalidOperationException) { }
        s.WaitForStatus(ServiceControllerStatus.Stopped, TimeSpan.FromSeconds(60));
        Thread.Sleep(500); // 进程真正退出、放开文件还要一小会儿
    }
    private static void WaitStopped(TimeSpan t) { using var s = new ServiceController(Install.ServiceName); s.WaitForStatus(ServiceControllerStatus.Stopped, t); Thread.Sleep(500); }

    private static void StartService(string[] args, bool waitRunning = true)
    {
        using var s = new ServiceController(Install.ServiceName);
        s.Start(args);
        if (waitRunning) s.WaitForStatus(ServiceControllerStatus.Running, TimeSpan.FromSeconds(90));
    }

    private static bool LooksRight(string d) => d.Length > 12 && Path.IsPathFullyQualified(d) && d.EndsWith(@"\FolderVault", StringComparison.OrdinalIgnoreCase);

    private static void ClearInstallDir()
    {
        if (!LooksRight(Dir)) throw new InvalidOperationException("安装位置不对");
        foreach (var f in Directory.GetFiles(Dir, "*", SearchOption.AllDirectories))
            for (int i = 0; ; i++) try { File.Delete(f); break; } catch (Exception e) when (i < 20 && e is IOException or UnauthorizedAccessException) { Thread.Sleep(250); }
    }

    private static void CopyTree(string from, string to, Func<string, bool> want)
    {
        Directory.CreateDirectory(to);
        foreach (var f in Directory.GetFiles(from, "*", SearchOption.AllDirectories))
        {
            if (!want(f)) continue;
            var t = Path.Combine(to, Path.GetRelativePath(from, f));
            Directory.CreateDirectory(Path.GetDirectoryName(t)!);
            File.Copy(f, t, true);
            DeleteFileW(t + ":Zone.Identifier"); // 去掉“从网上下载”的标记，不然服务可能被拦
        }
    }

    public static void RemoveInstallDirLater()
    {
        if (!LooksRight(Dir) || !Directory.Exists(Dir)) return;
        // 自己正在这个文件夹里运行，删不掉自己；等退出后再由系统命令收尾
        Process.Start(new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "cmd.exe"), $"/c ping -n 4 127.0.0.1 >nul & rmdir /s /q \"{Dir}\"") { UseShellExecute = false, CreateNoWindow = true, WorkingDirectory = Environment.SystemDirectory });
    }

    private static void Shortcut(string lnk)
    {
        dynamic shell = Activator.CreateInstance(Type.GetTypeFromProgID("WScript.Shell")!)!;
        dynamic s = shell.CreateShortcut(lnk);
        s.TargetPath = AppPath; s.WorkingDirectory = Dir; s.Description = "打开保险柜的小窗口"; s.Save();
    }

    /// <summary>用普通权限打开小窗口。直接启动会继承管理员权限，拖文件就不灵了，所以让资源管理器代劳。</summary>
    public static void OpenApp() => Process.Start(new ProcessStartInfo(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "explorer.exe"), $"\"{AppPath}\"") { UseShellExecute = false });

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode)] private static extern bool DeleteFileW(string n);
}
