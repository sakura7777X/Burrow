using System.Diagnostics;
using Microsoft.Win32;

namespace Vault.Win;

/// <summary>装在哪、叫什么。几个程序都从这里取，免得各写各的。</summary>
public static class Install
{
    public const string ServiceName = "FolderVault";
    public const string ServiceDisplay = "文件夹保险柜（管家）";
    public const string ServiceExe = "FolderVault.Service.exe";
    public const string AppExe = "FolderVault.exe";
    public const string TestExe = "VaultVmTest.exe";
    public const string SetupExe = "Setup.exe";
    public const string RegKey = @"SOFTWARE\FolderVault";
    public static readonly Version MinWinFsp = new(2, 2, 26323);
    public const string WinFspPage = "https://github.com/winfsp/winfsp/releases";

    public static string DefaultDir => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "FolderVault");
    public static string DefaultData => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "FolderVault");

    /// <summary>金库放在哪个文件夹。安装时写进注册表，只有管理员能改。</summary>
    public static string DataDir()
    {
        using var k = Registry.LocalMachine.OpenSubKey(RegKey);
        return k?.GetValue("DataDir") as string is { Length: > 3 } d ? d : DefaultData;
    }

    /// <summary>找官方 WinFsp。没装返回 null。</summary>
    public static (string Dll, Version Version)? FindWinFsp()
    {
        foreach (var view in new[] { RegistryView.Registry32, RegistryView.Registry64 })
        {
            using var hk = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, view);
            using var k = hk.OpenSubKey(@"SOFTWARE\WinFsp");
            if (k?.GetValue("InstallDir") is not string dir) continue;
            var dll = Path.Combine(dir, "bin", "winfsp-x64.dll");
            if (!File.Exists(dll)) continue;
            var v = FileVersionInfo.GetVersionInfo(dll);
            return (dll, new Version(v.FileMajorPart, v.FileMinorPart, v.FileBuildPart));
        }
        return null;
    }
}
