using Microsoft.Win32;

namespace Vault.Win;

/// <summary>自动测试会反复重启电脑、强行结束程序，只许在虚拟机里跑。认不出是虚拟机就不跑。</summary>
public static class VmGuard
{
    public static bool LooksLikeVm(out string what)
    {
        using var k = Registry.LocalMachine.OpenSubKey(@"HARDWARE\DESCRIPTION\System\BIOS");
        string S(string n) => k?.GetValue(n) as string ?? "";
        what = $"{S("SystemManufacturer")} {S("SystemProductName")}".Trim();
        var all = what + " " + S("BIOSVendor") + " " + S("BaseBoardManufacturer");
        if (S("SystemManufacturer").Contains("Microsoft", StringComparison.OrdinalIgnoreCase)) return S("SystemProductName").Contains("Virtual", StringComparison.OrdinalIgnoreCase); // 微软自己也卖真电脑
        return new[] { "VMware", "VirtualBox", "innotek", "QEMU", "KVM", "Parallels", "Xen", "Virtual Machine" }.Any(x => all.Contains(x, StringComparison.OrdinalIgnoreCase));
    }
}
