# 云端测试用（Windows PowerShell 5）：真的打开小窗口，看它连不连得上管家，界面上写了什么
[Console]::OutputEncoding = [Text.Encoding]::UTF8
Add-Type -AssemblyName UIAutomationClient, UIAutomationTypes
$ok = [char]0x4FDD + [char]0x9669 + [char]0x67DC + [char]0x6B63 + [char]0x5E38   # 保险柜正常
$p = Start-Process "$env:ProgramFiles\FolderVault\FolderVault.exe" -PassThru
$names = @(); $end = (Get-Date).AddSeconds(40)
do {
  Start-Sleep 2; $p.Refresh()
  if ($p.HasExited) { throw "window exited: $($p.ExitCode)" }
  if ($p.MainWindowHandle -ne 0) {
    $w = [Windows.Automation.AutomationElement]::FromHandle($p.MainWindowHandle)
    $names = @($w.FindAll('Descendants', [Windows.Automation.Condition]::TrueCondition) | ForEach-Object { $_.Current.Name } | Where-Object { $_ })
  }
} until (($names -join '|').Contains($ok) -or (Get-Date) -gt $end)
"title: $($p.MainWindowTitle)"; $names | Select-Object -Unique -First 60
Stop-Process -Id $p.Id
if (-not ($names -join '|').Contains($ok)) { throw 'window did not reach the service' }
