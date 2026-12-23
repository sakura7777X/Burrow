# 云端测试用：在旁边开着跑，到时限还没完就把它卡在哪儿记下来再结束，不会把整台机器拖住
param([string]$What, [int]$Minutes)
[Console]::OutputEncoding = [Text.Encoding]::UTF8
$exe = "$env:ProgramFiles/FolderVault/VaultVmTest.exe"
$report = 'C:/Users/Public/Desktop/保险柜测试报告.txt'
Remove-Item $report -ErrorAction SilentlyContinue
'' | Set-Content "$env:TEMP/empty.txt"
$p = Start-Process $exe -ArgumentList $What -PassThru -NoNewWindow -RedirectStandardInput "$env:TEMP/empty.txt" -RedirectStandardOutput "$env:TEMP/vt-out.txt" -RedirectStandardError "$env:TEMP/vt-err.txt"
$null = $p.Handle
$end = (Get-Date).AddMinutes($Minutes); $shown = 0
do {
  $ok = $p.WaitForExit(3000)
  if (Test-Path $report) { $l = @(Get-Content $report -Encoding utf8); $l | Select-Object -Skip $shown; $shown = $l.Count }
} until ($ok -or (Get-Date) -gt $end)
if (-not $shown) { Get-Content "$env:TEMP/vt-out.txt" -Encoding utf8 }
Get-Content "$env:TEMP/vt-err.txt" -Encoding utf8 | Select-Object -First 60
if (-not $ok) {
  Write-Host "=== 到 $Minutes 分钟还没跑完，看看卡在哪儿 ==="
  Get-CimInstance Win32_Process | Where-Object { $_.Name -match 'Vault|cmd|robocopy|net|powershell|chrome|firefox|schtasks|runas' } | ForEach-Object { "$($_.ProcessId) <- $($_.ParentProcessId) $($_.Name) $(([string]$_.CommandLine).PadRight(1).Substring(0, [Math]::Min(160, ([string]$_.CommandLine).PadRight(1).Length)))" }
  $tool = "$env:TEMP/tools"; dotnet tool install dotnet-stack --tool-path $tool 2>&1 | Out-Null
  $job = Start-Job { param($t, $i) & "$t/dotnet-stack" report -p $i } -ArgumentList $tool, $p.Id
  if (Wait-Job $job -Timeout 40) { Receive-Job $job | Select-Object -First 160 }
  Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue
  throw '没跑完'
}
if ($p.ExitCode) { throw "有没过的（$($p.ExitCode)）" }
