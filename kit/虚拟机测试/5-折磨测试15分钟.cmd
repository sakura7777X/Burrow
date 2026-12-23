@echo off
chcp 65001 >nul
if not exist "%ProgramFiles%\FolderVault\VaultVmTest.exe" (
  echo 还没有装测试版。请先双击 1-安装测试版。
  pause
  exit /b 1
)
start "" "%ProgramFiles%\FolderVault\VaultVmTest.exe" --torture 0.25
