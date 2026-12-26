@echo off
chcp 65001 >nul
if not exist "%ProgramFiles%\FolderVault\VaultVmTest.exe" (
  echo 还没有装保险柜。请先双击外面的“安装”。
  pause
  exit /b 1
)
start "" "%ProgramFiles%\FolderVault\VaultVmTest.exe" --collect
