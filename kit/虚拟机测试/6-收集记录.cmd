@echo off
chcp 65001 >nul
if not exist "%ProgramFiles%\FolderVault\FolderVault.exe" (
  echo 还没有装保险柜。请先双击外面的“安装”。
  pause
  exit /b 1
)
if exist "%ProgramFiles%\FolderVault\VaultVmTest.exe" (
  start "" "%ProgramFiles%\FolderVault\VaultVmTest.exe" --collect
  exit /b 0
)
if not exist "%~dp0..\app\VaultVmTest.exe" (
  echo 请先在压缩包上点右键，选“全部解压缩”，再从解压出来的文件夹里双击我。
  pause
  exit /b 1
)
start "" "%~dp0..\app\VaultVmTest.exe" --collect
