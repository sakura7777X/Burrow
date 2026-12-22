@echo off
chcp 65001 >nul
if not exist "%~dp0..\app\Setup.exe" (
  echo 请先在压缩包上点右键，选“全部解压缩”，再从解压出来的文件夹里双击我。
  pause
  exit /b 1
)
start "" "%~dp0..\app\Setup.exe" /test-machine
