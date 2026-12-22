#!/bin/bash
# 把几个程序编译到同一个文件夹（共用一份运行环境）。用法：publish.sh 输出文件夹 [额外的编译参数]
set -e
OUT=$1; shift; cd "$(dirname "$0")/.."; rm -rf "$OUT"
for p in Vault.VmTest Vault.Service Vault.App Vault.Setup; do # 带窗口的放后面，免得它们用的系统文件被换成简化版
  f=src/$p/$p.csproj; [ -f tests/$p/$p.csproj ] && f=tests/$p/$p.csproj
  [ -f $f ] && dotnet publish $f -c Release -o "$OUT" -v q "$@"
done
exit 0
