#!/bin/bash
# 打成给用户的压缩包。用法：package.sh 输出文件夹 [官方 age.exe 所在文件夹]
set -e
cd "$(dirname "$0")/.."; ROOT=$PWD; OUT=$1; AGE=$2; W=$(mktemp -d); K="$W/文件夹保险柜"
mkdir -p "$K" "$OUT"
cp -r kit/. "$K/"
scripts/publish.sh "$K/app"
dotnet publish src/Vault.KeyTool -c Release -r win-x64 -o "$W/kt" -v q; cp "$W/kt/钥匙工具.exe" "$K/"
[ -n "$AGE" ] && mkdir "$K/app/official-age" && cp "$AGE/age.exe" "$AGE/LICENSE" "$K/app/official-age/"
rm -f "$K/app/"*.pdb
cp LICENSE "$K/LICENSE.txt"; mkdir "$K/许可证"; cp licenses/* "$K/许可证/"
if grep -q "DEVSHOT\|DevShot" "$K/app/FolderVault.dll"; then echo "混进了开发用的截图功能"; exit 1; fi
rm -f "$OUT/文件夹保险柜.zip"
python3 -I - "$W" "$OUT/文件夹保险柜.zip" <<'PY'
import os,sys,zipfile
r,o=sys.argv[1:]
with zipfile.ZipFile(o,'w',zipfile.ZIP_DEFLATED,compresslevel=9) as z:
    for d,_,fs in os.walk(os.path.join(r,'文件夹保险柜')):
        for f in sorted(fs): p=os.path.join(d,f); z.write(p,os.path.relpath(p,r))
PY
rm -rf "$W"; ls -la "$OUT"
