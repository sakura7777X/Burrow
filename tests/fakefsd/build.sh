#!/bin/bash
# 用法：build.sh 已放好官方源码的文件夹 输出文件夹（测试用，见 README）
set -e
W=$1; O=$2; HERE=$(cd "$(dirname "$0")" && pwd); mkdir -p "$O/bin"; cd "$W"
CC=x86_64-w64-mingw32-gcc; FL="-c -O1 -w -fms-extensions -DUNICODE -D_UNICODE -DNDEBUG -DWINFSPDLL_EXPORTS -include /tmp/fk/compat.h -Iinc -Isrc"
$CC $FL "$HERE/fakefsd.c" -o /tmp/fk/fakefsd.o; $CC -c -w -fno-builtin "$HERE/stubs.c" -o /tmp/fk/stubs.o
echo '1 VERSIONINFO
FILEVERSION 2,2,26323,0
PRODUCTVERSION 2,2,26323,0
BEGIN
BLOCK "StringFileInfo"
BEGIN
BLOCK "040904b0"
BEGIN
VALUE "FileVersion", "2.2.26323"
END
END
END' > /tmp/fk/v.rc; x86_64-w64-mingw32-windres /tmp/fk/v.rc -O coff -o /tmp/fk/v.o
$CC -shared -o "$O/bin/winfsp-x64.dll" /tmp/fk/{debug,debuglog,dirbuf,fs,fsop,library,ntstatus,path,security,sxs,util,wksid,posix,fakefsd,stubs,v}.o -lnetapi32 -lversion -lshlwapi -lws2_32 -lntdll -ladvapi32 -lrpcrt4
