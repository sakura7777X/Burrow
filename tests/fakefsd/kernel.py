"""测试专用：扮演 WinFsp 的内核驱动，照它的规矩给 winfsp-x64.dll 发请求，看 V 盘接头反应对不对。"""
import os, socket, struct, subprocess, sys, tempfile, time, secrets, json, glob, threading, random
OK, DENIED, NOTFOUND, COLLISION, EOF_, BADNAME, NOTDIR, PATHNF = 0, 0xC0000022, 0xC0000034, 0xC0000035, 0xC0000011, 0xC0000033, 0xC0000103, 0xC000003A
RD, WD, AD, REA, WEA, X, DC, RA, WA, DEL, RC, WDAC, WO, SYN, MAXA = 1, 2, 4, 8, 16, 32, 64, 128, 256, 0x10000, 0x20000, 0x40000, 0x80000, 0x100000, 0x2000000
GR, GW = RD | RA | REA | RC | SYN, WD | AD | WA | WEA | RC | SYN
SUPERSEDE, OPEN, CREATE, OPEN_IF, OVERWRITE, OVERWRITE_IF = range(6)
DIRFILE, NONDIR, DELCLOSE = 1, 0x40, 0x1000
FIREFOX, CHROME, DEFENDER, NOTEPAD = 1000, 2000, 3000, 4000
BUF = 84  # Request.Buffer 的位置（见 offsets 程序）

class H:
    pass

class Kernel:
    def __init__(s, port):
        for _ in range(100):
            try: s.s = socket.create_connection(("127.0.0.1", port), 2); break
            except OSError: time.sleep(0.1)
        s.s.settimeout(60)
    def _all(s, n):
        b = b""
        while len(b) < n:
            c = s.s.recv(n - len(b))
            if not c: raise EOFError("断开")
            b += c
        return b
    def req(s, kind, body, name=None, extra=b"", data=b""):
        r = bytearray(max(88, BUF + len(extra)) + (0 if name is None else 0))
        nb = b"" if name is None else name.encode("utf-16le") + b"\0\0"
        buf = nb + b"\0" * (-len(nb) % 8) + extra
        r = bytearray(BUF) + buf
        r += b"\0" * (max(88, len(r)) - len(r)); r += b"\0" * (-len(r) % 8)
        struct.pack_into("<HHIQ", r, 0, 0, len(r), kind, 0)
        for off, fmt, *v in body: struct.pack_into("<" + fmt, r, off, *v)
        if name is not None: struct.pack_into("<HH", r, 80, 0, len(nb))
        s.s.sendall(struct.pack("<II", len(r), len(data)) + bytes(r) + data)
        rl, ol = struct.unpack("<II", s._all(8)); rsp = s._all(rl); out = s._all(ol) if ol else b""
        info, st = struct.unpack_from("<II", rsp, 16)
        return st, info, rsp, out
    def create(s, pid, path, access, disp=OPEN, opts=NONDIR, user=1):
        flags = user | (1 << 1)
        st, info, rsp, _ = s.req(1, [(16, "I", (disp << 24) | opts), (20, "I", 0x80), (40, "Q", pid << 32), (48, "I", access), (56, "I", 7), (64, "I", flags)], path)
        if st != OK: return st, None
        h = H(); h.uc, h.uc2, h.granted = struct.unpack_from("<QQI", rsp, 24); h.path = path; h.info = info; h.size = struct.unpack_from("<Q", rsp, 48 + 16)[0]; h.attr = struct.unpack_from("<I", rsp, 48)[0]; h.delete = bool(opts & DELCLOSE)
        if info in (3, 0) and disp in (0, 4, 5):   # 驱动这时会再发一次 Overwrite
            st, *_ = s.req(2, [(16, "QQ", h.uc, h.uc2), (32, "I", 0x80), (48, "I", 1 if disp == 0 else 0)])
            if st != OK: return st, None
        return OK, h
    def cx(s, h): return (16, "QQ", h.uc, h.uc2)
    def read(s, h, off, n):
        if not h.granted & (RD | X): return DENIED, b""     # 真系统里这一步由 Windows 把关
        st, _, _, out = s.req(5, [s.cx(h), (40, "Q", off), (48, "I", n)]); return st, out
    def write(s, h, off, data, constrained=0):
        if not h.granted & (WD | AD): return DENIED, 0
        st, n, _, _ = s.req(6, [s.cx(h), (40, "Q", off & (2**64 - 1)), (48, "I", len(data)), (56, "I", constrained)], data=data); return st, n
    def setsize(s, h, n, alloc=False): return s.req(8, [s.cx(h), (32, "I", 19 if alloc else 20), (40, "Q", n)])[0]
    def basic(s, h, attr=0, t=0): return s.req(8, [s.cx(h), (32, "I", 4), (40, "I", attr or 0xffffffff), (48, "QQQQ", t, 0, t, t)])[0]
    def info(s, h):
        st, _, r, _ = s.req(7, [s.cx(h)]); return st, struct.unpack_from("<Q", r, 24 + 16)[0] if st == OK else None
    def flush(s, h): return s.req(11, [s.cx(h)])[0]
    def set_delete(s, h):
        if not h.granted & DEL: return DENIED
        st = s.req(8, [s.cx(h), (32, "I", 13), (40, "I", 1)], h.path)[0]; h.delete = st == OK; return st
    def rename(s, h, new, replace, pid):
        if not h.granted & DEL: return DENIED
        nb = new.encode("utf-16le") + b"\0\0"; on = h.path.encode("utf-16le") + b"\0\0"; off = len(on) + (-len(on) % 8)
        return s.req(8, [s.cx(h), (32, "I", 10), (40, "HH", off, len(nb)), (48, "Q", pid << 32 if replace else 0)], h.path, extra=nb)[0]
    def cleanup(s, h): s.req(3, [s.cx(h), (32, "I", 1 if h.delete else 0)], h.path if h.delete else None)
    def closeh(s, h): s.req(4, [s.cx(h)])
    def close(s, h): s.cleanup(h); s.closeh(h)
    def listdir(s, h, blen=4096):
        names, marker = [], None
        while True:
            m = b"" if marker is None else marker.encode("utf-16le") + b"\0\0"
            st, _, _, out = s.req(14, [s.cx(h), (40, "I", blen), (48, "HH", 0, len(m))], None, extra=m)
            if st != OK: return st, names
            p, end = 0, False
            while p + 2 <= len(out):
                size = struct.unpack_from("<H", out, p)[0]
                if size == 0: end = True; break
                names.append(out[p + 104:p + size].decode("utf-16le")); p += (size + 7) & ~7
            if end or not names or marker == names[-1]: return OK, names
            marker = names[-1]
    def volume(s): st, _, r, _ = s.req(12, []); return st, struct.unpack_from("<QQH", r, 24)

bad = 0
def eq(got, want, what):
    global bad
    ok = got == want
    if not ok: bad += 1
    print(("通过  " if ok else "没过  ") + what + ("" if ok else f"：得到 {got if not isinstance(got, int) else hex(got)}，应该是 {want if not isinstance(want, int) else hex(want)}"))

def main(bridge, dll, port):
    d = tempfile.mkdtemp(prefix="fvk"); key = secrets.token_hex(32)
    w = lambda p: "Z:" + p.replace("/", "\\")
    env = dict(PATH="/usr/bin:/bin", HOME=os.environ["HOME"], LANG="C.UTF-8", DISPLAY=":99", WINEPREFIX=os.environ["HOME"] + "/wp", WINEDEBUG="-all", WINELOADER="/usr/lib/wine/wine64", FAKEFSD_PORT=str(port))
    p = subprocess.Popen(["/usr/lib/wine/wine64", bridge, w(dll), w(d), key, "1"], env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, bufsize=1)
    noise = []
    def line():
        while True:
            l = p.stdout.readline().strip()
            if l.startswith("OOPS") or l.startswith("   at"): noise.append(l); continue
            return l
    def ask(c): p.stdin.write(c + "\n"); return line()
    eq(line(), "ready", "V 盘接头挂得上（真的 winfsp.net + 真的 WinFsp 用户态代码）")
    k = Kernel(port); sealed = lambda n, t=8: any((time.sleep(0.2), ask(f"state {n}").startswith("sealed"))[1] for _ in range(t * 5))
    for pid, who in ((NOTEPAD, "记事本"), (4, "网络共享"), (0, "0 号进程")):
        eq(k.create(pid, "\\", RD | RA | SYN, OPEN, DIRFILE)[0], DENIED, f"{who} 打不开 V 盘"); eq(k.create(pid, "\\x.txt", GW, CREATE)[0], DENIED, f"{who} 放不进文件"); eq(k.create(pid, "\\没有.txt", RA)[0], DENIED, f"{who} 问不出有没有文件"); eq(k.create(pid, "\\x", GW, OVERWRITE_IF)[0], DENIED, f"{who} 覆盖")
        eq(k.create(pid, "\\x", MAXA, OPEN)[0], DENIED, f"{who} 要最大权限"); eq(k.create(pid, "\\", MAXA, OPEN, DIRFILE, user=0)[0], DENIED, f"{who} 从内核里来")
    st, root = k.create(FIREFOX, "\\", RD | RA | SYN, OPEN, DIRFILE); eq(st, OK, "火狐打开 V 盘"); eq(root.attr, 0x10, "V 盘是个文件夹"); eq(k.listdir(root), (OK, []), "一开始是空的"); eq(k.volume()[0], OK, "查剩余空间"); print("      剩余空间（GB）", [x // 2**30 for x in k.volume()[1][:2]])
    # 火狐的下法
    data = secrets.token_bytes(700_001)
    st, h = k.create(FIREFOX, "\\报告 (终稿).pdf", GR | GW, CREATE); eq(st, OK, "火狐占名字"); k.close(h)
    st, h = k.create(FIREFOX, "\\Ab3.pdf.part", GR | GW, CREATE); eq(st, OK, "火狐建 .part"); eq(k.setsize(h, len(data), True), OK, "预留空间")
    for i in range(0, len(data), 65536): st, n = k.write(h, i, data[i:i + 65536]); assert (st, n) == (OK, len(data[i:i + 65536])), hex(st)
    eq(k.info(h), (OK, len(data)), "写完大小对"); eq(k.flush(h), OK, "刷盘"); eq(k.basic(h, 0x20, 133_000_000_000_000_000), OK, "改时间"); k.close(h)
    st, h = k.create(CHROME, "\\Ab3.pdf.part", GR); eq(st, DENIED, "谷歌读不了火狐的 .part")
    st, h = k.create(FIREFOX, "\\Ab3.pdf.part", DEL | RA | SYN); eq(st, OK, "火狐以改名方式打开"); eq(k.rename(h, "\\报告 (终稿).pdf", False, FIREFOX), COLLISION, "不许覆盖时报“已存在”"); eq(k.rename(h, "\\报告 (终稿).pdf", True, FIREFOX), OK, "盖掉占位文件"); k.close(h)
    eq(k.listdir(root)[1], ["报告 (终稿).pdf"], "目录里只剩正式文件")
    st, h = k.create(DEFENDER, "\\报告 (终稿).pdf", GR); eq(st, OK, "自带杀毒能扫"); eq(k.read(h, 0, 100), (OK, data[:100]), "扫到真内容"); eq(k.create(DEFENDER, "\\报告 (终稿).pdf", DEL)[0], DENIED, "杀毒删不了")
    k.close(h)
    # 不带空格的文件，方便后面用命令查状态
    st, h = k.create(CHROME, "\\a.tmp", GR | GW, CREATE); k.write(h, 0, data); k.close(h); st, h = k.create(CHROME, "\\a.tmp", DEL | SYN); eq(k.rename(h, "\\a.crdownload", False, CHROME), OK, "谷歌改名一"); k.close(h)
    time.sleep(2.2); eq(ask("state a.crdownload").split()[0], "partial", ".crdownload 不会被锁"); st, h = k.create(CHROME, "\\a.crdownload", GR | GW); eq(k.write(h, -1, b"tail"), (OK, 4), "从尾巴追加"); k.close(h); st, h = k.create(CHROME, "\\a.crdownload", DEL | SYN); eq(k.rename(h, "\\a.bin", False, CHROME), OK, "谷歌改名二"); k.close(h); data2 = data + b"tail"
    eq(sealed("a.bin"), True, "到时间自动上锁"); eq(k.create(CHROME, "\\a.bin", GR)[0], DENIED, "上锁后谷歌读不了"); st, h = k.create(CHROME, "\\A.BIN", RA | SYN); eq((st, h.size), (OK, len(data2)), "还看得到大小（大小写随便）"); k.close(h)
    for disp, n in ((SUPERSEDE, "替换"), (OPEN_IF, "打开或新建"), (OVERWRITE, "覆盖"), (OVERWRITE_IF, "覆盖或新建")): eq(k.create(CHROME, "\\a.bin", GR | GW, disp)[0], DENIED, "上锁后不能" + n)
    eq(k.create(CHROME, "\\a.bin", GW, CREATE)[0], COLLISION, "同名新建报“已存在”"); eq(k.create(CHROME, "\\a.bin", RA | SYN, OPEN, NONDIR | DELCLOSE)[0], DENIED, "夹带“关掉就删”"); eq(k.create(CHROME, "\\a.bin", RA, OVERWRITE)[0], DENIED, "只要属性却用覆盖方式"); eq(k.create(CHROME, "\\a.bin", MAXA)[0], DENIED, "要最大权限")
    eq(k.create(CHROME, "\\a.bin", MAXA, OPEN, NONDIR, user=0)[0], DENIED, "从内核里要最大权限")
    eq(ask("grant a.bin chrome"), "ok", "授权谷歌"); st, h = k.create(CHROME, "\\a.bin", GR); eq(st, OK, "授权后打得开"); got = b"".join(k.read(h, i, 100_000)[1] for i in range(0, len(data2), 100_000)); eq(got == data2, True, "读到的一字不差"); eq(k.read(h, len(data2), 10)[0], EOF_, "读到头"); eq(k.create(FIREFOX, "\\a.bin", GR)[0], DENIED, "火狐仍读不了"); eq(k.create(CHROME, "\\a.bin", GR | GW)[0], DENIED, "授权不能写")
    eq(ask("revoke a.bin"), "ok", "收回"); eq(k.read(h, 0, 10)[0], DENIED, "收回后，开着的也读不了"); k.close(h)
    # 删除、覆盖自己的、奇怪的名字
    st, h = k.create(FIREFOX, "\\t.txt", GR | GW, CREATE); k.write(h, 0, b"hello"); k.close(h); st, h = k.create(FIREFOX, "\\t.txt", GR | GW, OVERWRITE); eq((st, k.info(h)), (OK, (OK, 0)), "覆盖自己刚放的，变成空的"); k.close(h); st, h = k.create(FIREFOX, "\\t.txt", GR | GW, SUPERSEDE); eq(st, OK, "替换自己的"); k.close(h); st, h = k.create(FIREFOX, "\\t.txt", DEL | SYN); eq(k.set_delete(h), OK, "删自己的"); k.close(h); eq(k.create(FIREFOX, "\\t.txt", RA)[0], NOTFOUND, "删干净了")
    st, h = k.create(FIREFOX, "\\d.txt", GW | DEL, CREATE, NONDIR | DELCLOSE); eq(st, OK, "关掉就删的临时文件"); k.close(h); eq(k.create(FIREFOX, "\\d.txt", RA)[0], NOTFOUND, "关掉后没了")
    eq(k.create(FIREFOX, "\\dir", RD | SYN, CREATE, DIRFILE)[0], DENIED, "不能建文件夹"); eq(k.create(FIREFOX, "\\no\\x", GW, CREATE)[0] in (PATHNF, NOTDIR), True, "没有子文件夹"); eq(k.create(FIREFOX, "\\a.bin", RD, OPEN, DIRFILE)[0], NOTDIR, "把文件当文件夹开")
    # 很多文件时翻页列目录
    for i in range(60): st, h = k.create(CHROME, f"\\文件{i:03}.crdownload", GW, CREATE); k.close(h)
    names = k.listdir(root, 2048)[1]; eq(len(names), 62, "翻页列目录一个不少"); eq(len(set(names)), 62, "一个不重"); k.close(root)
    # 几条线同时来
    errs = []
    def worker(n):
        try:
            q = Kernel(port); rnd = random.Random(n)
            for i in range(25):
                b = rnd.randbytes(rnd.randrange(1, 90000)); nm = f"\\w{n}_{i}.crdownload"; st, h = q.create(CHROME, nm, GR | GW, CREATE); assert st == OK, hex(st)
                for o in range(0, len(b), 30000): assert q.write(h, o, b[o:o + 30000])[0] == OK
                assert q.read(h, 0, len(b)) == (OK, b); q.close(h); st, h = q.create(CHROME, nm, DEL | SYN); assert q.rename(h, nm.replace("crdownload", "ok"), False, CHROME) == OK; q.close(h)
        except Exception as e: errs.append(repr(e))
    ts = [threading.Thread(target=worker, args=(n,)) for n in range(6)]; [t.start() for t in ts]; [t.join() for t in ts]; eq(errs, [], "6 条线同时下载 150 个文件")
    eq(sealed("w5_24.ok", 15), True, "全都锁上")
    # 官方 age 工具开锁
    id_ = ask("state a.bin").split()[1]; idf = d + "/id"; out = subprocess.run([sys.executable, "-I", os.path.dirname(os.path.abspath(__file__)) + "/hex2age.py", key], capture_output=True, text=True).stdout; open(idf, "w").write(out)
    r = subprocess.run(["age", "-d", "-i", idf, f"{d}/vault/{id_}.age"], capture_output=True); eq(r.stdout == data2, True, "官方 age 工具打开金库文件，内容一致")
    p.stdin.write("quit\n"); eq(line(), "stopped normally=True", "正常收盘"); p.wait(20); eq(noise, [], "接头没有出过意外错误"); eq([f for f in os.listdir(d + "/staging") if f.endswith((".del", ".in"))], [], "没有残留")
    print(f"\n没过 {bad} 项"); subprocess.run(["rm", "-rf", d]); return 1 if bad else 0

if __name__ == "__main__": sys.exit(main(sys.argv[1], sys.argv[2], int(sys.argv[3])))
