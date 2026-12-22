"""测试专用：另写一份独立的密钥换算，用来核对 C# 那份。"""
import sys
CH = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"; HRP = "age-secret-key-"
def pm(v):
    g = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3]; c = 1
    for x in v:
        b = c >> 25; c = (c & 0x1ffffff) << 5 ^ x
        for i in range(5): c ^= g[i] if (b >> i) & 1 else 0
    return c
raw = bytes.fromhex(sys.argv[1]); bits = "".join(f"{b:08b}" for b in raw); bits += "0" * (-len(bits) % 5); d = [int(bits[i:i + 5], 2) for i in range(0, len(bits), 5)]
ex = [ord(c) >> 5 for c in HRP] + [0] + [ord(c) & 31 for c in HRP]; p = pm(ex + d + [0] * 6) ^ 1; d += [(p >> 5 * (5 - i)) & 31 for i in range(6)]
print((HRP + "1" + "".join(CH[i] for i in d)).upper())
