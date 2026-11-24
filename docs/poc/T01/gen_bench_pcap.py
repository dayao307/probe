#!/usr/bin/env python3
"""生成 T01 基准用合成 PCAP：HTTP 明文 / TLS 类随机载荷 / DNS 混合，TCP 握手与挥手完整，校验和正确。
用法: gen_bench_pcap.py out.pcap --size-mb 2048 [--seed 1]"""
import argparse
import os
import random
import struct
import zlib

WORDS = (
    b"the quick brown fox jumps over lazy dog index html login admin user "
    b"password search "
    b"select from where union script alert cookie session token json api v1 "
    b"v2 data value "
    b"content type application text plain charset utf-8 gzip keep-alive "
    b"cache control"
).split()


def csum(b):
    if len(b) % 2:
        b += b"\0"
    s = sum(struct.unpack("!%dH" % (len(b) // 2), b))
    while s >> 16:
        s = (s & 0xffff) + (s >> 16)
    return (~s) & 0xffff


def ip4(src, dst, proto, l4):
    h = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(l4),
                    0, 0x4000, 64, proto, 0, src, dst)
    return h[:10] + struct.pack("!H", csum(h)) + h[12:] + l4


def tcp(src, dst, sp, dp, seq, ack, flags, pl=b""):
    h = struct.pack("!HHIIBBHHH", sp, dp, seq & 0xffffffff,
                    ack & 0xffffffff, 0x50, flags, 65535, 0, 0)
    ph = struct.pack("!4s4sBBH", src, dst, 0, 6, len(h) + len(pl))
    c = csum(ph + h + pl)
    return ip4(src, dst, 6, h[:16] + struct.pack("!H", c) + h[18:] + pl)


def udp(src, dst, sp, dp, pl):
    h = struct.pack("!HHHH", sp, dp, 8 + len(pl), 0)
    c = csum(struct.pack("!4s4sBBH", src, dst, 0, 17,
             len(h) + len(pl)) + h + pl) or 0xffff
    return ip4(src, dst, 17, h[:6] + struct.pack("!H", c) + pl)


ETH = b"\x00\x11\x22\x33\x44\x55\x66\x77\x88\x99\xaa\xbb\x08\x00"


class W:
    def __init__(s, path):
        s.f = open(path, "wb", buffering=8 << 20)
        s.n = 0
        s.t = 1700000000.0
        s.f.write(struct.pack("<IHHiIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))

    def pkt(s, ipb):
        d = ETH + ipb
        s.t += 0.00001
        s.f.write(struct.pack("<IIII", int(s.t), int(
            (s.t % 1) * 1e6), len(d), len(d)) + d)
        s.n += len(d) + 16


def text(r, n):
    out = bytearray()
    while len(out) < n:
        out += r.choice(WORDS) + b" "
    return bytes(out[:n])


def tcp_flow(w, r, cs, ss, cp, sp, req, resp, mss=1400):
    a, b = r.getrandbits(32), r.getrandbits(32)
    w.pkt(tcp(cs, ss, cp, sp, a, 0, 0x02))
    w.pkt(tcp(ss, cs, sp, cp, b, a + 1, 0x12))
    w.pkt(tcp(cs, ss, cp, sp, a + 1, b + 1, 0x10))
    a += 1
    b += 1
    for i in range(0, len(req), mss):
        seg = req[i:i + mss]
        w.pkt(tcp(cs, ss, cp, sp, a, b, 0x18, seg))
        a += len(seg)
    for i in range(0, len(resp), mss):
        seg = resp[i:i + mss]
        w.pkt(tcp(ss, cs, sp, cp, b, a, 0x18, seg))
        b += len(seg)
        if (i // mss) % 2:
            w.pkt(tcp(cs, ss, cp, sp, a, b, 0x10))
    w.pkt(tcp(cs, ss, cp, sp, a, b, 0x11))
    w.pkt(tcp(ss, cs, sp, cp, b, a + 1, 0x11))
    w.pkt(tcp(cs, ss, cp, sp, a + 1, b + 1, 0x10))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("out")
    ap.add_argument("--size-mb", type=int, default=2048)
    ap.add_argument("--seed", type=int, default=1)
    o = ap.parse_args()
    r = random.Random(o.seed)
    w = W(o.out)
    lim = o.size_mb << 20
    while w.n < lim:
        cs = bytes(
            [10, r.randrange(256), r.randrange(256), r.randrange(1, 255)])
        ss = bytes([r.choice([93, 104, 151, 172]), r.randrange(
            256), r.randrange(256), r.randrange(1, 255)])
        cp = r.randrange(1024, 65535)
        k = r.random()
        if k < 0.6:
            path = b"/" + b"/".join(r.choice(WORDS) for _ in range(r.randrange(
                1, 5))) + b"?id=%d&q=" % r.randrange(1 << 20) + r.choice(WORDS)
            req = (
                b"GET " + path + b" HTTP/1.1\r\nHost: www."
                + r.choice(WORDS)
                + b".com\r\nUser-Agent: Mozilla/5.0 (Windows NT 10.0; "
                b"Win64; x64)\r\n"
                b"Accept: */*\r\nCookie: sid=%x\r\n\r\n" % r.getrandbits(64)
            )
            body = text(r, r.choice([512, 2048, 8192, 32768, 131072]))
            if r.random() < 0.3:
                body = zlib.compress(body)
            resp = (
                b"HTTP/1.1 200 OK\r\nServer: nginx\r\n"
                b"Content-Type: text/html\r\n"
                b"Content-Length: %d\r\n\r\n" % len(body)
                + body
            )
            tcp_flow(w, r, cs, ss, cp, 80, req, resp)
        elif k < 0.9:
            tcp_flow(
                w,
                r,
                cs,
                ss,
                cp,
                443,
                b"\x16\x03\x01\x00\xc8\x01" + os.urandom(200),
                os.urandom(r.choice([4096, 16384, 65536, 262144])),
            )
        else:
            q = b"".join(bytes([len(x)]) + x for x in (r.choice(WORDS),
                         r.choice(WORDS), b"com")) + b"\0\x00\x01\x00\x01"
            tid = r.getrandbits(16)
            dns = ss[:3] + b"\x35"
            w.pkt(udp(cs, dns, cp, 53, struct.pack(
                "!HHHHHH", tid, 0x0100, 1, 0, 0, 0) + q))
            w.pkt(
                udp(
                    dns,
                    cs,
                    53,
                    cp,
                    struct.pack("!HHHHHH", tid, 0x8180, 1, 1, 0, 0)
                    + q
                    + b"\xc0\x0c\x00\x01\x00\x01\x00\x00\x0e\x10\x00\x04"
                    + ss,
                )
            )
    w.f.close()


if __name__ == "__main__":
    main()
