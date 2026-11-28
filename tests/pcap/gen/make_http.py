#!/usr/bin/env python3
"""T31：构造 HTTP/1.x 回归样本（Python 标准库，确定性输出，项目自有许可）。

覆盖：keep-alive 多事务与常用头部、跨包任意切分、chunked+gzip、zlib/裸 deflate、
HEAD/304/100-continue、未完成事务、TCP 缺口。
"""
import gzip
import struct
import zlib
from pathlib import Path

OUT = Path(__file__).resolve().parents[1] / "protocols" / "http-1x"
CLIENT = bytes([192, 0, 2, 31])
SERVER = bytes([198, 51, 100, 31])


def checksum(data):
    if len(data) % 2:
        data += b"\0"
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def frame(src, dst, sport, dport, seq, ack, flags, payload):
    tcp = struct.pack("!HHIIBBHHH", sport, dport, seq, ack, 5 << 4, flags, 65535, 0, 0)
    pseudo = src + dst + struct.pack("!BBH", 0, 6, len(tcp) + len(payload))
    tcp = tcp[:16] + struct.pack("!H", checksum(pseudo + tcp + payload)) + tcp[18:]
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(tcp) + len(payload), 1, 0, 64, 6, 0,
                     src, dst)
    ip = ip[:10] + struct.pack("!H", checksum(ip)) + ip[12:]
    eth = b"\x02\x00\x00\x00\x00\x02" + b"\x02\x00\x00\x00\x00\x01" + b"\x08\x00"
    return eth + ip + tcp + payload


class Conversation:
    def __init__(self, sport):
        self.sport = sport
        self.seq = [1000, 50000]
        self.packets = []
        self.ts = 1_700_000_000_000_000

    def add(self, direction, flags, payload=b"", skip=False):
        src, dst = (CLIENT, SERVER) if direction == 0 else (SERVER, CLIENT)
        sport, dport = (self.sport, 80) if direction == 0 else (80, self.sport)
        if not skip:
            self.packets.append((self.ts, frame(src, dst, sport, dport, self.seq[direction],
                                                self.seq[1 - direction], flags, payload)))
        self.seq[direction] += len(payload) + (1 if flags & 0x03 else 0)
        self.ts += 1500

    def handshake(self):
        self.add(0, 0x02)
        self.add(1, 0x12)
        self.add(0, 0x10)

    def send(self, direction, data, sizes=(1460,), gap_at=None):
        offset = index = 0
        while offset < len(data):
            size = sizes[index % len(sizes)]
            self.add(direction, 0x18, data[offset:offset + size], skip=gap_at == index)
            offset += size
            index += 1

    def close(self):
        self.add(0, 0x11)
        self.add(1, 0x11)

    def write(self, name):
        with open(OUT / name, "wb") as fp:
            fp.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
            for ts, data in self.packets:
                fp.write(struct.pack("<IIII", ts // 1_000_000, ts % 1_000_000, len(data),
                                     len(data)))
                fp.write(data)


def chunked(body, size):
    out = b""
    for i in range(0, len(body), size):
        out += f"{min(size, len(body) - i):x};x=1\r\n".encode() + body[i:i + size] + b"\r\n"
    return out + b"0\r\nX-Checksum: ok\r\n\r\n"


def text(n):
    return b"".join(f"line {i:05d}: probe http regression payload\n".encode() for i in range(n))


def main():
    OUT.mkdir(parents=True, exist_ok=True)

    c = Conversation(41001)
    c.handshake()
    c.send(0, b"GET /index.html?q=probe HTTP/1.1\r\nHost: www.example.test\r\n"
              b"User-Agent: Mozilla/5.0 (probe-regress)\r\nReferer: http://ref.example.test/a\r\n"
              b"X-Forwarded-For: 203.0.113.7, 198.51.100.1\r\nCookie: sid=s3cr3t; lang=zh\r\n"
              b"Authorization: Basic YWxpY2U6cGFzc3dvcmQ=\r\n\r\n")
    c.send(1, b"HTTP/1.1 200 OK\r\nServer: probe-httpd/1.0\r\nContent-Type: text/html; "
              b"charset=utf-8\r\nContent-Length: 13\r\n\r\n<html>ok</html>"[:-2])
    c.send(0, b"POST /api/login HTTP/1.1\r\nHost: www.example.test\r\nContent-Type: "
              b"application/x-www-form-urlencoded\r\nContent-Length: 20\r\n\r\nuser=bob&pass=xyz123")
    c.send(1, b"HTTP/1.1 302 Found\r\nLocation: https://www.example.test/home\r\n"
              b"Content-Length: 0\r\n\r\n")
    c.close()
    c.write("t31-keepalive.pcap")

    c = Conversation(41002)
    c.handshake()
    c.send(0, b"GET /split/path HTTP/1.1\r\nHost: split.example.test\r\nUser-Agent: tiny-seg\r\n"
              b"Accept: */*\r\n\r\n", sizes=(1, 3, 7, 2))
    c.send(1, b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 26\r\n\r\n"
              b"abcdefghijklmnopqrstuvwxyz", sizes=(5, 11, 2))
    c.close()
    c.write("t31-split.pcap")

    body = text(400)
    c = Conversation(41003)
    c.handshake()
    c.send(0, b"GET /big.txt HTTP/1.1\r\nHost: gz.example.test\r\nAccept-Encoding: gzip\r\n\r\n")
    c.send(1, b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Encoding: gzip\r\n"
              b"Transfer-Encoding: chunked\r\n\r\n" + chunked(gzip.compress(body, mtime=0), 500),
           sizes=(1000, 333))
    c.close()
    c.write("t31-chunked-gzip.pcap")

    zbody = zlib.compress(text(120))
    raw = zlib.compressobj(6, zlib.DEFLATED, -15)
    rbody = raw.compress(text(60)) + raw.flush()
    c = Conversation(41004)
    c.handshake()
    c.send(0, b"GET /zlib HTTP/1.1\r\nHost: df.example.test\r\n\r\n"
              b"GET /raw HTTP/1.1\r\nHost: df.example.test\r\n\r\n")
    c.send(1, b"HTTP/1.1 200 OK\r\nContent-Encoding: deflate\r\nContent-Length: "
              + str(len(zbody)).encode() + b"\r\n\r\n" + zbody
              + b"HTTP/1.1 200 OK\r\nContent-Encoding: deflate\r\nContent-Type: text/plain\r\n"
              b"Content-Length: " + str(len(rbody)).encode() + b"\r\n\r\n" + rbody,
           sizes=(700,))
    c.close()
    c.write("t31-deflate-pipeline.pcap")

    c = Conversation(41005)
    c.handshake()
    c.send(0, b"HEAD /h HTTP/1.1\r\nHost: m.example.test\r\n\r\n")
    c.send(1, b"HTTP/1.1 200 OK\r\nContent-Length: 1234\r\nServer: s1\r\n\r\n")
    c.send(0, b"PUT /upload HTTP/1.1\r\nHost: m.example.test\r\nExpect: 100-continue\r\n"
              b"Content-Type: application/octet-stream\r\nTransfer-Encoding: chunked\r\n\r\n")
    c.send(1, b"HTTP/1.1 100 Continue\r\n\r\n")
    c.send(0, chunked(b"0123456789" * 50, 128))
    c.send(1, b"HTTP/1.1 304 Not Modified\r\nServer: s2\r\n\r\n")
    c.send(0, b"GET /never-answered HTTP/1.1\r\nHost: m.example.test\r\n\r\n")
    c.close()
    c.write("t31-methods-incomplete.pcap")

    c = Conversation(41006)
    c.handshake()
    c.send(0, b"GET /gap HTTP/1.1\r\nHost: gap.example.test\r\n\r\n")
    c.send(1, b"HTTP/1.1 200 OK\r\nContent-Length: 3000\r\n\r\n" + b"x" * 3000,
           sizes=(1000,), gap_at=1)
    c.send(0, b"GET /after HTTP/1.1\r\nHost: gap.example.test\r\n\r\n")
    c.send(1, b"HTTP/1.1 404 Not Found\r\nContent-Type: text/plain\r\nContent-Length: 2\r\n"
              b"\r\nno")
    c.close()
    c.write("t31-gap.pcap")

    c = Conversation(41007)
    c.handshake()
    uris = [
        b"/a/b/../c//d/./e",
        b"/%252e%252e/%252e%252e/etc/passwd",
        b"/scripts/..%c0%af../winnt/system32/cmd.exe?/c+dir",
        b"/%u002e%u002e/%uff0fadmin/%EF%BC%8E%EF%BC%8E/x",
        b"/admin\\..\\secret",
        b"/x%00.php?q=%2541&r=%zz",
        b"http://Example.Test:8080/p/../q?x=%31",
        b"/%25252e%25252e%25252fdeep",
        b"*",
    ]
    for i, uri in enumerate(uris):
        method = b"OPTIONS" if uri == b"*" else b"GET"
        c.send(0, method + b" " + uri + b" HTTP/1.1\r\nHost: WWW.Evasion.Test.:8080\r\n\r\n")
        c.send(1, b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n")
    c.send(0, b"CONNECT tunnel.example.test:443 HTTP/1.1\r\nHost: tunnel.example.test:443\r\n\r\n")
    c.send(1, b"HTTP/1.1 200 Connection Established\r\n\r\n")
    c.close()
    c.write("t31-uri-evasion.pcap")

    pdf = b"%PDF-1.4\n" + text(80)
    gzbin = gzip.compress(b"\x7fELF" + bytes(range(256)) * 20, mtime=0)
    c = Conversation(41008)
    c.handshake()
    c.send(0, b"GET /files/report.pdf HTTP/1.1\r\nHost: files.example.test\r\n\r\n")
    c.send(1, b"HTTP/1.1 200 OK\r\nContent-Type: application/pdf\r\n"
              b"Content-Disposition: attachment; filename=\"..\\\\evil\\\\report.pdf\"\r\n"
              b"Content-Length: " + str(len(pdf)).encode() + b"\r\n\r\n" + pdf, sizes=(900,))
    c.send(0, b"GET /files/big.iso HTTP/1.1\r\nHost: files.example.test\r\nRange: bytes=100-199\r\n\r\n")
    c.send(1, b"HTTP/1.1 206 Partial Content\r\nContent-Type: application/octet-stream\r\n"
              b"Content-Range: bytes 100-199/5000\r\nContent-Length: 100\r\n\r\n" + b"R" * 100)
    c.send(0, b"PUT /upload/%E6%96%87%E4%BB%B6.bin HTTP/1.1\r\nHost: files.example.test\r\n"
              b"Content-Type: application/octet-stream\r\n"
              b"Content-Disposition: attachment; filename=\"fallback.bin\"; "
              b"filename*=UTF-8''%E6%96%87%E4%BB%B6.bin\r\nTransfer-Encoding: chunked\r\n\r\n"
              + chunked(b"upload-data-" * 40, 100))
    c.send(1, b"HTTP/1.1 201 Created\r\nContent-Length: 0\r\n\r\n")
    c.send(0, b"GET /bin/tool.gz HTTP/1.1\r\nHost: files.example.test\r\n\r\n")
    c.send(1, b"HTTP/1.1 200 OK\r\nContent-Type: application/x-executable\r\n"
              b"Content-Encoding: gzip\r\nContent-Length: " + str(len(gzbin)).encode()
              + b"\r\n\r\n" + gzbin, sizes=(600,))
    c.send(0, b"GET /files/cut.bin HTTP/1.1\r\nHost: files.example.test\r\n\r\n")
    c.send(1, b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\n"
              b"Content-Length: 4000\r\n\r\n" + b"C" * 2500)
    c.close()
    c.write("t31-file-download.pcap")


if __name__ == "__main__":
    main()
