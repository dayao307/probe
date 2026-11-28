#!/usr/bin/env python3
"""生成 fuzz-http 种子：首字节为切分步长，0xFF 切换方向（随后字节最高位为 1 时注入缺口）。"""
import gzip
import sys
import zlib
from pathlib import Path

REQ = (b"GET /a?b=c HTTP/1.1\r\nHost: h\r\nUser-Agent: u\r\nCookie: c=1\r\n"
       b"Authorization: Basic YTpi\r\n\r\n")
BODY = b"hello world " * 40
SEEDS = {
    "basic": b"\x07" + REQ + b"\xff" + b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
    "gzip-chunked": b"\x03" + REQ + b"\xff" + b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\n"
    b"Transfer-Encoding: chunked\r\n\r\n" + (lambda z: f"{len(z):x}\r\n".encode() + z
                                             + b"\r\n0\r\n\r\n")(gzip.compress(BODY, mtime=0)),
    "deflate": b"\x10" + REQ + b"\xff" + (lambda z: b"HTTP/1.1 200 OK\r\nContent-Encoding: "
                                          b"deflate\r\nContent-Length: " + str(len(z)).encode()
                                          + b"\r\n\r\n" + z)(zlib.compress(BODY)),
    "gap": b"\x05" + REQ + b"\xff\x90" + b"HTTP/1.1 200 OK\r\nContent-Length: 50\r\n\r\nabc",
    "smuggle": b"\x01POST / HTTP/1.1\r\nContent-Length: 3\r\nTransfer-Encoding: chunked\r\n\r\n"
    b"1\r\na\r\n0\r\n\r\n",
}


def main():
    out = Path(sys.argv[1])
    out.mkdir(parents=True, exist_ok=True)
    for name, data in SEEDS.items():
        (out / name).write_bytes(data)


if __name__ == "__main__":
    main()
