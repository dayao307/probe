#!/usr/bin/env python3
"""生成 fuzz-http 种子（--uri 生成 fuzz-http-uri 种子）：首字节为切分步长，0xFF 切换方向（随后字节最高位为 1 时注入缺口）。"""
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
    "uri-evasion": b"\x02GET /%252e%252e/a/..%c0%af..\\b//./c?q=%2541 HTTP/1.1\r\n"
    b"Host: H.Test.:80\r\n\r\n\xffHTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n",
    "file": b"\x09" + REQ + b"\xff" + b"HTTP/1.1 206 Partial Content\r\nContent-Range: "
    b"bytes 0-9/100\r\nContent-Disposition: attachment; filename*=UTF-8''%E6%96%87.bin; "
    b"filename=\"a\\\\b.bin\"\r\nContent-Length: 10\r\n\r\n0123456789",
    "smuggle": b"\x01POST / HTTP/1.1\r\nContent-Length: 3\r\nTransfer-Encoding: chunked\r\n\r\n"
    b"1\r\na\r\n0\r\n\r\n",
}


# fuzz-http-uri 种子：首字节决定输出容量，其后为请求目标。
URI_SEEDS = {
    "dots": b"\x40/a/b/../c//d/./e",
    "double": b"\x80/%252e%252e/%252e%252e/etc/passwd",
    "overlong": b"\x10/scripts/..%c0%af../winnt/system32/cmd.exe?/c+dir",
    "unicode": b"\xf0/%u002e%u002e/%uff0fadmin/%EF%BC%8E%EF%BC%8E/x",
    "backslash": b"\x20/admin\\..\\secret",
    "absolute": b"\x33http://Example.Test:8080/p/../q?x=%31",
    "bad": b"\x01/%%2%zz%u12%",
    "deep": b"\xff/%25252e%25252e%25252fdeep",
}


def main():
    uri = len(sys.argv) > 2 and sys.argv[2] == "--uri"
    out = Path(sys.argv[1])
    out.mkdir(parents=True, exist_ok=True)
    for name, data in (URI_SEEDS if uri else SEEDS).items():
        (out / name).write_bytes(data)


if __name__ == "__main__":
    main()
