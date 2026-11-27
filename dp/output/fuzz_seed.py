"""生成会深入类型转换的 T11 事件语料。"""

from pathlib import Path
import struct
import sys


def event(kind, *fields):
    body = b"".join(struct.pack("<HH", field, len(value)) + value for field, value in fields)
    return struct.pack("<IHHIHHQQ", 0x50524245, 1, kind, 32 + len(body), 0, 0, 0, 1) + body


directory = Path(sys.argv[1])
directory.mkdir(parents=True, exist_ok=True)
(directory / "session").write_bytes(event(1, (0x100, b"device"), (0x113, bytes([192, 0, 2, 1]))))
(directory / "dns").write_bytes(event(2, (0x105, b"dns"), (0x156, b"\x02\x00rd")))
(directory / "alert").write_bytes(event(3, (0x1EB, b"\x02"), (0x1F4, b"\x01\x02\x03")))
(directory / "response").write_bytes(
    b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n")
