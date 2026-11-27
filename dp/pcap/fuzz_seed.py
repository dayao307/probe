#!/usr/bin/env python3
"""生成 fuzz-pcap-store 初始语料。 / Seed corpus for fuzz-pcap-store."""
import struct
import sys
from pathlib import Path


def main() -> int:
    out = Path(sys.argv[1])
    out.mkdir(parents=True, exist_ok=True)
    (out / "policy").write_bytes(b"\x00first_n=8\npre_packets=16\nsession=10.0.0.0/8,80,6\n"
                                 b"session=2001:db8::/32\nenable=alert,ioc\n")
    shb = struct.pack("<IIIHHq", 0x0A0D0D0A, 28, 0x1A2B3C4D, 1, 0, -1) + struct.pack("<I", 28)
    idb = struct.pack("<IIHHI", 1, 20, 1, 0, 65535) + struct.pack("<I", 20)
    epb = struct.pack("<IIIIIII", 6, 36, 0, 0, 1, 4, 4) + b"abcd" + struct.pack("<I", 36)
    (out / "pcapng").write_bytes(b"\x01" + shb + idb + epb)
    (out / "epb").write_bytes(b"\x02" + bytes(range(64)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
