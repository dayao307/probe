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
    header = struct.pack("<8sIIIH2xQQ24x", b"PRBPIDX1", 1, 80, 7, 2, 40, 0)
    row = struct.pack("<QQQII16s16sHHBBBBHHI", 1, 2, 48, 36, 4,
                      b"\x0a\x00\x00\x01", b"\x0a\x00\x00\x02", 123, 443, 4, 6, 0, 2, 0, 0, 4)
    (out / "idx-head").write_bytes(b"\x03" + header)
    (out / "idx-row").write_bytes(b"\x03" + row)
    (out / "idx-name").write_bytes(b"\x03probe-2-00000000000000000040-000007.pcapng")
    return 0


if __name__ == "__main__":
    sys.exit(main())
