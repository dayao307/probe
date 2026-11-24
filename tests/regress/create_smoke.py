#!/usr/bin/env python3
"""生成框架自测用的最小双向 TCP PCAP。"""

import socket
import struct
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUTPUT = ROOT / "pcap" / "smoke" / "one-flow.pcap"


def tcp_frame(source, destination, source_port, destination_port, sequence):
    source_ip = socket.inet_aton(source)
    destination_ip = socket.inet_aton(destination)
    tcp_header = struct.pack(
        "!HHIIHHHH",
        source_port,
        destination_port,
        sequence,
        0,
        5 << 12 | 0x02,
        4096,
        0,
        0,
    )
    ip_header = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        40,
        sequence,
        0x4000,
        64,
        6,
        0,
        source_ip,
        destination_ip,
    )
    ethernet = bytes.fromhex("0200000000020200000000010800")
    return ethernet + ip_header + tcp_header


def main():
    OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    records = [
        tcp_frame("192.0.2.10", "198.51.100.20", 12345, 80, 1),
        tcp_frame("198.51.100.20", "192.0.2.10", 80, 12345, 2),
    ]
    with OUTPUT.open("wb") as capture:
        capture.write(struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for timestamp, record in enumerate(records, start=1):
            capture.write(struct.pack("<IIII", timestamp, 0, len(record), len(record)))
            capture.write(record)


if __name__ == "__main__":
    main()
