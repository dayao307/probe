#!/usr/bin/env python3
"""生成 T26 策略存储回归样本（确定性，无第三方依赖）。

Generate the deterministic T26 regression fixture: interleaved flows covering alert
pre/post trigger, IOC, specified session, first-N and a non-IP frame.
"""
import struct
import sys
from pathlib import Path

BASE_SEC = 1700000000


def ipv4_sum(header: bytes) -> int:
    total = 0
    for i in range(0, len(header), 2):
        total += (header[i] << 8) | header[i + 1]
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def eth(ethertype: int) -> bytes:
    return bytes.fromhex("020000000002") + bytes.fromhex("020000000001") + struct.pack("!H", ethertype)


def l4(proto: int, sport: int, dport: int, payload: bytes) -> bytes:
    if proto == 6:
        return struct.pack("!HHIIBBHHH", sport, dport, 1, 0, 0x50, 0x18, 65535, 0, 0) + payload
    return struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload


def ipv4(src: str, dst: str, proto: int, body: bytes) -> bytes:
    header = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(body), 0, 0x4000, 64, proto, 0,
                         bytes(map(int, src.split("."))), bytes(map(int, dst.split("."))))
    header = header[:10] + struct.pack("!H", ipv4_sum(header)) + header[12:]
    return eth(0x0800) + header + body


def ipv6(src: bytes, dst: bytes, proto: int, body: bytes) -> bytes:
    header = struct.pack("!IHBB16s16s", 0x60000000, len(body), proto, 64, src, dst)
    return eth(0x86DD) + header + body


def payload(tag: str, size: int) -> bytes:
    raw = tag.encode()
    return raw + b"." * max(0, size - len(raw))


def build() -> list[bytes]:
    v6a = bytes.fromhex("20010db8000000000000000000000001")
    v6b = bytes.fromhex("20010db8000000000000000000000002")
    flows = {
        # A：告警流（第 10 包含 ATTACK）/ alert flow, packet 10 carries ATTACK
        "A": [ipv4("10.0.0.1", "192.0.2.10", 6, l4(6, 40000, 80,
                                                     payload("ATTACK" if i == 10 else f"A{i:02d}",
                                                             900 if i == 11 else 40)))
              for i in range(1, 13)],
        # B：指定会话（DNS 到 198.51.100.0/24）/ specified session
        "B": [ipv4("10.0.0.2", "198.51.100.7", 17, l4(17, 5353, 53, payload(f"B{i:02d}", 30)))
              for i in range(1, 6)],
        # C：IOC 命中（第 4 包含 IOC）/ IOC hit at packet 4
        "C": [ipv4("10.0.0.3", "203.0.113.66", 6, l4(6, 41000, 443,
                                                       payload("IOC" if i == 4 else f"C{i:02d}", 50)))
              for i in range(1, 7)],
        # D：普通流，只存前 N 包 / benign flow, first N only
        "D": [ipv4("10.0.0.4", "192.0.2.20", 6, l4(6, 42000, 22, payload(f"D{i:02d}", 60)))
              for i in range(1, 9)],
        # E：IPv6 告警流（第 5 包）/ IPv6 alert at packet 5
        "E": [ipv6(v6a, v6b, 6, l4(6, 43000, 8080, payload("ATTACK" if i == 5 else f"E{i:02d}", 44)))
              for i in range(1, 6)],
    }
    order = []
    cursors = {name: 0 for name in flows}
    while any(cursors[name] < len(packets) for name, packets in flows.items()):
        for name, packets in flows.items():
            if cursors[name] < len(packets):
                order.append(packets[cursors[name]])
                cursors[name] += 1
        if len(order) == 7:
            arp = eth(0x0806) + bytes(28)
            order.append(arp)
    return order


def write_pcap(path: Path, frames: list[bytes]) -> None:
    with path.open("wb") as stream:
        stream.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for index, frame in enumerate(frames):
            usec = index * 1000
            stream.write(struct.pack("<IIII", BASE_SEC + usec // 1000000, usec % 1000000,
                                     len(frame), len(frame)))
            stream.write(frame)


POLICY = """# T26 回归策略 / regression policy
first_n=3
pre_packets=4
snaplen=256
session=198.51.100.0/24,53,17
"""


def main() -> int:
    if len(sys.argv) != 2:
        print("用法: make_fixture.py <输出目录>", file=sys.stderr)
        return 2
    out = Path(sys.argv[1])
    out.mkdir(parents=True, exist_ok=True)
    write_pcap(out / "part1.pcap", build())
    (out / "part1.policy").write_text(POLICY, encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
