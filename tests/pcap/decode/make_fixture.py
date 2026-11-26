"""生成 T21 分片 1 的本地合成 Ethernet PCAP 与独立的逐包期望。"""

import argparse
import ipaddress
import json
from pathlib import Path
from struct import pack


MACS = bytes.fromhex("001122334455aabbccddeeff")
IP4 = ("192.0.2.1", "198.51.100.2")
IP6 = ("2001:db8::1", "2001:db8::2")
PACKETS = []


def eth(type_or_length, data):
    return MACS + pack("!H", type_or_length) + data


def ipv4(proto, payload, frag=0, options=b""):
    return (
        pack("!BBHHHBBH", 0x45 + len(options) // 4, 0, 20 + len(options) + len(payload),
             7, frag, 64, proto, 0)
        + b"".join(ipaddress.ip_address(ip).packed for ip in IP4)
        + options + payload
    )


def ipv6(proto, payload):
    return (
        pack("!IHBB", 0x60000000, len(payload), proto, 64)
        + b"".join(ipaddress.ip_address(ip).packed for ip in IP6)
        + payload
    )


def udp(data=b"x", length=None):
    return pack("!HHHH", 1234, 53, 8 + len(data) if length is None else length, 0) + data


def row(frame, *, version=0, proto=0, ports=(0, 0), l3=0, l4=0, payload=(0, 0),
        flags=0, drop=0, vlans=(), mpls=0):
    src, dst = {0: ("", ""), 4: IP4, 6: IP6}[version]
    PACKETS.append((frame, {
        "ip_version": version, "l4_proto": proto, "src": src, "dst": dst,
        "src_port": ports[0], "dst_port": ports[1], "l2": 0, "l3": l3, "l4": l4,
        "payload_offset": payload[0], "payload_length": payload[1], "flags": flags,
        "drop_reason": drop, "vlan_id": list(vlans), "mpls_count": mpls,
    }))


def build():
    tcp = pack("!HHIIBBHHH", 1234, 80, 123, 0, 0x60, 2, 0, 0, 0) + b"\x01" * 4
    row(eth(0x0800, ipv4(6, tcp + b"ok", options=b"\x01" * 4) + b"pad"),
        version=4, proto=6, ports=(1234, 80), l3=14, l4=38, payload=(62, 2))

    ip = ipv4(17, udp())
    row(eth(0x8100, pack("!HH", 0xA007, 0x0800) + ip),
        version=4, proto=17, ports=(1234, 53), l3=18, l4=38, payload=(46, 1), vlans=(7,))
    row(eth(0x88A8, pack("!HHHH", 12, 0x8100, 34, 0x0800) + ip),
        version=4, proto=17, ports=(1234, 53), l3=22, l4=42, payload=(50, 1), vlans=(12, 34))

    mpls = b"".join(pack("!I", label << 12 | 64) for label in (100, 200, 300))
    mpls += pack("!I", 400 << 12 | 256 | 64)
    sctp = pack("!HHII", 5000, 5001, 0, 0) + b"\x08\x00\x00\x04"
    row(eth(0x8847, mpls + ipv6(132, sctp)), version=6, proto=132, ports=(5000, 5001),
        l3=30, l4=70, payload=(82, 4), mpls=4)

    ppp = pack("!BBHHH", 0x11, 0, 7, 2 + len(ip), 0x21) + ip
    row(eth(0x8864, ppp + b"pad"), version=4, proto=17, ports=(1234, 53),
        l3=22, l4=42, payload=(50, 1))
    row(eth(0x8863, pack("!BBHH", 0x11, 9, 0, 0)), payload=(20, 0))

    snap = bytes.fromhex("aaaa030000000800") + ip
    row(eth(len(snap), snap + b"pad"), version=4, proto=17, ports=(1234, 53),
        l3=22, l4=42, payload=(50, 1))
    row(eth(5, b"\x42\x42\x03xx"), payload=(17, 2))
    row(eth(0x0806, bytes(28)), payload=(14, 28))

    icmp = bytes.fromhex("0800000000010002") + b"x"
    row(eth(0x0800, ipv4(1, icmp)), version=4, proto=1,
        l3=14, l4=34, payload=(42, 1))
    icmp6 = bytes.fromhex("8000000000010002") + b"x"
    chain = bytes((43, 0, 1, 4, 0, 0, 0, 0))
    chain += bytes((60, 0, 253, 0, 0, 0, 0, 0))
    chain += bytes((51, 0, 0, 0, 0, 0, 0, 0))
    chain += bytes((58, 2)) + bytes(14)
    row(eth(0x86DD, ipv6(0, chain + icmp6)), version=6, proto=58,
        l3=14, l4=94, payload=(102, 1))
    row(eth(0x86DD, ipv6(50, bytes(12))), version=6, proto=50, l3=14, payload=(54, 12))
    row(eth(0x86DD, ipv6(59, b"")), version=6, proto=59, l3=14, payload=(54, 0))

    row(eth(0x0800, ipv4(17, bytes(8), frag=0x2000)), version=4, proto=17,
        l3=14, payload=(34, 8), flags=1)
    fragment = pack("!BBHI", 17, 0, 9, 15)
    row(eth(0x86DD, ipv6(44, fragment + bytes(8))), version=6, proto=17,
        l3=14, payload=(62, 8), flags=1)
    atomic = pack("!BBHI", 17, 0, 0, 15)
    row(eth(0x86DD, ipv6(44, atomic + udp())), version=6, proto=17, ports=(1234, 53),
        l3=14, l4=62, payload=(70, 1))

    row(eth(0x8100, b"\x00\x07"), flags=8, drop=1)
    row(eth(0x8864, ppp[:-1]), flags=8, drop=1)
    row(eth(0x0800, ip[:-1]), l3=14, flags=8, drop=1)
    row(eth(0x0800, ipv4(17, udp(length=7))), version=4, proto=17, l3=14, drop=5)
    row(eth(0x86DD, ipv6(0, bytes((59, 1)) + bytes(6))), version=6, l3=14, drop=4)


if __name__ == "__main__":
    build()
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--fuzz-corpus", type=Path)
    args = parser.parse_args()
    if args.fuzz_corpus is not None:
        args.fuzz_corpus.mkdir(parents=True, exist_ok=True)
        for i, (frame, _) in enumerate(PACKETS):
            (args.fuzz_corpus / f"part1-{i:02d}").write_bytes(b"\x00\x17\x00\x00" + frame)
        raise SystemExit(0)
    directory = Path(__file__).resolve().parent
    capture = pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    for i, (frame, _) in enumerate(PACKETS):
        capture += pack("<IIII", 1700000000, i, len(frame), len(frame)) + frame
    (directory / "part1.pcap").write_bytes(capture)
    (directory / "part1.decode.jsonl").write_text(
        "".join(json.dumps(expected, separators=(",", ":")) + "\n" for _, expected in PACKETS)
    )
