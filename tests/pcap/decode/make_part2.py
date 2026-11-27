"""生成 T21 分片 2（隧道、分片重组、重叠逃逸）的合成 PCAP 与独立的逐包期望。"""

import argparse
import ipaddress
import json
from pathlib import Path
from struct import pack

MACS = bytes.fromhex("001122334455aabbccddeeff")
OUT4 = ("192.0.2.1", "198.51.100.2")
OUT6 = ("2001:db8::1", "2001:db8::2")
IN4 = ("10.0.0.1", "10.0.0.2")
IN6 = ("fd00::1", "fd00::2")
LINES = []
FRAMES = []

GRE, ERSPAN, VXLAN, GTPU, IPIP, IP6IP, GENEVE = range(1, 8)
HELD, FRAGMENT, TUNNEL, LIMIT, TRUNCATED = 11, 10, 9, 6, 1


def eth(kind, data):
    return MACS + pack("!H", kind) + data


def ip4(addrs, proto, payload, ident=7, frag=0):
    return (pack("!BBHHHBBH", 0x45, 0, 20 + len(payload), ident, frag, 64, proto, 0)
            + b"".join(ipaddress.ip_address(a).packed for a in addrs) + payload)


def ip6(addrs, proto, payload):
    return (pack("!IHBB", 0x60000000, len(payload), proto, 64)
            + b"".join(ipaddress.ip_address(a).packed for a in addrs) + payload)


def udp(sport, dport, data):
    return pack("!HHHH", sport, dport, 8 + len(data), 0) + data


def tcp(sport, dport, data):
    return pack("!HHIIBBHHH", sport, dport, 1, 0, 0x50, 0x18, 1024, 0, 0) + data


def inner_tcp4():
    return ip4(IN4, 6, tcp(1000, 80, b"GET"))


def inner_udp4():
    return ip4(IN4, 17, udp(5353, 53, b"qqqq"))


def packet(frame, *, addrs=None, proto=0, ports=(0, 0), l3=0, l4=0, il2=0, il3=0, il4=0,
           payload=(0, 0), flags=0, drop=0, tunnel=0, depth=0):
    version = 0 if addrs is None else (6 if ":" in addrs[0] else 4)
    src, dst = addrs if addrs is not None else ("", "")
    FRAMES.append(frame)
    LINES.append({
        "ip_version": version, "l4_proto": proto, "src": src, "dst": dst,
        "src_port": ports[0], "dst_port": ports[1], "l3": l3, "l4": l4, "inner_l2": il2,
        "inner_l3": il3, "inner_l4": il4, "payload_offset": payload[0],
        "payload_length": payload[1], "flags": flags, "drop_reason": drop,
        "tunnel_type": tunnel if flags & 2 else 0, "tunnel_depth": depth,
    })


def escape(kind, ident, offset, length, ov_offset, ov_length):
    LINES.append({"escape": kind, "ident": ident, "offset": offset, "length": length,
                  "overlap_offset": ov_offset, "overlap_length": ov_length})


def tunnels():
    tcp4 = dict(addrs=IN4, proto=6, ports=(1000, 80))
    udp4 = dict(addrs=IN4, proto=17, ports=(5353, 53))
    # GRE 基本头 → IPv4/TCP。
    packet(eth(0x0800, ip4(OUT4, 47, pack("!HH", 0, 0x0800) + inner_tcp4())), **tcp4,
           l3=14, il3=38, il4=58, payload=(78, 3), flags=2, tunnel=GRE, depth=1)
    # GRE 校验和+Key+序号 → IPv6/UDP。
    gre = pack("!HHHHII", 0xB000, 0x86DD, 0, 0, 42, 9)
    packet(eth(0x0800, ip4(OUT4, 47, gre + ip6(IN6, 17, udp(5353, 53, b"qqqq")))),
           addrs=IN6, proto=17, ports=(5353, 53), l3=14, il3=50, il4=90, payload=(98, 4),
           flags=2, tunnel=GRE, depth=1)
    # GRE 透明以太网桥接。
    packet(eth(0x0800, ip4(OUT4, 47, pack("!HH", 0, 0x6558) + eth(0x0800, inner_udp4()))),
           **udp4, l3=14, il2=38, il3=52, il4=72, payload=(80, 4), flags=2, tunnel=GRE,
           depth=1)
    # GRE 承载 MPLS。
    packet(eth(0x0800, ip4(OUT4, 47, pack("!HHI", 0, 0x8847, 0x00064140) + inner_udp4())),
           **udp4, l3=14, il3=42, il4=62, payload=(70, 4), flags=2, tunnel=GRE, depth=1)
    # ERSPAN I/II/III。
    packet(eth(0x0800, ip4(OUT4, 47, pack("!HH", 0, 0x88BE) + eth(0x0800, inner_tcp4()))),
           **tcp4, l3=14, il2=38, il3=52, il4=72, payload=(92, 3), flags=2, tunnel=ERSPAN,
           depth=1)
    span2 = pack("!HHI", 0x1000, 0x88BE, 1) + pack("!HHI", 0x1005, 0x0123, 0)
    vlan = eth(0x8100, pack("!HH", 30, 0x0800) + inner_tcp4())
    packet(eth(0x0800, ip4(OUT4, 47, span2 + vlan)), **tcp4, l3=14, il2=50, il3=68, il4=88,
           payload=(108, 3), flags=2, tunnel=ERSPAN, depth=1)
    span3 = pack("!HH", 0, 0x22EB) + pack("!HHIHBB", 0x2005, 0x0077, 0, 0, 0, 1) + bytes(8)
    packet(eth(0x0800, ip4(OUT4, 47, span3 + eth(0x0800, inner_udp4()))), **udp4, l3=14,
           il2=58, il3=72, il4=92, payload=(100, 4), flags=2, tunnel=ERSPAN, depth=1)
    # VXLAN over IPv4 / IPv6。
    vx = pack("!II", 0x08000000, 5000 << 8)
    packet(eth(0x0800, ip4(OUT4, 17, udp(40000, 4789, vx + eth(0x0800, inner_tcp4())))),
           **tcp4, l3=14, l4=34, il2=50, il3=64, il4=84, payload=(104, 3), flags=2,
           tunnel=VXLAN, depth=1)
    in6 = eth(0x86DD, ip6(IN6, 17, udp(5353, 53, b"qqqq")))
    packet(eth(0x86DD, ip6(OUT6, 17, udp(40000, 4789, vx + in6))), addrs=IN6, proto=17,
           ports=(5353, 53), l3=14, l4=54, il2=70, il3=84, il4=124, payload=(132, 4), flags=2,
           tunnel=VXLAN, depth=1)
    # Geneve：带 8 字节选项的以太网载荷，及直接 IPv4 载荷。
    gen = pack("!BBHI", 2, 0, 0x6558, 77 << 8) + pack("!HBBI", 0x0102, 3, 1, 0)
    packet(eth(0x0800, ip4(OUT4, 17, udp(40001, 6081, gen + eth(0x0800, inner_tcp4())))),
           **tcp4, l3=14, l4=34, il2=58, il3=72, il4=92, payload=(112, 3), flags=2,
           tunnel=GENEVE, depth=1)
    gen = pack("!BBHI", 0, 0, 0x0800, 78 << 8)
    packet(eth(0x0800, ip4(OUT4, 17, udp(40001, 6081, gen + inner_udp4()))), **udp4, l3=14,
           l4=34, il3=50, il4=70, payload=(78, 4), flags=2, tunnel=GENEVE, depth=1)
    # GTP-U：无扩展、PDU Session 扩展头、Echo 请求不解封装。
    inner = inner_udp4()
    gtp = pack("!BBHI", 0x30, 0xFF, len(inner), 0x01020304)
    packet(eth(0x0800, ip4(OUT4, 17, udp(2152, 2152, gtp + inner))), **udp4, l3=14, l4=34,
           il3=50, il4=70, payload=(78, 4), flags=2, tunnel=GTPU, depth=1)
    inner = ip6(IN6, 6, tcp(1000, 80, b"GET"))
    ext = pack("!HBB", 0, 0, 0x85) + pack("!BBBB", 1, 0, 9, 0)
    gtp = pack("!BBHI", 0x34, 0xFF, len(ext) + len(inner), 0x0A0B0C0D) + ext
    packet(eth(0x0800, ip4(OUT4, 17, udp(2152, 2152, gtp + inner))), addrs=IN6, proto=6,
           ports=(1000, 80), l3=14, l4=34, il3=58, il4=98, payload=(118, 3), flags=2,
           tunnel=GTPU, depth=1)
    packet(eth(0x0800, ip4(OUT4, 17, udp(2152, 2152, pack("!BBHI", 0x30, 1, 0, 0)))),
           addrs=OUT4, proto=17, ports=(2152, 2152), l3=14, l4=34, payload=(42, 8))
    # IP-in-IP、IPv6-in-IPv4、IPv6-in-IPv6。
    icmp = pack("!BBHHH", 8, 0, 0, 1, 1)
    packet(eth(0x0800, ip4(OUT4, 4, ip4(IN4, 1, icmp))), addrs=IN4, proto=1, l3=14, il3=34,
           il4=54, payload=(58, 4), flags=2, tunnel=IPIP, depth=1)
    packet(eth(0x0800, ip4(OUT4, 41, ip6(IN6, 17, udp(5353, 53, b"qqqq")))), addrs=IN6,
           proto=17, ports=(5353, 53), l3=14, il3=34, il4=74, payload=(82, 4), flags=2,
           tunnel=IP6IP, depth=1)
    packet(eth(0x86DD, ip6(OUT6, 41, ip6(IN6, 6, tcp(1000, 80, b"GET")))), addrs=IN6, proto=6,
           ports=(1000, 80), l3=14, il3=54, il4=94, payload=(114, 3), flags=2, tunnel=IP6IP,
           depth=1)
    # 8 层嵌套成功，9 层超限。
    nested = inner_tcp4()
    for _ in range(7):
        nested = ip4(IN4, 4, nested)
    packet(eth(0x0800, ip4(OUT4, 4, nested)), **tcp4, l3=14, il3=174, il4=194,
           payload=(214, 3), flags=2, tunnel=IPIP, depth=8)
    packet(eth(0x0800, ip4(OUT4, 4, ip4(IN4, 4, nested))), addrs=IN4, proto=4, l3=14,
           il3=174, drop=LIMIT)
    # 畸形：GRE 保留位、VXLAN 无 I 标志按普通 UDP、GTP-U 长度越界、内层以太网截断。
    packet(eth(0x0800, ip4(OUT4, 47, pack("!HH", 0x0100, 0x0800) + inner_tcp4())), addrs=OUT4,
           proto=47, l3=14, drop=TUNNEL)
    packet(eth(0x0800, ip4(OUT4, 17, udp(40000, 4789, bytes(8)))), addrs=OUT4, proto=17,
           ports=(40000, 4789), l3=14, l4=34, payload=(42, 8))
    packet(eth(0x0800, ip4(OUT4, 17, udp(2152, 2152, pack("!BBHI", 0x30, 0xFF, 200, 1)))),
           addrs=OUT4, proto=17, ports=(2152, 2152), l3=14, l4=34, drop=TUNNEL)
    packet(eth(0x0800, ip4(OUT4, 17, udp(40000, 4789, vx + bytes(10)))), l3=14, l4=34, il2=50,
           flags=8, drop=TRUNCATED)


def frag4(addrs, data, ident, offset, more, proto=17):
    return eth(0x0800, ip4(addrs, proto, data, ident=ident,
                           frag=(0x2000 if more else 0) | offset // 8))


def fragments():
    held = dict(addrs=OUT4, proto=17, l3=14, flags=1, drop=HELD)
    # IPv4 顺序两片。
    d = udp(4000, 5000, bytes(range(24)))
    packet(frag4(OUT4, d[:16], 0x1234, 0, True), **held, payload=(34, 16))
    packet(frag4(OUT4, d[16:], 0x1234, 16, False), addrs=OUT4, proto=17, ports=(4000, 5000),
           l3=14, l4=34, payload=(42, 24))
    # IPv4 三片乱序：末片、首片、中间片。
    d = udp(4000, 5001, bytes(range(32)))
    packet(frag4(OUT4, d[32:], 0x2222, 32, False), **held, payload=(34, 8))
    packet(frag4(OUT4, d[:16], 0x2222, 0, True), **held, payload=(34, 16))
    packet(frag4(OUT4, d[16:32], 0x2222, 16, True), addrs=OUT4, proto=17, ports=(4000, 5001),
           l3=14, l4=34, payload=(42, 32))
    # IPv6 两片。
    d = udp(4000, 5002, bytes(range(24)))
    packet(eth(0x86DD, ip6(OUT6, 44, pack("!BBHI", 17, 0, 1, 0x77) + d[:16])), addrs=OUT6,
           proto=17, l3=14, flags=1, drop=HELD, payload=(62, 16))
    packet(eth(0x86DD, ip6(OUT6, 44, pack("!BBHI", 17, 0, 16, 0x77) + d[16:])), addrs=OUT6,
           proto=17, ports=(4000, 5002), l3=14, l4=62, payload=(70, 24))
    # 外层分片的 VXLAN，重组后解封装。
    vx = pack("!II", 0x08000000, 5000 << 8)
    d = udp(40000, 4789, vx + eth(0x0800, inner_tcp4()))
    packet(frag4(OUT4, d[:40], 0x3000, 0, True), **held, payload=(34, 40))
    packet(frag4(OUT4, d[40:], 0x3000, 40, False), addrs=IN4, proto=6, ports=(1000, 80),
           l3=14, l4=34, il2=50, il3=64, il4=84, payload=(104, 3), flags=2, tunnel=VXLAN,
           depth=1)
    # 重叠且内容冲突：逃逸事件，冲突片丢弃，原数据报仍可完成。
    d = udp(4000, 5003, bytes(16))
    packet(frag4(OUT4, d[:16], 0x3333, 0, True), **held, payload=(34, 16))
    packet(frag4(OUT4, b"\xff" * 16, 0x3333, 8, True), addrs=OUT4, proto=17, l3=14, flags=1,
           drop=FRAGMENT, payload=(34, 16))
    escape(2, 0x3333, 8, 16, 8, 8)
    packet(frag4(OUT4, d[16:], 0x3333, 16, False), addrs=OUT4, proto=17, ports=(4000, 5003),
           l3=14, l4=34, payload=(42, 16))
    # 内容一致的重复片。
    d = udp(4000, 5004, bytes(16))
    packet(frag4(OUT4, d[:16], 0x4444, 0, True), **held, payload=(34, 16))
    packet(frag4(OUT4, d[:16], 0x4444, 0, True), addrs=OUT4, proto=17, l3=14, flags=1,
           drop=FRAGMENT, payload=(34, 16))
    escape(1, 0x4444, 0, 16, 0, 16)
    # 末片长度与已收片矛盾。
    packet(frag4(OUT4, bytes(16), 0x5555, 16, True), **held, payload=(34, 16))
    packet(frag4(OUT4, bytes(8), 0x5555, 8, False), addrs=OUT4, proto=17, l3=14, flags=1,
           drop=FRAGMENT, payload=(34, 8))
    escape(3, 0x5555, 8, 8, 16, 0)
    # 新片跨两个已收片：前段一致、后段冲突，须报冲突。
    packet(frag4(OUT4, bytes(8), 0x6666, 0, True), **held, payload=(34, 8))
    packet(frag4(OUT4, bytes(8), 0x6666, 8, True), **held, payload=(34, 8))
    packet(frag4(OUT4, bytes(8) + b"\xee" * 8, 0x6666, 0, True), addrs=OUT4, proto=17, l3=14,
           flags=1, drop=FRAGMENT, payload=(34, 16))
    escape(2, 0x6666, 0, 16, 8, 8)
    # 两条 VNI 相同、外层地址不同的隧道内同 ID 内层分片，不得合并。
    vx = pack("!II", 0x08000000, 5000 << 8)
    d = udp(4000, 5005, bytes(16))
    for outer, piece, offset, more in ((OUT4, d[:16], 0, True), (("192.0.2.9", OUT4[1]), d[16:], 16, False)):
        inner = eth(0x0800, ip4(IN4, 17, piece, ident=0x7777, frag=(0x2000 if more else 0) | offset // 8))
        packet(eth(0x0800, ip4(outer, 17, udp(40000, 4789, vx + inner))), addrs=IN4, proto=17,
               l3=14, l4=34, il2=50, il3=64, payload=(84, len(piece)), flags=3, drop=HELD,
               tunnel=VXLAN, depth=1)


if __name__ == "__main__":
    tunnels()
    fragments()
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--fuzz-corpus", type=Path)
    parser.add_argument("--reasm-corpus", type=Path)
    args = parser.parse_args()
    if args.fuzz_corpus is not None:
        args.fuzz_corpus.mkdir(parents=True, exist_ok=True)
        for i, frame in enumerate(FRAMES):
            (args.fuzz_corpus / f"part2-{i:02d}").write_bytes(b"\x00\x17\x00\x00" + frame)
    if args.reasm_corpus is not None:
        # 重组 harness 输入：连续分片序列，每帧前缀 [2B 长度][1B 拆段点]。
        args.reasm_corpus.mkdir(parents=True, exist_ok=True)
        for start in range(23, len(FRAMES)):
            seq = b"".join(pack("!HB", len(f), 30) + f for f in FRAMES[start:start + 3])
            (args.reasm_corpus / f"reasm-{start:02d}").write_bytes(seq)
    if args.fuzz_corpus is not None or args.reasm_corpus is not None:
        raise SystemExit(0)
    directory = Path(__file__).resolve().parent
    capture = pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    for i, frame in enumerate(FRAMES):
        capture += pack("<IIII", 1700000000, i, len(frame), len(frame)) + frame
    (directory / "part2.pcap").write_bytes(capture)
    (directory / "part2.decode.jsonl").write_text(
        "".join(json.dumps(line, separators=(",", ":")) + "\n" for line in LINES))
