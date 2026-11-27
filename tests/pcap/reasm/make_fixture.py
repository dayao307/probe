"""生成 T23 的合成 TCP PCAP、独立期望及 libFuzzer 种子。"""

import argparse
import json
from pathlib import Path
from struct import pack


SYN, ACK, FIN, RST = 2, 16, 1, 4
POLICIES = ("first", "last", "bsd", "linux", "windows")
SCENARIOS = (
    ((0, 99, SYN, b""), (0, 100, ACK, b"AB"), (0, 104, ACK, b"EF"),
     (0, 104, ACK, b"EF"), (0, 102, ACK, b"CD"), (0, 100, ACK, b"AB"),
     (1, 499, SYN | ACK, b""), (1, 500, ACK, b"xy"), (0, 106, FIN | ACK, b""),
     (1, 502, RST, b"")),
    ((0, 99, SYN, b""), (0, 103, ACK, b"XYZ"), (0, 102, ACK, b"cd"), (0, 100, ACK, b"ab")),
    ((0, 99, SYN, b""), (0, 102, ACK, b"XYZ"), (0, 102, ACK, b"cdef"), (0, 100, ACK, b"ab")),
    ((0, 0xFFFFFFFD, SYN, b""), (0, 0, ACK, b"CD"), (0, 0xFFFFFFFE, ACK, b"AB")),
    ((0, 999, ACK, b"ok"), (0, 1001, ACK, b"!")),
)

# 第 2 部分场景：(秒偏移, flow_idx, dir, seq, flags, payload)
# 配置：flow_max_bytes=12, global_max_bytes=24, gap_timeout=2s, inspect_depth=16
PART2_PACKETS = (
    # Flow 1：缺口超时（t=1s 到 t=4s 超过 2s），跳过 3 字节缺口 [102, 105) 并继续交付
    (1, 1, 0, 99, SYN, b""),
    (1, 1, 0, 100, ACK, b"AB"),
    (1, 1, 0, 105, ACK, b"FGHI"),
    (4, 1, 0, 109, ACK, b"JK"),
    # Flow 2：单会话内存上限（12 B），乱序缓存 10 B 后再加 4 B 触发降级为逐包检测
    (4, 2, 0, 199, SYN, b""),
    (4, 2, 0, 202, ACK, b"0123456789"),
    (4, 2, 0, 212, ACK, b"ABCD"),
    (4, 2, 1, 300, ACK, b"rv"),
    # Flow 3：检测深度（16 B），前 10 B + 10 B 只交付前 16 B 并释放状态，后续包跳过
    (5, 3, 0, 399, SYN, b""),
    (5, 3, 0, 400, ACK, b"0123456789"),
    (5, 3, 0, 410, ACK, b"abcdefghij"),
    (5, 3, 0, 420, ACK, b"TAIL"),
    # Flow 4：正常乱序补齐，验证未受其他流降级影响
    (5, 4, 0, 499, SYN, b""),
    (5, 4, 0, 502, ACK, b"CD"),
    (5, 4, 0, 500, ACK, b"AB"),
)


def frame(proto, direction, body):
    macs = (bytes.fromhex("001122334455"), bytes.fromhex("aabbccddeeff"))
    ips = (bytes((192, 0, 2, 1)), bytes((198, 51, 100, 2)))
    return (
        macs[1 - direction] + macs[direction] + b"\x08\x00"
        + pack("!BBHHHBBH", 0x45, 0, len(body) + 20, 7, 0, 64, proto, 0)
        + ips[direction] + ips[1 - direction] + body
    )


def packets():
    for flow, scenario in enumerate(SCENARIOS, 1):
        ports = (10000 + flow, 443)
        for direction, seq, flags, data in scenario:
            body = pack("!HHIIBBHHH", ports[direction], ports[1 - direction], seq,
                        0, 0x50, flags, 8192, 0, 0) + data
            yield frame(6, direction, body)
    yield frame(17, 0, pack("!HHHH", 4444, 53, 9, 0) + b"x")


def part2_packets():
    for sec, flow, direction, seq, flags, data in PART2_PACKETS:
        ports = (20000 + flow, 443)
        body = pack("!HHIIBBHHH", ports[direction], ports[1 - direction], seq,
                    0, 0x50, flags, 8192, 0, 0) + data
        yield sec, frame(6, direction, body)


def stream(flow, direction, data, retransmits=0, out_of_order=0, alerts=0):
    return dict(flow=flow, dir=direction, length=len(data), hex=data.hex(),
                retransmits=retransmits, out_of_order=out_of_order, alerts=alerts)


def part2_stream(flow, direction, data, pkt_data=b"", retransmits=0, out_of_order=0, alerts=0,
                 gaps=0, gap_bytes=0):
    return dict(flow=flow, dir=direction, length=len(data), hex=data.hex(),
                pkt_length=len(pkt_data), pkt_hex=pkt_data.hex(),
                retransmits=retransmits, out_of_order=out_of_order, alerts=alerts,
                gaps=gaps, gap_bytes=gap_bytes)


def expected(policy):
    earlier = b"abcXYZ" if policy in ("first", "windows") else b"abcdYZ"
    equal = b"abcdef" if policy in ("last", "linux") else b"abXYZf"
    return [
        stream(1, 0, b"ABCDEF", 2, 2), stream(1, 1, b"xy"),
        stream(2, 0, earlier, 0, 2, 1), stream(2, 1, b""),
        stream(3, 0, equal, 0, 2, 1), stream(3, 1, b""),
        stream(4, 0, b"ABCD", 0, 1), stream(4, 1, b""),
        stream(5, 0, b"ok!"), stream(5, 1, b""),
        dict(packets=24, flows=5, fin=1, rst=1, invalid=0, segments=23, in_order_fast=8,
             ooo_queued=7, retransmit=2, overlap=3, overlap_inconsistent=2,
             seg_pool_exhausted=0, state_pool_exhausted=0, direction_limit=0, ref_limit=0,
             delivered_bytes=27),
    ]


def expected_part2():
    return [
        part2_stream(1, 0, b"ABFGHIJK", out_of_order=2, gaps=1, gap_bytes=3),
        part2_stream(1, 1, b""),
        part2_stream(2, 0, b"", pkt_data=b"ABCD", out_of_order=2),
        part2_stream(2, 1, b"", pkt_data=b"rv"),
        part2_stream(3, 0, b"0123456789abcdef"),
        part2_stream(3, 1, b""),
        part2_stream(4, 0, b"ABCD", out_of_order=1),
        part2_stream(4, 1, b""),
        dict(packets=15, flows=4, fin=0, rst=0, invalid=0, segments=15, in_order_fast=4,
             ooo_queued=4, retransmit=0, overlap=0, overlap_inconsistent=0,
             seg_pool_exhausted=0, state_pool_exhausted=0, direction_limit=0, ref_limit=0,
             delivered_bytes=34, flow_mem_limit=1, global_mem_limit=0, degraded_flows=1,
             bypass_packets=2, gaps=1, gap_bytes=3, depth_reached=1, depth_skipped=1),
    ]


def write_corpus(root):
    root.mkdir(parents=True, exist_ok=True)
    for p in range(len(POLICIES)):
        for i, scenario in enumerate(SCENARIOS):
            seed = bytes((p, 0x00, 0x00))
            for direction, seq, flags, payload in scenario:
                seed += pack("!BIBB", direction, seq, flags, len(payload)) + payload
            (root / f"part1-{p}-{i}").write_bytes(seed)
    # 第 2 部分种子：覆盖缺口超时、窗口跳过、内存上限与检测深度
    for cfg in (0x01, 0x03, 0x07, 0x0f, 0x1f):
        seed = bytes((0, cfg, 0x04))
        for _, _, direction, seq, flags, payload in PART2_PACKETS[:4]:
            seed += pack("!BIBB", direction | 0x80, seq, flags, len(payload)) + payload
        (root / f"part2-cfg-{cfg:02x}").write_bytes(seed)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--fuzz-corpus", type=Path)
    args = parser.parse_args()
    if args.fuzz_corpus is not None:
        write_corpus(args.fuzz_corpus)
        return
    root = Path(__file__).resolve().parent
    capture = pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    for i, packet in enumerate(packets()):
        capture += pack("<IIII", 1700000000, i, len(packet), len(packet)) + packet
    (root / "part1.pcap").write_bytes(capture)
    (root / "part1.expected.json").write_text(
        "{\n" + ",\n".join(f'  "{p}": [\n    ' +
                            ",\n    ".join(json.dumps(row) for row in expected(p)) + "\n  ]"
                            for p in POLICIES) + "\n}\n"
    )
    capture2 = pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    for i, (sec, packet) in enumerate(part2_packets()):
        capture2 += pack("<IIII", 1700000000 + sec, i, len(packet), len(packet)) + packet
    (root / "part2.pcap").write_bytes(capture2)
    (root / "part2.expected.json").write_text(
        "[\n  " + ",\n  ".join(json.dumps(row) for row in expected_part2()) + "\n]\n"
    )


if __name__ == "__main__":
    main()
