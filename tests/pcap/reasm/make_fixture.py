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


def stream(flow, direction, data, retransmits=0, out_of_order=0, alerts=0):
    return dict(flow=flow, dir=direction, length=len(data), hex=data.hex(),
                retransmits=retransmits, out_of_order=out_of_order, alerts=alerts)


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


def write_corpus(root):
    root.mkdir(parents=True, exist_ok=True)
    for p in range(len(POLICIES)):
        for i, scenario in enumerate(SCENARIOS):
            seed = bytes((p,))
            for direction, seq, flags, payload in scenario:
                seed += pack("!BIBB", direction, seq, flags, len(payload)) + payload
            (root / f"part1-{p}-{i}").write_bytes(seed)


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


if __name__ == "__main__":
    main()
