import bisect
import json
import struct
import subprocess
import sys
from pathlib import Path


def volume():
    return {"packets": 0, "bytes": 0, "sessions": 0}


def latency():
    return {"count": 0, "sum_us": 0, "max_us": 0}


def empty(start):
    return {
        "version": 1, "start_unix_s": start, "duration_s": 60,
        "total": volume(), "ports": {}, "other_port": volume(),
        "l2": {"other": volume(), "keys": {}}, "l3": {}, "l4": {},
        "app": {"other": volume(), "keys": {}},
        "lengths": {}, "tcp_flags": {}, "missing_tcp_flags": 0,
        "tcp": {
            "attempts": 0, "success": 0, "packets": 0, "retransmits": 0,
            "zero_windows": 0, "delta_records": 0,
            "client_rtt": latency(), "server_rtt": latency(),
        },
        "http": {"latency": latency(), "status": {}},
        "dns": {"latency": latency(), "failures": 0},
    }


def frames(path):
    data = path.read_bytes()
    endian = {b"\xd4\xc3\xb2\xa1": "<", b"\xa1\xb2\xc3\xd4": ">"}[data[:4]]
    pos = 24
    while pos < len(data):
        _, _, length, _ = struct.unpack_from(endian + "IIII", data, pos)
        pos += 16
        yield data[pos:pos + length]
        pos += length


def ethertype(frame):
    for offset in range(12, 45, 4):
        if offset + 2 > len(frame):
            break
        value = int.from_bytes(frame[offset:offset + 2], "big")
        if value not in (0x8100, 0x88A8, 0x9100):
            return value
    return 65536


def expected(pcap, annotations):
    windows = [empty(0), empty(60)]
    metas = [json.loads(line) for line in annotations.read_text().splitlines()]
    for i, (frame, meta) in enumerate(zip(frames(pcap), metas, strict=True)):
        if meta["drop_reason"]:
            continue
        m = windows[i >= 8]
        length = len(frame)
        l3, l4 = meta["ip_version"], meta["l4_proto"]
        for mapping, key in (
            (m["ports"], i % 2),
            (m["l2"]["keys"], ethertype(frame)),
            (m["l3"], {0: 0, 4: 1, 6: 2}[l3]),
            (m["l4"], l4),
            (m["app"]["keys"], {6: 11, 17: 12}.get(l4, 0)),
        ):
            values = mapping.setdefault(str(key), volume())
            values["packets"] += 1
            values["bytes"] += length
        m["total"]["packets"] += 1
        m["total"]["bytes"] += length
        size = str(bisect.bisect_left((64, 127, 255, 511, 1023, 1518), length))
        m["lengths"][size] = m["lengths"].get(size, 0) + 1
        if l4 == 6 and meta["l4"] and len(frame) >= meta["l4"] + 20:
            flag = str(frame[meta["l4"] + 13])
            m["tcp_flags"][flag] = m["tcp_flags"].get(flag, 0) + 1
        elif l4 == 6:
            m["missing_tcp_flags"] += 1
    return windows


def main():
    binary, pcap, annotations = sys.argv[1:]
    want = expected(Path(pcap), Path(annotations))
    for mode in ("rtc", "pipeline"):
        lines = subprocess.check_output([binary, pcap, mode], text=True).splitlines()
        got = [json.loads(line) for line in lines]
        if got != want:
            raise AssertionError(
                f"{mode}:\nexpected {json.dumps(want, sort_keys=True)}"
                f"\nreceived {json.dumps(got, sort_keys=True)}"
            )
    print("Traffic stats PCAP: both modes match the offline minute oracle")


if __name__ == "__main__":
    main()
