"""逐包逐字段比对 T21 的 PCAP 回归输出。"""

import json
import subprocess
import sys
from pathlib import Path


def main():
    binary, *options, capture, baseline = sys.argv[1:]
    reference = [json.loads(line) for line in Path(baseline).read_text().splitlines()]
    output = subprocess.check_output([binary, *options, capture], text=True)
    packets = [json.loads(line) for line in output.splitlines()]
    if len(reference) != len(packets):
        raise SystemExit(f"Packet count mismatch: {len(packets)} != {len(reference)}")
    for i, (expected, actual) in enumerate(zip(reference, packets), 1):
        if expected != actual:
            raise SystemExit(f"Packet {i} mismatch:\nExpected: {expected}\nActual:   {actual}")
    print(f"Decode PCAP: {len(packets)} packets, all JSON fields match")


if __name__ == "__main__":
    main()
