"""逐字段比较全部五种重叠策略的重组结果。"""

import json
import subprocess
import sys
from pathlib import Path
from tempfile import TemporaryDirectory


def main():
    binary, fixtures = sys.argv[1:]
    root = Path(fixtures)
    baseline = json.loads((root / "part1.expected.json").read_text())
    for policy, reference in baseline.items():
        output = subprocess.check_output([binary, root / "part1.pcap", policy], text=True)
        actual = [json.loads(line) for line in output.splitlines()]
        if len(actual) != len(reference):
            raise SystemExit(f"{policy}: expected {len(reference)} records, got {len(actual)}")
        for i, (expected, row) in enumerate(zip(reference, actual), 1):
            if expected != row:
                raise SystemExit(f"{policy} record {i}: expected {expected}, got {row}")
        print(f"{policy}: {len(actual)} records, all JSON fields match")

    with TemporaryDirectory() as directory:
        capture = Path(directory) / "empty.pcap"
        header = (root / "part1.pcap").read_bytes()[:24]
        capture.write_bytes(header)
        empty = subprocess.check_output([binary, capture, "first"], text=True)
        summary = json.loads(empty)
        if summary.keys() != baseline["first"][-1].keys() or any(summary.values()):
            raise SystemExit(f"Empty capture: expected all-zero summary, got {summary}")
        capture.write_bytes(header + b"\x00")
        result = subprocess.run([binary, capture, "first"], capture_output=True)
        if result.returncode != 1 or result.stdout:
            raise SystemExit("Truncated capture: expected failure without JSON output")
        print("Empty and truncated capture checks passed")


if __name__ == "__main__":
    main()
