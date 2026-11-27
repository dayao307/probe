"""逐字段比较第 1 部分五策略与第 2 部分缺口/内存/深度回归结果。"""

import json
import subprocess
import sys
from pathlib import Path
from tempfile import TemporaryDirectory


def check_rows(label, expected, actual):
    if len(actual) != len(expected):
        raise SystemExit(f"{label}: expected {len(expected)} records, got {len(actual)}")
    for i, (exp, row) in enumerate(zip(expected, actual), 1):
        if exp != row:
            raise SystemExit(f"{label} record {i}: expected {exp}, got {row}")
    print(f"{label}: {len(actual)} records, all JSON fields match")


def main():
    binary, fixtures = sys.argv[1:]
    root = Path(fixtures)
    baseline = json.loads((root / "part1.expected.json").read_text())
    for policy, reference in baseline.items():
        output = subprocess.check_output([binary, root / "part1.pcap", policy], text=True)
        actual = [json.loads(line) for line in output.splitlines()]
        check_rows(policy, reference, actual)

    part2_ref = json.loads((root / "part2.expected.json").read_text())
    part2_out = subprocess.check_output([binary, root / "part2.pcap", "first", "part2"], text=True)
    part2_actual = [json.loads(line) for line in part2_out.splitlines()]
    check_rows("part2", part2_ref, part2_actual)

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
