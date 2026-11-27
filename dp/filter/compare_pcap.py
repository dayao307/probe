#!/usr/bin/env python3
"""比对 probe-filter-pcap 的 JSONL 输出与期望基线。"""

import json
import subprocess
import sys
from pathlib import Path


def load_jsonl(text: str) -> list[dict]:
    return [json.loads(line) for line in text.splitlines() if line.strip()]


def main() -> int:
    if len(sys.argv) != 5:
        print(f"usage: {sys.argv[0]} <binary> <pcap> <rules> <expected.jsonl>", file=sys.stderr)
        return 2
    binary, pcap_path, rules_path, expected_path = sys.argv[1:5]
    proc = subprocess.run(
        [binary, pcap_path, rules_path],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        print(f"filter-pcap exited {proc.returncode}:\n{proc.stderr}", file=sys.stderr)
        return 1

    actual = load_jsonl(proc.stdout)
    expected = load_jsonl(Path(expected_path).read_text(encoding="utf-8"))
    if actual != expected:
        print(
            f"filter PCAP mismatch: got {len(actual)} records, expected {len(expected)}",
            file=sys.stderr,
        )
        for idx, (a, e) in enumerate(zip(actual, expected), start=1):
            if a != e:
                print(f"  record {idx}:\n    actual:   {a}\n    expected: {e}", file=sys.stderr)
                break
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
