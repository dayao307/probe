"""在 RTC/pipeline3 中逐字段比较同一固定 PCAP 回放输出。"""

import json
from pathlib import Path
import subprocess
import sys
import tempfile


def read_records(path):
    return [json.loads(line) for line in Path(path).read_text(encoding="utf-8").splitlines()]


def main(binary, pcap, expected_path):
    expected = read_records(expected_path)
    with tempfile.TemporaryDirectory() as directory:
        for mode in ("rtc", "pipeline3"):
            file = Path(directory, f"{mode}.jsonl")
            subprocess.run([binary, pcap, mode, file], check=True)
            actual = read_records(file)
            if actual != expected:
                raise SystemExit(f"{mode}: expected {expected!r}, got {actual!r}")
    print(f"output PCAP: {len(expected)} records matched in RTC and pipeline3")


if __name__ == "__main__":
    main(*sys.argv[1:])
