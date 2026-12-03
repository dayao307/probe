#!/usr/bin/env python3
"""逐字段核对 HTTP/2 样本，并交叉验证两种调度。"""

import json
import subprocess
import sys
from pathlib import Path


def rows(lines):
    return [json.loads(line) for line in lines.splitlines()]


binary, root = Path(sys.argv[1]).resolve(), Path(sys.argv[2])
subdir = Path("protocols/http-2")
samples = sorted((root / subdir).glob("*.pcap"))
records = fields = 0
for pcap in samples:
    expected = rows((root / "expected" / subdir / f"{pcap.stem}.http2.jsonl").read_text())
    for mode in ("rtc", "pipeline"):
        actual = rows(subprocess.check_output([binary, pcap, mode], text=True))
        if actual != expected:
            raise SystemExit(f"{pcap} ({mode}):\nExpected {expected}\nActual {actual}")
    records += len(expected)
    fields += sum(map(len, expected))
if not samples or not fields:
    raise SystemExit("HTTP/2 regression has no samples or expected fields")
print(f"HTTP/2 PCAP RTC/pipeline3: {len(samples)} samples, {records} records, "
      f"{fields}/{fields} fields (100%)")
