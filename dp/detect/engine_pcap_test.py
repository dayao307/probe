#!/usr/bin/env python3
"""逐字段比对检测命中及归属于当前缓冲区的偏移。"""

import json
import subprocess
import sys
from pathlib import Path

binary, capture, baseline = map(Path, sys.argv[1:])
expected = [json.loads(line) for line in baseline.read_text().splitlines()]
for mode in ("rtc", "pipeline"):
    output = subprocess.check_output([binary, capture, mode], text=True)
    actual = [json.loads(line) for line in output.splitlines()]
    if actual != expected:
        raise SystemExit(f"{capture} ({mode}):\nExpected {expected}\nActual {actual}")
print(f"Detection PCAP RTC/pipeline3: {len(expected)} matches, exact JSONL comparison")
