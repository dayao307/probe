#!/usr/bin/env python3
"""逐字段检查 SMB 全部样本在 RTC 和三级 pipeline 下的话单。"""
import json
import subprocess
import sys
from pathlib import Path

replay, pcaps, golden = map(Path, sys.argv[1:])
samples = records = fields = 0
captures = sorted((pcaps / "smb-cifs").glob("*.pcap"))
if not captures:
    raise SystemExit("缺少 SMB PCAP 样本")
for capture in captures:
    baseline = golden / "smb-cifs" / f"{capture.stem}.smb.jsonl"
    expected = [json.loads(row) for row in baseline.read_text().splitlines()]
    for mode in ("rtc", "pipeline"):
        output = subprocess.run([replay, capture, mode], check=True, text=True,
                                stdout=subprocess.PIPE, timeout=120)
        actual = [json.loads(row) for row in output.stdout.splitlines()]
        if actual != expected:
            raise SystemExit(f"{capture} ({mode}):\n期望 {expected}\n实际 {actual}")
    samples += 1
    records += len(expected)
    fields += sum(map(len, expected))
print(f"SMB PCAP RTC/pipeline3: {samples} samples, {records} records, "
      f"{fields}/{fields} fields (100%)")
