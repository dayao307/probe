#!/usr/bin/env python3
"""用同一组期望逐字段校验 RTC 和三级 pipeline。"""

import json
import subprocess
import sys
from pathlib import Path

binary, sample_dir, baseline_dir = map(Path, sys.argv[1:])
samples = sorted(sample_dir.glob("*.pcap"))
assert samples, "No DNS PCAP samples"
records = fields = 0
for sample in samples:
    baseline = baseline_dir / (sample.stem + ".dns.jsonl")
    expected = [json.loads(line) for line in baseline.read_text().splitlines()]
    for mode in ("rtc", "pipeline"):
        run = subprocess.run([binary, sample, mode], check=True, text=True, stdout=subprocess.PIPE)
        actual = [json.loads(line) for line in run.stdout.splitlines()]
        if actual != expected:
            raise SystemExit(f"{sample.name} ({mode}):\nexpected: {expected}\nactual: {actual}")
    records += len(expected)
    fields += sum(len(record) for record in expected)
print(f"DNS PCAP RTC/pipeline3: {len(samples)} samples, {records} transactions, {fields}/{fields} fields (100%)")
