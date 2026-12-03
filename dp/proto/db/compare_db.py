#!/usr/bin/env python3
"""逐字段核对数据库样本的 RTC 与三级 pipeline 输出。"""

import json
import subprocess
import sys
from pathlib import Path

replay, root = map(Path, sys.argv[1:])
for proto in ("mysql", "pgsql", "tds", "tns", "redis", "mongodb"):
    samples = records = fields = 0
    for capture in sorted((root / "protocols" / proto).glob("*.pcap")):
        baseline = root / "expected" / "protocols" / proto / f"{capture.stem}.db.jsonl"
        expected = [json.loads(row) for row in baseline.read_text().splitlines()]
        for mode in ("rtc", "pipeline"):
            output = subprocess.run([replay, capture, mode, proto], check=True, text=True,
                                    stdout=subprocess.PIPE, timeout=30)
            actual = [json.loads(row) for row in output.stdout.splitlines()]
            if actual != expected:
                raise SystemExit(f"{capture} ({mode}):\n期望 {expected}\n实际 {actual}")
        samples += 1
        records += len(expected)
        fields += sum(map(len, expected))
    if not samples or not fields:
        raise SystemExit(f"{proto}: 缺少样本或期望字段")
    print(f"{proto} PCAP RTC/pipeline3: {samples} samples, {records} records, "
          f"{fields}/{fields} fields (100%)")
