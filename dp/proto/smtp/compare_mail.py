#!/usr/bin/env python3
"""邮件 PCAP 回归：RTC 与三级 pipeline 输出逐字段对比同一份期望 JSONL。"""

import json
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

binary, sample_root, baseline_root = map(Path, sys.argv[1:])


def check_one(item):
    proto, sample, baseline = item
    expected = [json.loads(line) for line in baseline.read_text().splitlines()]
    for mode in ("rtc", "pipeline"):
        run = subprocess.run([binary, sample, mode], check=True, text=True,
                             stdout=subprocess.PIPE)
        actual = [json.loads(line) for line in run.stdout.splitlines()]
        if actual != expected:
            raise SystemExit(f"{proto}/{sample.name} ({mode}):\nexpected: {expected}\n"
                             f"actual:   {actual}")
    return len(expected), sum(len(record) for record in expected)


tasks = []
for proto in ("smtp", "pop3", "imap"):
    pcaps = sorted((sample_root / proto).glob("*.pcap"))
    assert pcaps, f"缺少 {proto} PCAP 样本"
    for sample in pcaps:
        tasks.append((proto, sample, baseline_root / proto / (sample.stem + ".mail.jsonl")))

with ThreadPoolExecutor(max_workers=4) as pool:
    results = list(pool.map(check_one, tasks))
samples = len(tasks)
records = sum(r for r, _ in results)
fields = sum(f for _, f in results)
print(f"MAIL PCAP RTC/pipeline3: {samples} samples, {records} records, "
      f"{fields}/{fields} fields (100%)")
