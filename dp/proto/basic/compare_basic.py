#!/usr/bin/env python3
"""逐字段比对两种调度模式的 DHCP 和基础协议话单。"""

import json
import subprocess
import sys
from pathlib import Path

binary, root = map(Path, sys.argv[1:])
for proto in ("dhcp", "arp", "icmp", "ntp", "snmp"):
    samples = records = fields = 0
    for capture in sorted((root / "protocols" / proto).glob("*.pcap")):
        baseline = root / "expected" / "protocols" / proto / f"{capture.stem}.basic.jsonl"
        expected = [json.loads(line) for line in baseline.read_text().splitlines()]
        for mode in ("rtc", "pipeline"):
            result = subprocess.check_output([binary, capture, mode], text=True)
            actual = [json.loads(line) for line in result.splitlines()]
            if actual != expected:
                raise SystemExit(f"{capture} ({mode}):\nExpected {expected}\nActual {actual}")
        samples += 1
        records += len(expected)
        fields += sum(map(len, expected))
    if not samples or not fields:
        raise SystemExit(f"{proto}: no samples or expected fields")
    print(f"{proto} PCAP RTC/pipeline3: {samples} samples, {records} records, "
          f"{fields}/{fields} fields (100%)")
