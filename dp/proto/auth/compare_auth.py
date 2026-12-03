#!/usr/bin/env python3
"""逐字段核对认证样本在 RTC 与三级流水线中的输出。"""

import json
import subprocess
import sys
from pathlib import Path

replay, root = map(Path, sys.argv[1:])
for proto in ("ldap", "kerberos", "ntlm", "radius"):
    samples = records = fields = 0
    for capture in sorted((root / "protocols" / proto).glob("*.pcap")):
        baseline = root / "expected" / "protocols" / proto / f"{capture.stem}.auth.jsonl"
        expected = [json.loads(line) for line in baseline.read_text(encoding="utf-8").splitlines()]
        for mode in ("rtc", "pipeline"):
            result = subprocess.check_output([replay, capture, mode, proto], text=True)
            actual = [json.loads(line) for line in result.splitlines()]
            if actual != expected:
                raise SystemExit(f"{capture} ({mode}):\n期望 {expected}\n实际 {actual}")
        samples += 1
        records += len(expected)
        fields += sum(map(len, expected))
    if not samples or not fields:
        raise SystemExit(f"{proto}: 缺少样本或期望字段")
    print(f"{proto} PCAP RTC/pipeline3: {samples} samples, {records} records, "
          f"{fields}/{fields} fields (100%)")
