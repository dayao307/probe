#!/usr/bin/env python3
"""逐字段比对检测命中及归属于当前缓冲区的偏移。"""

import json
import struct
import subprocess
import sys
from tempfile import TemporaryDirectory
from pathlib import Path

binary, capture, baseline = map(Path, sys.argv[1:])
expected = [json.loads(line) for line in baseline.read_text().splitlines()]
for mode in ("rtc", "pipeline"):
    output = subprocess.check_output([binary, capture, mode], text=True)
    actual = [json.loads(line) for line in output.splitlines()]
    if actual != expected:
        raise SystemExit(f"{capture} ({mode}):\nExpected {expected}\nActual {actual}")
print(f"Detection PCAP RTC/pipeline3: {len(expected)} matches, exact JSONL comparison")

with TemporaryDirectory() as directory:
    fixture = Path(directory) / "alert-window.pcap"
    data = capture.read_bytes()
    packet = data[40:]
    quiet = packet.replace(b"/sample-", b"/ignore-").replace(b"example.test", b"invalid.test")
    assert quiet != packet
    with fixture.open("wb") as stream:
        stream.write(data[:24])
        for frame in (quiet, quiet, packet, quiet, quiet):
            stream.write(struct.pack("<4I", 1700000000, 0, len(frame), len(frame)))
            stream.write(frame)
    window = [{"pcap_reason": reason, "timestamp": 1700000000000000000 + i, "session_id": 1}
              for i, reason in enumerate((6, 6, 2, 2))]
    for mode in ("rtc", "pipeline"):
        output = subprocess.check_output([binary, fixture, mode, "--store"], text=True)
        actual = [json.loads(line) for line in output.splitlines()]
        if actual != expected + window:
            raise SystemExit(f"{mode} alert PCAP window:\nExpected {expected + window}\n"
                             f"Actual {actual}")
print("Detection PCAP RTC/pipeline3: two pre-trigger packets, one trigger, one post-trigger")
