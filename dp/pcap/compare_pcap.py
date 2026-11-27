#!/usr/bin/env python3
"""T26 PCAP 回归：样本 → RTC/pipeline 两种调度 → PCAPNG 读回 JSONL → 逐字段比对。

Run the store tool in RTC and pipeline modes, compare RTC output field by field with the
expected JSONL and require pipeline to store exactly the same packets.
"""
import json
import subprocess
import sys
import tempfile
from pathlib import Path


def run(tool: str, work: Path, mode: str) -> list[dict]:
    out = work / f"out-{mode}"
    out.mkdir()
    result = subprocess.run([tool, str(work / "part1.pcap"), str(work / "part1.policy"),
                             str(out), mode], check=False, capture_output=True, text=True,
                            timeout=120)
    if result.returncode != 0:
        sys.stderr.write(result.stderr)
        raise SystemExit(f"{mode} 模式运行失败: {result.returncode}")
    return [json.loads(line) for line in result.stdout.splitlines() if line.strip()]


def main() -> int:
    if len(sys.argv) != 4:
        print("用法: compare_pcap.py <probe-pcap-store> <make_fixture.py> <expected.jsonl>",
              file=sys.stderr)
        return 2
    tool, fixture, expected_path = sys.argv[1:]
    with tempfile.TemporaryDirectory(prefix="pcap-store-") as tmp:
        work = Path(tmp)
        subprocess.run([sys.executable, fixture, str(work)], check=True)
        rtc = run(tool, work, "rtc")
        pipeline = run(tool, work, "pipeline")
    expected = [json.loads(line) for line in Path(expected_path).read_text(encoding="utf-8")
                .splitlines() if line.strip()]
    if len(rtc) != len(expected):
        print(f"条数不一致: 实际 {len(rtc)} 期望 {len(expected)}", file=sys.stderr)
        return 1
    for index, (got, want) in enumerate(zip(rtc, expected)):
        for key in sorted(set(got) | set(want)):
            if got.get(key) != want.get(key):
                print(f"第 {index + 1} 条字段 {key} 不一致: {got.get(key)!r} != {want.get(key)!r}",
                      file=sys.stderr)
                return 1
    strip = [{k: v for k, v in item.items() if k != "reason"} for item in rtc]
    strip_pipe = [{k: v for k, v in item.items() if k != "reason"} for item in pipeline]
    if strip != strip_pipe:
        print("RTC 与 pipeline 存储的报文集合不一致", file=sys.stderr)
        return 1
    print(f"PCAP 存储回归通过：{len(rtc)} 个报文，RTC/pipeline 一致")
    return 0


if __name__ == "__main__":
    sys.exit(main())
