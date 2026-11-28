#!/usr/bin/env python3
"""HTTP PCAP 回归：逐样本运行 probe-http-pcap，与期望 JSONL 逐字段比较并统计字段准确率。"""
import argparse
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
EXPECTED = ROOT / "tests" / "pcap" / "expected" / "protocols" / "http-1x" / "app"


def load(text):
    return [json.loads(line) for line in text.splitlines() if line.strip()]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary")
    parser.add_argument("pcap_dir")
    parser.add_argument("--update", action="store_true")
    args = parser.parse_args()
    total = matched = failures = 0
    captures = sorted(Path(args.pcap_dir).glob("*.pcap"))
    if not captures:
        print("没有 HTTP 样本", file=sys.stderr)
        return 1
    for capture in captures:
        run = subprocess.run([args.binary, str(capture)], capture_output=True, text=True,
                             check=False)
        if run.returncode:
            print(f"FAIL {capture.name}: {run.stderr.strip()}", file=sys.stderr)
            failures += 1
            continue
        actual = load(run.stdout)
        baseline = EXPECTED / f"{capture.name}.jsonl"
        if args.update:
            baseline.parent.mkdir(parents=True, exist_ok=True)
            baseline.write_text("".join(json.dumps(r, sort_keys=True, ensure_ascii=False) + "\n"
                                        for r in actual), encoding="utf-8")
            print(f"UPDATE {baseline.relative_to(ROOT)} ({len(actual)} 条)")
            continue
        if not baseline.is_file():
            print(f"FAIL 缺少期望文件 {baseline}", file=sys.stderr)
            failures += 1
            continue
        expected = load(baseline.read_text(encoding="utf-8"))
        if len(expected) != len(actual):
            print(f"FAIL {capture.name}: 记录数 {len(actual)} != {len(expected)}", file=sys.stderr)
            failures += 1
        for exp, act in zip(expected, actual):
            for key in sorted(set(exp) | set(act)):
                total += 1
                if exp.get(key) == act.get(key):
                    matched += 1
                else:
                    failures += 1
                    print(f"FAIL {capture.name} {key}: {act.get(key)!r} != {exp.get(key)!r}",
                          file=sys.stderr)
    if args.update:
        return 0
    accuracy = matched / total * 100.0 if total else 0.0
    print(f"HTTP PCAP 回归: {len(captures)} 个样本，字段 {matched}/{total}，准确率 {accuracy:.2f}%")
    return 1 if failures or accuracy < 99.0 else 0


if __name__ == "__main__":
    sys.exit(main())
