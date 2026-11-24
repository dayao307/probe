#!/usr/bin/env python3
"""运行 PCAP 桩程序并逐字段比较 JSON Lines 基准。"""

import argparse
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
PCAP_ROOT = ROOT / "tests" / "pcap"
EXPECTED_ROOT = PCAP_ROOT / "expected"
DEFAULT_IGNORED_FIELDS = {"record_id", "timestamp_ns"}


def remove_ignored(value, ignored, prefix=""):
    if isinstance(value, dict):
        return {
            key: remove_ignored(child, ignored, f"{prefix}.{key}" if prefix else key)
            for key, child in value.items()
            if key not in ignored and (f"{prefix}.{key}" if prefix else key) not in ignored
        }
    if isinstance(value, list):
        return [remove_ignored(child, ignored, prefix) for child in value]
    return value


def load_json_lines(text, source):
    records = []
    for line_number, line in enumerate(text.splitlines(), start=1):
        if not line.strip():
            continue
        try:
            records.append(json.loads(line))
        except json.JSONDecodeError as error:
            raise ValueError(f"{source}:{line_number}: 无效 JSON: {error}") from error
    return records


def expected_path(capture):
    relative = capture.absolute().relative_to(PCAP_ROOT)
    return EXPECTED_ROOT / relative.parent / f"{relative.name}.jsonl"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", required=True, type=Path)
    parser.add_argument("--pcap-dir", type=Path, default=PCAP_ROOT)
    parser.add_argument("--update", action="store_true", help="重新生成已审阅样本的期望输出")
    parser.add_argument(
        "--ignore-field",
        action="append",
        default=[],
        help="比较时忽略字段名或点分路径，可重复指定",
    )
    args = parser.parse_args()

    binary = args.binary if args.binary.is_absolute() else ROOT / args.binary
    if not binary.is_file():
        parser.error(f"找不到桩程序: {binary}")

    captures = sorted(args.pcap_dir.absolute().rglob("*.pcap"))
    if not captures:
        print(f"没有发现 PCAP 样本: {args.pcap_dir}", file=sys.stderr)
        return 1

    ignored = DEFAULT_IGNORED_FIELDS | set(args.ignore_field)
    mismatches = 0
    record_count = 0
    for capture in captures:
        result = subprocess.run(
            [str(binary), str(capture)],
            check=False,
            capture_output=True,
            text=True,
        )
        if result.returncode:
            print(f"FAIL {capture}: {result.stderr.strip()}", file=sys.stderr)
            mismatches += 1
            continue

        actual = load_json_lines(result.stdout, capture)
        baseline = expected_path(capture)
        if args.update:
            baseline.parent.mkdir(parents=True, exist_ok=True)
            baseline.write_text(
                "".join(json.dumps(item, sort_keys=True, separators=(",", ":")) + "\n"
                        for item in actual),
                encoding="utf-8",
            )
            record_count += len(actual)
            print(f"UPDATE {capture.relative_to(PCAP_ROOT)} -> "
                  f"{baseline.relative_to(ROOT)} ({len(actual)} 条)")
            continue

        if not baseline.is_file():
            print(f"FAIL 缺少期望文件: {baseline}", file=sys.stderr)
            mismatches += 1
            continue
        expected = load_json_lines(baseline.read_text(encoding="utf-8"), baseline)
        normalized_actual = [remove_ignored(item, ignored) for item in actual]
        normalized_expected = [remove_ignored(item, ignored) for item in expected]
        if normalized_actual != normalized_expected:
            print(f"FAIL {capture.relative_to(PCAP_ROOT)}", file=sys.stderr)
            print(f"  期望: {normalized_expected}", file=sys.stderr)
            print(f"  实际: {normalized_actual}", file=sys.stderr)
            mismatches += 1
        else:
            record_count += len(actual)
            print(f"PASS {capture.relative_to(PCAP_ROOT)} ({len(actual)} 条)")

    print(f"PCAP 汇总: {len(captures)} 个样本，{record_count} 条记录，"
          f"{mismatches} 个失败，忽略字段: {', '.join(sorted(ignored))}")
    return 1 if mismatches else 0


if __name__ == "__main__":
    raise SystemExit(main())
