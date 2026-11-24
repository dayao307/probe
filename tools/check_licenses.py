#!/usr/bin/env python3
"""校验 PCAP 清单中的再分发许可、来源、哈希、大小与 P0 样本数。"""

import argparse
import hashlib
import sys
from collections import Counter
from pathlib import Path

try:
    import yaml
except ImportError as error:
    raise SystemExit("缺少 PyYAML；Ubuntu 安装 python3-yaml，openEuler 安装 python3-pyyaml") from error

ROOT = Path(__file__).resolve().parents[1]
MAX_SAMPLE_BYTES = 10 * 1024 * 1024
ALLOWED_LICENSES = {
    "Apache-2.0",
    "BSD-2-Clause",
    "BSD-3-Clause",
    "ISC",
    "MIT",
    "项目自有",
}


def sha256(path):
    digest = hashlib.sha256()
    with path.open("rb") as sample:
        for chunk in iter(lambda: sample.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("manifest", type=Path)
    args = parser.parse_args()
    manifest_path = args.manifest if args.manifest.is_absolute() else ROOT / args.manifest
    data = yaml.safe_load(manifest_path.read_text(encoding="utf-8"))
    entries = data.get("samples", [])
    errors = []
    counts = Counter()
    seen_paths = set()

    for entry in entries:
        relative = Path(entry["file"])
        sample_path = ROOT / relative
        if relative.is_absolute() or ".." in relative.parts:
            errors.append(f"非法样本路径: {relative}")
            continue
        if relative in seen_paths:
            errors.append(f"清单中重复列出样本: {relative}")
            continue
        seen_paths.add(relative)
        if entry.get("license") not in ALLOWED_LICENSES:
            errors.append(f"不允许或未确认的许可证: {relative} ({entry.get('license')})")
        if not entry.get("source") or not entry.get("source_url"):
            errors.append(f"缺少来源或来源 URL: {relative}")
        elif not entry["source_url"].startswith("https://"):
            errors.append(f"来源 URL 必须使用 HTTPS: {relative}")
        if not entry.get("expected_points"):
            errors.append(f"缺少预期要点: {relative}")
        if not sample_path.is_file():
            errors.append(f"样本文件不存在: {relative}")
            continue
        size = sample_path.stat().st_size
        if size > MAX_SAMPLE_BYTES:
            errors.append(f"样本超过 10 MiB: {relative} ({size} bytes)")
        if entry.get("size_bytes") != size:
            errors.append(f"大小记录不匹配: {relative} (清单 {entry.get('size_bytes')}, 实际 {size})")
        expected_digest = entry.get("sha256", "")
        actual_digest = sha256(sample_path)
        if expected_digest != actual_digest:
            errors.append(f"SHA-256 不匹配: {relative} (清单 {expected_digest}, 实际 {actual_digest})")
        if entry.get("kind") in {"protocol", "attack"}:
            counts[(entry["kind"], entry["category"])] += 1

    for item in data.get("p0_protocols", []):
        count = counts[("protocol", item["category"])]
        minimum = item.get("minimum", 5)
        print(f"P0 协议 {item['name']}: {count} 个样本（要求 ≥{minimum}）")
        if count < minimum:
            errors.append(f"P0 协议样本不足: {item['name']} ({count}/{minimum})")
    for item in data.get("p0_attacks", []):
        count = counts[("attack", item["category"])]
        minimum = item.get("minimum", 3)
        print(f"P0 攻击 {item['name']}: {count} 个样本（要求 ≥{minimum}）")
        if count < minimum:
            errors.append(f"P0 攻击样本不足: {item['name']} ({count}/{minimum})")

    print(f"许可证清单汇总: {len(entries)} 个样本，{len(errors)} 个问题")
    for error in errors:
        print(f"FAIL: {error}", file=sys.stderr)
    return 1 if errors else 0


if __name__ == "__main__":
    raise SystemExit(main())
