#!/usr/bin/env python3
"""按 T13 清单重放离线合成样本；正样本必须命中正确攻击类别。"""

import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import re
import subprocess
from tempfile import TemporaryDirectory

import yaml


ROOT = Path(__file__).resolve().parents[2]
RULES = Path(__file__).with_name("t13.rules").resolve()
MANIFEST = ROOT / "tests/pcap/MANIFEST.yaml"


def run(command):
    result = subprocess.run(command, capture_output=True, text=True, timeout=60)
    if result.returncode:
        raise RuntimeError(f"{command}: exit {result.returncode}\n{result.stdout}{result.stderr}")
    return result.stdout


def probe(binary, capture):
    return {event["sid"] for event in map(json.loads, run([binary, capture, "rtc", RULES]).splitlines())}


def suricata(binary, config, capture, directory):
    eve = directory / "eve.json"
    eve.unlink(missing_ok=True)
    command = [binary, "-r", capture, "-S", RULES, "-k", "none", "--runmode", "single",
               "--init-errors-fatal", "-l", directory, "--set", "unix-command.enabled=no"]
    if config:
        command += ["-c", config]
    run(command)
    return {event["alert"]["signature_id"] for event in map(json.loads, eve.read_text().splitlines())
            if event.get("event_type") == "alert"}


def report(rows, categories, engine):
    totals, detected, wrong, false_positive = Counter(), Counter(), Counter(), 0
    for row in rows:
        sids = row[engine]
        if row["kind"] == "protocol":
            totals["negative"] += 1
            false_positive += bool(sids)
        else:
            category = row["category"]
            totals[category] += 1
            detected[category] += any(categories[sid] == category for sid in sids)
            wrong[category] += any(categories[sid] != category for sid in sids)
    positives = sum(totals[category] for category in set(categories.values()))
    tp = sum(detected.values())
    negatives = totals["negative"]
    controls = [row for row in rows if row["category"] == "behavior-controls" and row[engine]]
    if positives == 0 or negatives == 0:
        raise RuntimeError("T13 manifest must contain positives and negatives")
    print(f"{engine}: detection {tp}/{positives} ({100 * tp / positives:.2f}%), "
          f"false positives {false_positive}/{negatives} ({100 * false_positive / negatives:.2f}%)")
    for category in sorted(key for key in totals if key != "negative"):
        print(f"  {category}: {detected[category]}/{totals[category]}, "
              f"samples with wrong category: {wrong[category]}")
    for row in controls:
        print(f"  Unexpected behavior control alert: {row['file']}: {row[engine]}")
    return tp * 100 >= 95 * positives and false_positive * 100 <= negatives and not controls


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--probe", type=Path, required=True)
    parser.add_argument("--suricata", help="optional Suricata program for offline comparison")
    parser.add_argument("--suricata-config", type=Path, help="optional Suricata YAML configuration")
    parser.add_argument("--report-only", action="store_true", help="do not fail on unmet rate targets")
    parser.add_argument("--json", type=Path, help="write per-capture SID results")
    args = parser.parse_args()
    samples = [sample for sample in yaml.safe_load(MANIFEST.read_text(encoding="utf-8"))["samples"]
               if sample["kind"] in {"attack", "protocol"}]
    categories = {int(sid): category for category, sid in re.findall(
        r'msg:"T13 ([a-z0-9-]+)";.*?sid:(\d+);', RULES.read_text(encoding="utf-8"))}
    positive_categories = {sample["category"] for sample in samples if sample["kind"] == "attack"}
    if positive_categories != set(categories.values()):
        raise RuntimeError("T13 rule category mapping does not cover the positive corpus")
    rows = []
    with TemporaryDirectory() as directory:
        log_dir = Path(directory)
        for sample in samples:
            capture = ROOT / sample["file"]
            if hashlib.sha256(capture.read_bytes()).hexdigest() != sample["sha256"]:
                raise RuntimeError(f"T13 manifest digest mismatch: {capture}")
            row = {key: sample[key] for key in ("file", "category", "kind")}
            row["Probe"] = sorted(probe(args.probe.resolve(), capture))
            if args.suricata:
                row["Suricata"] = sorted(suricata(args.suricata, args.suricata_config, capture, log_dir))
            rows.append(row)
    met_targets = report(rows, categories, "Probe")
    if args.suricata:
        print(run([args.suricata, "-V"]).strip())
        report(rows, categories, "Suricata")
        differences = [row for row in rows if row["Probe"] != row["Suricata"]]
        print(f"SID differences: {len(differences)}/{len(rows)} captures")
        for row in differences:
            print(f"  {row['file']}: Probe {row['Probe']}, Suricata {row['Suricata']}")
    if args.json:
        args.json.write_text(json.dumps(rows, indent=2) + "\n", encoding="utf-8")
    if not met_targets:
        print("Probe acceptance targets not met (detection >= 95%, false positives <= 1%, "
              "no alerts on behavior controls)")
    return 0 if met_targets or args.report_only else 1


if __name__ == "__main__":
    raise SystemExit(main())
