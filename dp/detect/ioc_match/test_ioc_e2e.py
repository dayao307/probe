#!/usr/bin/env python3
"""End-to-end test: Go ctl/ioc (STIX 2.1 + CSV + JSON) -> PIOC snapshot -> C ioc-report."""
import os
import subprocess
import sys
import tempfile


def main() -> int:
    if len(sys.argv) != 3:
        print(f"usage: {sys.argv[0]} <ctl-dir> <ioc-report-bin>", file=sys.stderr)
        return 2

    ctl_dir = os.path.abspath(sys.argv[1])
    ioc_report = os.path.abspath(sys.argv[2])

    with tempfile.TemporaryDirectory(prefix="probe-ioc-e2e-") as tmp:
        stix_path = os.path.join(tmp, "feed.stix")
        csv_path = os.path.join(tmp, "feed.csv")
        json_path = os.path.join(tmp, "feed.json")
        snap_path = os.path.join(tmp, "ioc.pioc")
        meta_path = os.path.join(tmp, "ioc.meta.jsonl")

        with open(stix_path, "w", encoding="utf-8") as f:
            f.write(
                """{
  "type": "bundle",
  "id": "bundle--e2e-1",
  "objects": [
    {"type": "identity", "id": "identity--1", "name": "E2E-TI"},
    {
      "type": "indicator",
      "spec_version": "2.1",
      "id": "indicator--1",
      "created_by_ref": "identity--1",
      "confidence": 90,
      "indicator_types": ["c2"],
      "pattern_type": "stix",
      "pattern": "[ipv4-addr:value = '192.0.2.55' OR domain-name:value = '*.c2.e2e.test']"
    },
    {"type": "ipv6-addr", "spec_version": "2.1", "id": "ipv6-addr--1", "value": "2001:db8:e2e::/48"}
  ]
}
"""
            )
        with open(csv_path, "w", encoding="utf-8") as f:
            f.write(
                "type,value,source,confidence,threat_type,family,tags\n"
                "url,http://e2e.test/drop,csv-feed,80,malware,loader,dropper\n"
                "file_sha256,0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef,csv-feed,95,malware,trojan,hash\n"
            )
        with open(json_path, "w", encoding="utf-8") as f:
            f.write(
                '[{"type":"ja3","value":"deadbeefdeadbeefdeadbeefdeadbeef","source":"json-feed","confidence":75}]\n'
            )

        go_cmd = [
            "go",
            "run",
            "./ioc/cmd/probe-ioc-import",
            "-out",
            snap_path,
            "-meta-out",
            meta_path,
            stix_path,
            csv_path,
            json_path,
        ]
        go_out = subprocess.check_output(go_cmd, cwd=ctl_dir, text=True)
        if "unique=6" not in go_out:
            print(f"unexpected go output: {go_out}", file=sys.stderr)
            return 1

        c_out = subprocess.check_output([ioc_report, "--snapshot", snap_path], text=True)
        if "records=6 loaded=6 rejected=0 ipv4=1 ipv6=1 text=4" not in c_out:
            print(f"unexpected c output: {c_out}", file=sys.stderr)
            return 1

        print(go_out.strip())
        print(c_out.strip())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
