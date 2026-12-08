"""从已有合成 HTTP PCAP 验证扫描告警与来源话单关联。"""

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile


def main(root, replay, scanner):
    root = Path(root)
    name = "http-1x/t31-file-download.pcap"
    with tempfile.TemporaryDirectory() as temp:
        rules = Path(temp) / "rules.yar"
        rules.write_text("rule t44_pdf { condition: uint32(0) == 0x46445025 }\n", encoding="ascii")
        repo = Path(temp) / "repository"
        repo.mkdir()
        env = dict(os.environ, T44_TEST_SCANNER=scanner, T44_TEST_RULES=str(rules),
                   T44_TEST_REPOSITORY=str(repo))
        run = subprocess.run([replay, str(root / "protocols" / name)], env=env,
                             capture_output=True, text=True, timeout=30)
    if run.returncode:
        raise RuntimeError(run.stderr + "\n" + run.stdout)
    rows = [json.loads(line) for line in run.stdout.splitlines() if line.startswith("{")]
    alerts = [row for row in rows if row.get("record_type") == "alert"]
    files = [row for row in rows if row.get("record_type") == "file" and row["file_complete"]]
    source = {
        f"probe-00112233445566778899aabbccddeeff-{row['session_id']}-http-{row['txn_seq']}"
        for row in rows if row.get("record_type") == "http"
    }
    expected = [json.loads(line) for line in
                (root / "expected/t44-file.jsonl").read_text(encoding="utf-8").splitlines()]
    expected = {row["sha256"]: row for row in expected if row["capture"] == name}
    assert {row["file_sha256"] for row in files} == expected.keys(), files
    assert len(alerts) == 1 and alerts[0]["rule_name"] == "t44_pdf", alerts
    for row in files:
        reference = expected[row["file_sha256"]]
        assert row["file_src_record_id"] in source, row
        assert row["file_src_proto"] == "http", row
        assert row["file_name"].encode().hex() == reference["name_hex"], row
        assert row["file_stored_size"] == reference["size"], row
        assert row["file_magic_type"] == reference["magic"], row
        assert row["file_md5"] == reference["md5"] and row["file_sha1"] == reference["sha1"], row
        assert row["file_store_ref"] == reference["sha256"] and row["file_stored"], row
        hit = reference["magic"] == "pdf"
        assert (row["file_verdict"], row["file_sha256"] == alerts[0]["ioc"]) == (
            ("malicious", True) if hit else ("clean", False)), row
    print("T44 PCAP: 3 条文件话单均关联来源 HTTP 话单，1 条 YARA 命中告警")


if __name__ == "__main__":
    main(*sys.argv[1:])
