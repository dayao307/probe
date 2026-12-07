"""用现有合成 PCAP 和由原始字节计算的摘要校验文件还原。"""

import json
from pathlib import Path
import subprocess
import sys


def main(root, http, mail, ftp, smb):
    root = Path(root)
    expected = {}
    for line in (root / "expected/t44-file.jsonl").read_text(encoding="utf-8").splitlines():
        row = json.loads(line)
        expected.setdefault(row.pop("capture"), []).append(row)
    suites = {
        "http-1x": (http, [None]), "smtp": (mail, ["rtc", "pipeline"]),
        "pop3": (mail, ["rtc", "pipeline"]), "imap": (mail, ["rtc", "pipeline"]),
        "ftp": (ftp, ["rtc", "pipeline"]), "tftp": (ftp, ["rtc", "pipeline"]),
        "smb-cifs": (smb, ["rtc", "pipeline"]),
    }
    expected["ftp/active.pcap"] = []
    for capture, want in expected.items():
        binary, modes = suites[capture.split("/", 1)[0]]
        for mode in modes:
            args = [binary, str(root / "protocols" / capture)]
            if mode is not None:
                args.append(mode)
            output = subprocess.run(args, capture_output=True, text=True, timeout=30)
            if output.returncode:
                raise RuntimeError(f"{args}: {output.returncode}\n{output.stderr}")
            rows = [json.loads(line) for line in output.stdout.splitlines() if line.startswith("{")]
            got = [row for row in rows if row.get("record_type") == "t44_file"]
            if got != want:
                raise AssertionError(f"{capture} ({mode}):\n期望 {want}\n实际 {got}")
    print(f"T44 文件还原: {len(expected)} 个 PCAP 摘要逐字段一致")


if __name__ == "__main__":
    main(*sys.argv[1:])
