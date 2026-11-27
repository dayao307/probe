#!/usr/bin/env python3
"""End-to-end replay regression for decrypted HTTP/2 N11/N16 streams."""

import json
import subprocess
import sys
import tempfile
from pathlib import Path


def frame(frame_type: int, flags: int, stream_id: int, payload: bytes) -> bytes:
    return len(payload).to_bytes(3, "big") + bytes([frame_type, flags]) + stream_id.to_bytes(4, "big") + payload


def literal_path(path: str) -> bytes:
    raw = path.encode()
    return b"\x83\x04" + bytes([len(raw)]) + raw


def main() -> int:
    exe = Path(sys.argv[1])
    body = (
        b'{"supi":"imsi-460001234567890","gpsi":"msisdn-8613800138000",'
        b'"pduSessionId":10,"dnn":"internet","sNssai":{"sst":1,"sd":"010203"},'
        b'"servingNetwork":{"mcc":"001","mnc":"01"},"requestType":"INITIAL_REQUEST"}'
    )
    path = "/nsmf-pdusession/v1/sm-contexts"
    c2s = frame(0x1, 0x4, 1, literal_path(path)) + frame(0x0, 0x1, 1, body)
    s2c = frame(0x1, 0x4, 1, b"\x88") + frame(0x0, 0x1, 1, b'{"cause":"SUCCESS"}')

    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        (root / "c2s.bin").write_bytes(c2s)
        (root / "s2c.bin").write_bytes(s2c)
        result = subprocess.run(
            [
                str(exe),
                "--interface",
                "n16",
                "--plmn",
                "46000",
                "--c2s",
                str(root / "c2s.bin"),
                "--s2c",
                str(root / "s2c.bin"),
                "--tlv",
                str(root / "out.tlv"),
                "--users",
                str(root / "users.jsonl"),
            ],
            text=True,
            capture_output=True,
            check=False,
        )
        if result.returncode != 0:
            print(result.stderr, file=sys.stderr)
            return 1
        if "records=2 users=1" not in result.stdout:
            print(f"unexpected stdout: {result.stdout}", file=sys.stderr)
            return 1
        tlv = (root / "out.tlv").read_bytes()
        if len(tlv) < 32 or tlv[0:4] != b"G5LT":
            print("missing TLV magic", file=sys.stderr)
            return 1
        decoded = subprocess.run(
            [sys.executable, str(Path(__file__).with_name("decode_tlv.py")), str(root / "out.tlv")],
            text=True,
            capture_output=True,
            check=False,
        )
        if decoded.returncode != 0 or "imsi-460001234567890" not in decoded.stdout:
            print(f"TLV decode failed: {decoded.stderr} {decoded.stdout}", file=sys.stderr)
            return 1
        users = [json.loads(line) for line in (root / "users.jsonl").read_text().splitlines() if line]
        if len(users) != 1 or users[0].get("supi") != "imsi-460001234567890":
            print(f"unexpected users: {users}", file=sys.stderr)
            return 1
        if users[0].get("roaming") != "roam-out":
            print(f"unexpected roaming direction: {users[0]}", file=sys.stderr)
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
