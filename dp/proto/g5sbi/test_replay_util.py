#!/usr/bin/env python3
"""End-to-end replay regression for decrypted HTTP/2 N11/N16 streams."""

import json
import subprocess
import sys
import tempfile
from pathlib import Path


def test_replay_util_frame(frame_type: int, flags: int, stream_id: int, payload: bytes) -> bytes:
    """
    函数名称：test_replay_util_frame
    函数功能：构造一个 HTTP/2 wire 帧。
    参数说明：frame_type: [输入] HTTP/2 帧类型；flags: [输入] 帧标志；stream_id: [输入] stream 标识；payload: [输入] 帧负载。
    """
    return len(payload).to_bytes(3, "big") + bytes([frame_type, flags]) + stream_id.to_bytes(4, "big") + payload


def test_replay_util_literal_path(path: str) -> bytes:
    """
    函数名称：test_replay_util_literal_path
    函数功能：构造非索引 literal :path HPACK 头。
    参数说明：path: [输入] 请求路径。
    """
    raw = path.encode()
    return b"\x83\x04" + bytes([len(raw)]) + raw


def test_replay_util_main() -> int:
    """
    函数名称：test_replay_util_main
    函数功能：执行端到端回放回归。
    参数说明：无参数；命令行参数由 sys.argv [输入] 隐式读取。
    """
    exe = Path(sys.argv[1])
    body = (
        b'{"supi":"imsi-460001234567890","gpsi":"msisdn-8613800138000",'
        b'"pduSessionId":10,"dnn":"internet","sNssai":{"sst":1,"sd":"010203"},'
        b'"servingNetwork":{"mcc":"001","mnc":"01"},"requestType":"INITIAL_REQUEST"}'
    )
    path = "/nsmf-pdusession/v1/sm-contexts"
    c2s = test_replay_util_frame(0x1, 0x4, 1, test_replay_util_literal_path(path)) + test_replay_util_frame(0x0, 0x1, 1, body)
    s2c = test_replay_util_frame(0x1, 0x4, 1, b"\x88") + test_replay_util_frame(0x0, 0x1, 1, b'{"cause":"SUCCESS"}')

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
            [sys.executable, str(Path(__file__).with_name("decode_tlv_util.py")), str(root / "out.tlv")],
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

        long_c2s = b""
        long_s2c = b""
        for index in range(65):
            stream_id = index * 2 + 1
            long_c2s += test_replay_util_frame(0x1, 0x4, stream_id, test_replay_util_literal_path(path))
            long_c2s += test_replay_util_frame(0x0, 0x1, stream_id, body)
            long_s2c += test_replay_util_frame(0x1, 0x4, stream_id, b"\x88")
            long_s2c += test_replay_util_frame(0x0, 0x1, stream_id, b'{"cause":"SUCCESS"}')
        (root / "c2s-long.bin").write_bytes(long_c2s)
        (root / "s2c-long.bin").write_bytes(long_s2c)
        long_result = subprocess.run(
            [
                str(exe),
                "--interface",
                "n16",
                "--plmn",
                "46000",
                "--c2s",
                str(root / "c2s-long.bin"),
                "--s2c",
                str(root / "s2c-long.bin"),
                "--tlv",
                str(root / "out-long.tlv"),
                "--users",
                str(root / "users-long.jsonl"),
            ],
            text=True,
            capture_output=True,
            check=False,
        )
        if long_result.returncode != 0 or "records=130 users=1" not in long_result.stdout:
            print(f"unexpected long replay: {long_result.returncode} {long_result.stdout} {long_result.stderr}", file=sys.stderr)
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(test_replay_util_main())
