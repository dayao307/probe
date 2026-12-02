#!/usr/bin/env python3
"""生成 T37 自有协议样本、独立期望及 libFuzzer 输入。"""

import argparse
import hashlib
import json
import struct
from pathlib import Path

from generate_smb import Capture
from generate_samples import PCAP_ROOT, write_pcap

BASE = 1700000000000000000
PORTS = dict(ssh=22, telnet=23, rdp=3389, vnc=5900)


def record(proto, state="incomplete", at=0, attempts=0, auth="unknown", **fields):
    return dict(record_type="remote", schema_version="1.0.0", session_id="0000000000000001",
                ts=BASE + at * 1000000, txn_seq=1, txn_state=state, remote_proto=proto,
                remote_auth_attempts=attempts, remote_auth_result=auth, **fields)


def kex(lists):
    payload = b"\x14" + bytes(16) + b"".join(struct.pack("!I", len(x)) + x for x in lists)
    payload += bytes(5)
    pad = 4 + (-len(payload) - 9) % 8
    return struct.pack("!IB", len(payload) + pad + 1, pad) + payload + bytes(pad)


def ssh():
    c = [b"curve25519-sha256", b"ssh-ed25519", b"aes128-ctr", b"aes256-ctr",
         b"hmac-sha2-256", b"hmac-sha2-512", b"none", b"zlib@openssh.com", b"", b""]
    s = [b"curve25519-sha256", b"ssh-ed25519", b"aes128-ctr", b"aes256-ctr",
         b"hmac-sha2-256", b"hmac-sha2-512", b"none", b"zlib@openssh.com", b"", b""]
    messages = [
        (1, b"Only authorized use\r\nSSH-2.0-TestServer\r\n", 3),
        (0, b"SSH-2.0-TestClient\r\n" + kex(c), 5),
        (1, kex(s), 7),
    ]
    f = dict(remote_client_ver="SSH-2.0-TestClient", remote_server_ver="SSH-2.0-TestServer",
             remote_hassh=hashlib.md5(b";".join(c[i] for i in (0, 2, 4, 6))).hexdigest(),
             remote_hassh_server=hashlib.md5(b";".join(s[i] for i in (0, 3, 5, 7))).hexdigest())
    return messages, [("complete", len(messages) - 1, f)]


def telnet(retry_success=True):
    messages = [
        (1, b"\xff\xfb\x01\xff\xfa\x18\x00ignore\xff\xf0Expected login: ", 2),
        (0, b"discard\xff\xf8alx\xff\xf7icX\x7fe\r\n", 1),
        (1, b"Password: ", 3),
        (0, b"synthetic-placeholder\r\n", 2),
        (1, b"Login incorrect\r\n", 4),
        (1, b"login: ", 2),
        (0, b"bob\r\n", 1),
        (1, b"Password: ", 0),
        (0, b"synthetic-placeholder\r\n", 0),
        (1, b"Last login: yesterday\r\n", 2),
    ]
    last = ("complete", dict(remote_user="bob", attempts=2, auth="success"))
    if not retry_success:
        messages = messages[:7]
        last = ("incomplete", dict(remote_user="bob", attempts=2, auth="unknown"))
    return messages, [
        ("complete", 4, dict(remote_user="alice", attempts=1, auth="failed")),
        (last[0], 4, last[1]),
    ]


def x224(code, body):
    return struct.pack("!BBHBBHHB", 3, 0, 11 + len(body), 6 + len(body), code, 0, 0, 0) + body


def rdp():
    req = x224(0xe0, b"Cookie: mstshash=alice\r\n" + struct.pack("<BBHI", 1, 0, 8, 3))
    rsp = x224(0xd0, struct.pack("<BBHI", 2, 0, 8, 2))
    return [(0, req, 1), (1, rsp + b"\x16\x03\x03", 0)], [
        ("complete", 1, dict(remote_user="alice", remote_security="CredSSP")),
    ]


def vnc():
    fields = dict(remote_client_ver="RFB 003.008", remote_server_ver="RFB 003.008",
                  remote_security="VNCAuth", attempts=1, auth="success")
    messages = [
        (1, b"RFB 003.008\n", 2),
        (0, b"RFB 003.008\n", 3),
        (1, b"\x02\x01\x02", 1),
        (0, b"\x02", 0),
        (1, bytes(range(16)), 5),
        (0, bytes(range(16, 32)), 5),
        (1, bytes(4), 1),
    ]
    return messages, [("complete", 6, fields), ("complete", 6, fields)]


def write_rows(path, rows):
    path.write_text("".join(json.dumps(row, separators=(",", ":"), sort_keys=True) + "\n"
                            for row in rows), encoding="utf-8")


def generate():
    for proto, port in PORTS.items():
        root = PCAP_ROOT / "protocols" / proto
        out = PCAP_ROOT / "expected" / "protocols" / proto
        old_fields = {
            "ssh": dict(remote_client_ver="SSH-2.0-OpenSSH_9.6"),
            "rdp": {},
            "telnet": {},
            "vnc": dict(remote_client_ver="RFB 003.008"),
        }
        for sample in sorted(root.glob("sample-*.pcap")):
            write_rows(out / f"{sample.stem}.remote.jsonl", [record(proto, **old_fields[proto])])
        write_capture(proto, port, root, out, "t37-handshake", *globals()[proto]())
        if proto == "telnet":
            write_capture(proto, port, root, out, "t37-retry-incomplete", *telnet(False))


def write_capture(proto, port, root, out, name, messages, expected):
    cap = Capture(port=port)
    cap.send(0, flags=2)
    cap.send(1, flags=0x12)
    ends = []
    for direction, data, split in messages:
        cap.send(direction, data, split=split)
        ends.append(len(cap.frames) - 1)
    if proto == "telnet":
        _, data, split = messages[4]
        marker = len(b"Login incorrect")
        ends[4] -= (len(data) - 1) // split - (marker - 1) // split
    last = cap.close()
    write_pcap(root / f"{name}.pcap", cap.frames)
    write_rows(out / f"{name}.pcap.jsonl", cap.generic())
    write_rows(out / f"{name}.remote.jsonl", [
        record(proto, state, last if i == len(expected) - 1 else ends[response],
               resp_time_ms=ends[response], **fields)
        for i, (state, response, fields) in enumerate(expected)
    ])


def corpus(root):
    for proto in PORTS:
        target = root / proto
        target.mkdir(parents=True, exist_ok=True)
        messages, _ = globals()[proto]()
        for ctl in (0, 2):
            seed = b"".join(struct.pack("!BH", direction | ctl, len(data)) + data
                            for direction, data, _ in messages)
            (target / f"handshake-{ctl}").write_bytes(seed)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--fuzz-corpus", type=Path)
    args = parser.parse_args()
    if args.fuzz_corpus is not None:
        corpus(args.fuzz_corpus)
    else:
        generate()
