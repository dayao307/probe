#!/usr/bin/env python3
"""生成可自由再分发的自有 HTTP/2 样本、基线和 fuzz 种子。"""

import argparse
import json
import struct
from pathlib import Path

from generate_samples import PCAP_ROOT, write_pcap
from generate_smb import BASE, Capture

SUBDIR = Path("protocols/http-2")
PREFACE = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"


def frame(kind, flags=0, stream=0, data=b""):
    return len(data).to_bytes(3, "big") + struct.pack("!BBI", kind, flags, stream) + data


def literal(index, value, incremental=False):
    prefix = b"\x40" if incremental else b"\x00"
    max_index = 63 if incremental else 15
    if index >= max_index:
        prefix = bytes([prefix[0] | max_index, index - max_index])
    else:
        prefix = bytes([prefix[0] | index])
    return prefix + bytes([len(value)]) + value


def encode_json(row):
    return json.dumps(row, sort_keys=False, separators=(",", ":"))


def record(packet, seq, state="complete", method="GET", uri="/", path=None, req_len=0, **fields):
    return dict(record_type="http", schema_version="1.0.0", session_id="0000000000000001",
                ts=BASE + packet * 1_000_000, txn_seq=seq, txn_state=state, http_version="2",
                http_method=method, http_uri=uri, http_uri_path=uri if path is None else path,
                http_req_body_len=req_len, **fields)


def multiplex():
    cap = Capture(8080)
    packets = []

    def send(d, data, split=0):
        packets.append((d, data))
        return cap.send(d, data, split=split)

    send(0, PREFACE + frame(4), 4)
    send(1, frame(4, data=struct.pack("!HI", 1, 256)))
    send(0, frame(4, 1))
    # RFC 7541 C.4.1 的 Huffman authority；路径、请求字段和多流时间线均为自造。
    authority = bytes.fromhex("418cf1e3c2e5f23a6ba0ab90f4ff")
    body_len = literal(28, b"3")
    content = literal(31, b"text/plain")
    auth = literal(23, b"Basic YWxpY2U6c2VjcmV0")
    request = b"\x3f\xe1\x01\x83\x86" + literal(4, b"/a/%2e%2e/one?q=1") + authority
    start_a = send(0, frame(1, 0, 1, request) + frame(9, 4, 1, body_len + content + auth))
    start_b = send(0, frame(1, 5, 3, b"\x82\x86\x84\xbe"))
    send(1, frame(1, 5, 3, b"\x89"))
    send(0, frame(0, 9, 1, b"\x02abc\0\0"), 2)
    send(1, frame(1, 4, 1, b"\x88" + literal(54, b"probe-fixture")))
    send(1, frame(0, 1, 1, b"fine"))
    cap.close()
    return "multiplex", cap, [
        record(start_b, 2, http_host="www.example.com", http_status=204, http_resp_body_len=0),
        record(start_a, 1, method="POST", uri="/a/%2e%2e/one?q=1", path="/one", req_len=3,
               http_host="www.example.com", http_status=200, http_resp_body_len=4,
               http_req_content_type="text/plain", http_auth_user="alice",
               http_server="probe-fixture", http_req_body="YWJj",
               http_req_headers=encode_json({"content-length": "3", "content-type": "text/plain"}),
               http_resp_headers=encode_json({"server": "probe-fixture"})),
    ], packets


def upgrade():
    cap = Capture(8080)
    req = (b"GET /upgrade HTTP/1.1\r\nHost: example.test\r\nConnection: Upgrade, HTTP2-Settings"
           b"\r\nUpgrade: h2c\r\nHTTP2-Settings: AAEAAAAA\r\n\r\n")
    switched = b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: h2c\r\n\r\n"
    packets = [(0, req), (1, switched + frame(4)), (0, PREFACE + frame(4)),
               (1, frame(1, 5, 1, b"\x20\x88"))]
    chunks = (7, 11, 3, 1)
    for (d, data), split in zip(packets, chunks):
        cap.send(d, data, split=split)
    cap.close()
    return "upgrade", cap, [
        record((len(req) - 1) // chunks[0], 1, uri="/upgrade", http_host="example.test",
               http_status=200, http_resp_body_len=0,
               http_req_headers=encode_json({"host": "example.test"})),
    ], packets


def gap():
    cap = Capture(8080)
    packets = [(0, PREFACE + frame(4)), (1, frame(4)), (0, frame(1, 5, 1, b"\x82\x86\x84"))]
    for d, data in packets:
        cap.send(d, data)
    cap.send(1, frame(1, 5, 1, b"\x88"), skip=7)
    cap.close()
    return "gap", cap, [record(2, 1, state="gap")], packets


def write_rows(path, rows):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("".join(encode_json(r) + "\n" for r in rows), encoding="utf-8")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--fuzz-corpus", type=Path)
    args = parser.parse_args()
    for name, cap, expected, packets in (multiplex(), upgrade(), gap()):
        if args.fuzz_corpus is not None:
            out = bytearray(b"\x02")
            for d, data in packets:
                for off in range(0, len(data), 126):
                    chunk = data[off:off + 126]
                    out += bytes([len(chunk) * 2 + d]) + chunk
            args.fuzz_corpus.mkdir(parents=True, exist_ok=True)
            (args.fuzz_corpus / name).write_bytes(out)
            continue
        write_pcap(PCAP_ROOT / SUBDIR / f"{name}.pcap", cap.frames)
        write_rows(PCAP_ROOT / "expected" / SUBDIR / f"{name}.pcap.jsonl", cap.generic())
        write_rows(PCAP_ROOT / "expected" / SUBDIR / f"{name}.http2.jsonl", expected)
    if args.fuzz_corpus is not None:
        (args.fuzz_corpus / "huffman").write_bytes(
            bytes.fromhex("00828684418cf1e3c2e5f23a6ba0ab90f4ffbe"))
        post = frame(1, 4, 1, b"\x83\x86\x84" + literal(26, b"deflate"))
        data = frame(0, 1, 1, bytes.fromhex("789c4b4c4a0600024d0127"))
        (args.fuzz_corpus / "deflate").write_bytes(bytes([1, (len(post) + len(data)) * 2]) +
                                                 post + data)


if __name__ == "__main__":
    main()
