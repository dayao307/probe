"""构造 T33 QUIC v1 Initial 样本、独立预期值和 libFuzzer 种子。"""

import argparse
import hashlib
import hmac
import json
from pathlib import Path
import re
import struct

from generate_samples import ipv4_packet, udp_segment
from tls_fixture import codes, extension, handshake, vector


ROOT = Path(__file__).resolve().parents[1]
PROTOCOL = ROOT / "protocols/quic"
EXPECT = ROOT / "expected/protocols/quic-t33.json"
DCID = bytes.fromhex("8fde386d20a9b1d3")
STAMP = 1760000000
HOST = b"quic.fixture"


def varint(value, width=1):
    return (value | ({1: 0, 2: 1, 4: 2, 8: 3}[width] << (width * 8 - 2))).to_bytes(width, "big")


def expand(secret, label, size):
    encoded = b"tls13 " + label
    return hmac.digest(secret, codes(size) + vector(encoded, 1) + b"\x00\x01", "sha256")[:size]


def initial(pn, width, frames, dcid=DCID, token=b""):
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    salt = bytes.fromhex("38762cf7f55934b34d179ae6a4c80cadccbb7f0a")
    secret = expand(hmac.digest(salt, DCID, "sha256"), b"client in", 32)
    iv = expand(secret, b"quic iv", 12)
    nonce = (int.from_bytes(iv, "big") ^ pn).to_bytes(12, "big")
    prefix = (bytes([0xc0 | (width - 1)]) + b"\0\0\0\1" + vector(dcid, 1) + b"\0"
              + varint(len(token), 2) + token)
    length = 1200 - len(prefix) - 2
    header = prefix + varint(length, 2)
    pn_bytes = (pn % (1 << (8 * width))).to_bytes(width, "big")
    plain = frames.ljust(length - width - 16, b"\0")
    key = expand(secret, b"quic key", 16)
    protected = AESGCM(key).encrypt(nonce, plain, header + pn_bytes)
    hp = expand(secret, b"quic hp", 16)
    payload = pn_bytes + protected
    mask = Cipher(algorithms.AES(hp), modes.ECB()).encryptor().update(payload[4:20])
    return (bytes([header[0] ^ (mask[0] & 0x0f)]) + header[1:] +
            bytes(value ^ mask[i + 1] for i, value in enumerate(pn_bytes)) + protected)


def crypto(offset, data):
    return b"\x06" + varint(offset, 2) + varint(len(data), 2) + data


def hello():
    exts = (extension(0, vector(b"\0" + vector(HOST))) +
            extension(16, vector(vector(b"h3", 1) + vector(b"h3-test", 1))) +
            extension(43, vector(codes(0x0304), 1)) +
            extension(57, b"\x0f\0"))
    return handshake(1, codes(0x0303) + b"Q" * 32 + b"\0" +
                     vector(codes(0x1301)) + b"\x01\0" + vector(exts))


def capture(name, packets):
    path = PROTOCOL / name
    with path.open("wb") as stream:
        stream.write(struct.pack("<IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
        for index, payload in enumerate(packets):
            frame = ipv4_packet(17, udp_segment(40400, 443, payload), 0)
            stream.write(struct.pack("<IIII", STAMP, index * 1000, len(frame), len(frame)))
            stream.write(frame)
    print(name, path.stat().st_size, hashlib.sha256(path.read_bytes()).hexdigest())


def generate():
    body = hello()
    tail = initial(254, 2, b"\x01" + crypto(23, body[23:]), token=b"fixture")
    head = initial(256, 1, crypto(0, body[:23]), dcid=b"changed!")
    tampered = head[:-1] + bytes([head[-1] ^ 1])
    handshake_packet = b"\xe0\0\0\0\1" + vector(DCID, 1) + b"\0\x14" + bytes(20)
    PROTOCOL.mkdir(parents=True, exist_ok=True)
    complete = "t33-reordered-initial.pcap"
    incomplete = "t33-incomplete-initial.pcap"
    capture(complete, [tail + handshake_packet, tampered, tail, head])
    capture(incomplete, [tail])
    common = {
        "record_type": "quic", "txn_seq": 1, "ts": STAMP * 10**9,
        "quic_version": "0x00000001",
    }
    expected = {
        complete: [dict(common, txn_state="complete", resp_time_ms=3,
                        quic_sni=HOST.decode(), quic_alpn=["h3", "h3-test"])],
        incomplete: [dict(common, txn_state="incomplete", resp_time_ms=0)],
    }
    EXPECT.write_text(json.dumps(expected, indent=2) + "\n")


def fuzz_corpus(path):
    path.mkdir(parents=True, exist_ok=True)
    vectors = ROOT.parent.parent / "dp/proto/tls/quic_rfc9001.h"
    for which in ("client", "server"):
        text = vectors.read_text().split(f"rfc9001_{which}[] = {{", 1)[1].split("};", 1)[0]
        (path / f"rfc9001-{which}").write_bytes(bytes.fromhex("".join(re.findall(r"0x(..)", text))))
    (path / "crypto-hello").write_bytes(crypto(0, hello()))
    (path / "initial-frames").write_bytes(b"\0\1\3\2\0\0\0\0\0\0\x1c\0\0\0")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--fuzz-corpus", type=Path)
    args = parser.parse_args()
    if args.fuzz_corpus:
        fuzz_corpus(args.fuzz_corpus)
    else:
        generate()
