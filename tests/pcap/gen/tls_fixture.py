"""构造 T33 样本、独立预期值与 libFuzzer 种子。"""

import argparse
import hashlib
import ipaddress
import json
from datetime import datetime, timezone
from pathlib import Path
import ssl
import struct
import subprocess


ROOT = Path(__file__).resolve().parents[1]
PROTOCOL = ROOT / "protocols/tls-ssl"
SEED = ROOT / "expected/protocols/tls-t33.json"
CLIENT = "192.0.2.10"
SERVER = "198.51.100.20"
HOST = b"probe.fixture"


def vector(data, width=2):
    return len(data).to_bytes(width, "big") + data


def codes(*values):
    return struct.pack("!" + "H" * len(values), *values)


def extension(tag, data):
    return codes(tag) + vector(data)


def handshake(tag, data):
    return bytes([tag]) + vector(data, 3)


def record(kind, payload):
    return bytes([kind]) + codes(0x0303) + vector(payload)


def client():
    ext = (
        extension(0x2A2A, b"")
        + extension(0, vector(b"\0" + vector(HOST)))
        + extension(16, vector(vector(b"h2", 1) + vector(b"http/1.1", 1)))
        + extension(43, vector(codes(0x1A1A, 0x0304, 0x0303), 1))
        + extension(13, vector(codes(0x0807, 0x0403)))
        + extension(11, vector(b"\0", 1))
        + extension(10, vector(codes(0x3A3A, 29, 23)))
    )
    return handshake(
        1, codes(0x0303) + b"C" * 32 + vector(b"id", 1)
        + vector(codes(0x1302, 0x1A1A, 0xC02B, 0x1301)) + b"\1\0" + vector(ext)
    )


def server(tls13=False, retry=False):
    random = (
        bytes.fromhex("cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c")
        if retry else b"S" * 32
    )
    ext = (
        extension(43, codes(0x0304)) +
        (extension(51, codes(23)) if retry else extension(41, b"\0\0"))
        if tls13 else extension(16, vector(vector(b"h2", 1)))
    )
    return handshake(
        2, codes(0x0303) + random + vector(b"id" if tls13 else b"new", 1)
        + codes(0x1301 if tls13 else 0xC02B) + b"\0" + vector(ext)
    )


def checksum(data):
    data += b"\0" if len(data) % 2 else b""
    value = sum(struct.unpack("!" + "H" * (len(data) // 2), data))
    while value >> 16:
        value = (value & 0xFFFF) + (value >> 16)
    return value ^ 0xFFFF


def packet(direction, seq, payload):
    src, dst = ((CLIENT, SERVER), (SERVER, CLIENT))[direction]
    sport, dport = ((40400, 443), (443, 40400))[direction]
    addresses = ipaddress.ip_address(src).packed + ipaddress.ip_address(dst).packed
    tcp = struct.pack("!HHIIBBHHH", sport, dport, seq, 1, 0x50, 0x18, 4096, 0, 0)
    check = checksum(addresses + b"\0\6" + codes(len(tcp) + len(payload)) + tcp + payload)
    tcp = tcp[:16] + codes(check) + tcp[18:] + payload
    ip = b"\x45\0" + codes(20 + len(tcp), 1, 0x4000) + b"\x40\6\0\0" + addresses
    ip = ip[:10] + codes(checksum(ip)) + ip[12:]
    return bytes.fromhex("0200000000200200000000100800") + ip + tcp


def capture(path, chunks, timestamp):
    seq = [100, 200]
    with path.open("wb") as stream:
        stream.write(struct.pack("<IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
        for index, (direction, payload) in enumerate(chunks):
            frame = packet(direction, seq[direction], payload)
            seq[direction] += len(payload)
            stream.write(struct.pack("<IIII", timestamp, index * 1000, len(frame), len(frame)))
            stream.write(frame)


def certificate():
    pem = subprocess.check_output([
        "openssl", "req", "-new", "-x509", "-newkey", "ed25519", "-nodes",
        "-keyout", "/dev/null", "-subj", "/CN=probe.fixture",
        "-set_serial", "0x8081", "-days", "1",
        "-addext", "subjectAltName=DNS:probe.fixture,DNS:alt.fixture,IP:192.0.2.44",
    ])
    times = subprocess.check_output(["openssl", "x509", "-noout", "-dates"], input=pem).decode()
    start, end = (
        int(datetime.strptime(line.split("=", 1)[1], "%b %d %H:%M:%S %Y GMT")
            .replace(tzinfo=timezone.utc).timestamp())
        for line in times.splitlines()
    )
    return ssl.PEM_cert_to_DER_cert(pem.decode()), start, end


def expected(client_fields, timestamp, packet_count, **kwargs):
    return {
        "record_type": "tls", "txn_seq": 1,
        "ts": timestamp * 10**9, "resp_time_ms": packet_count - 1,
        "ingress_port": 0, "src_ip": CLIENT, "dst_ip": SERVER,
        "src_port": 40400, "dst_port": 443, "proto": 6,
        **client_fields, **kwargs,
    }


def fixtures():
    der, start, end = certificate()
    t = end + 1
    ch = client()
    c0, c1 = record(22, ch[:15]), record(22, ch[15:])
    sh = record(22, server() + handshake(11, vector(vector(der, 3), 3)))
    ccs_finished = record(20, b"\1") + record(22, b"opaque TLS 1.2 record")
    session12 = [(0, c0 + c1[:2]), (0, c1[2:]), (1, sh[:6]), (1, sh[6:]),
                 (0, ccs_finished), (1, ccs_finished)]
    app = record(23, b"opaque TLS 1.3 record")
    session13 = [(0, record(22, ch)), (1, record(22, server(True, True))),
                 (0, record(22, ch)), (1, record(22, server(True))),
                 (1, app), (0, app)]
    alert = [(0, record(22, ch)), (1, record(21, b"\2\x28"))]
    expected_db = {}
    for variant in range(5):
        is_ipv6 = variant == 4
        expected_db[f"sample-{variant + 1:02}.pcap"] = [expected(
            {}, 1, 1, txn_state="incomplete", tls_handshake_result="incomplete",
            src_ip="2001:db8::14" if is_ipv6 else f"192.0.2.{10 + variant}",
            dst_ip="2001:db8:1::24" if is_ipv6 else f"198.51.100.{20 + variant}",
            src_port=40000 + variant,
        )]
    client_fields = {
        "tls_sni": HOST.decode(), "tls_alpn": ["h2", "http/1.1"],
        "tls_ja3": hashlib.md5(b"771,4866-49195-4865,0-16-43-13-11-10,29-23,0").hexdigest(),
        "tls_ja4": "t13d0306h2_" + hashlib.sha256(b"1301,1302,c02b").hexdigest()[:12]
        + "_" + hashlib.sha256(b"000a,000b,000d,002b_0807,0403").hexdigest()[:12],
    }
    for suffix, frames, fields in [
        ("certificate", session12, dict(
            tls_version="TLS 1.2", tls_cipher="0xc02b", tls_resumed=False,
            tls_ja3s=hashlib.md5(b"771,49195,16").hexdigest(), tls_alpn=["h2"],
            tls_cert_subject="CN=probe.fixture", tls_cert_issuer="CN=probe.fixture",
            tls_cert_serial="8081", tls_cert_not_before=start * 10**9,
            tls_cert_not_after=end * 10**9, tls_cert_sha1=hashlib.sha1(der).hexdigest(),
            tls_cert_sha256=hashlib.sha256(der).hexdigest(),
            tls_cert_san=["probe.fixture", "alt.fixture", "192.0.2.44"],
            tls_cert_expired=True, tls_cert_self_signed=True, tls_cert_chain_len=1,
            tls_handshake_result="ok", txn_state="complete")),
        ("retry", session13, dict(
            tls_version="TLS 1.3", tls_cipher="0x1301", tls_resumed=True,
            tls_ja3s=hashlib.md5(b"771,4865,43-41").hexdigest(),
            tls_handshake_result="ok", txn_state="complete")),
        ("alert", alert, dict(tls_alert_code=40, tls_handshake_result="alert",
                              txn_state="complete")),
    ]:
        name = f"t33-{suffix}.pcap"
        capture(PROTOCOL / name, frames, t)
        expected_db[name] = [expected(client_fields, t, len(frames), **fields)]
    SEED.write_text(json.dumps(expected_db, indent=2, sort_keys=True) + "\n")


def fuzz_corpus(directory):
    directory.mkdir(parents=True, exist_ok=True)
    for path in sorted(PROTOCOL.glob("t33-*.pcap")):
        data = path.read_bytes()
        cursor = 24
        seed = bytearray()
        while cursor < len(data):
            size = struct.unpack_from("<I", data, cursor + 8)[0]
            frame = data[cursor + 16:cursor + 16 + size]
            direction = int(struct.unpack_from("!H", frame, 34)[0] == 443)
            seed += bytes([direction]) + vector(frame[54:])
            cursor += 16 + size
        (directory / path.stem).write_bytes(seed)
    (directory / "hello").write_bytes(b"\0" + vector(record(22, client())))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--generate", action="store_true")
    parser.add_argument("--fuzz-corpus", type=Path)
    args = parser.parse_args()
    if args.generate:
        fixtures()
    if args.fuzz_corpus:
        fuzz_corpus(args.fuzz_corpus)
