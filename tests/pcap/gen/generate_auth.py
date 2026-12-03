#!/usr/bin/env python3
"""生成项目自有 T39 认证 PCAP、独立期望话单及模糊测试种子。"""

import argparse
import hashlib
import ipaddress
import json
import struct
from pathlib import Path

from generate_samples import PCAP_ROOT, ethernet, udp_segment, write_pcap
from generate_smb import BASE, CLIENT, SERVER, Capture, nb, ntlm_auth, ntlm_challenge
from generate_smb import ntlm_negotiate, setup, setup_rsp

PORT = {"ldap": 389, "kerberos": 88, "ntlm": 445, "radius": 1812}


def tlv(tag, *parts):
    body = b"".join(parts)
    width = (len(body).bit_length() + 7) // 8
    size = bytes([len(body)]) if len(body) < 128 else bytes([0x80 | width]) + len(body).to_bytes(width, "big")
    return bytes([tag]) + size + body


def integer(n, tag=2):
    return tlv(tag, n.to_bytes((n.bit_length() + 8) // 8, "big"))


def ldap_bind(mid, dn, sasl=False):
    method = tlv(0xa3, tlv(4, b"GSS-SPNEGO"), tlv(4, b"synthetic-token")) if sasl else tlv(0x80, b"synthetic")
    return tlv(0x30, integer(mid), tlv(0x60, integer(3), tlv(4, dn.encode()), method))


def ldap_result(mid, result):
    return tlv(0x30, integer(mid), tlv(0x61, integer(result, 10), tlv(4), tlv(4)))


def ldap():
    dn = r"CN=Li\, Mei,OU=Lab,DC=example,DC=org"
    yield "bind", True, [
        (0, ldap_bind(1, dn), 1), (1, ldap_result(1, 0), 2),
        (0, ldap_bind(2, "bob@example.org"), 3), (1, ldap_result(2, 49), 0),
        (0, ldap_bind(3, "EXAMPLE\\sam"), 0),
    ], [
        (0, 1, dict(auth_user="Li, Mei", auth_domain="example.org", auth_service=dn, auth_result="success")),
        (2, 3, dict(auth_user="bob", auth_domain="example.org", auth_service="bob@example.org",
                    auth_result="failed", auth_fail_reason="invalid_credentials")),
        (4, None, dict(auth_user="sam", auth_domain="EXAMPLE", auth_service="EXAMPLE\\sam")),
    ]
    yield "sasl", True, [
        (0, ldap_bind(1, "alice@example.org", True), 0), (1, ldap_result(1, 14), 0),
        (0, ldap_bind(2, "", True), 0), (1, ldap_result(2, 0), 0),
    ], [(0, 3, dict(auth_user="alice", auth_domain="example.org", auth_service="alice@example.org",
                    auth_result="success"))]


def ctx(index, part):
    return tlv(0xa0 + index, part)


def krb_str(text):
    return tlv(0x1b, text.encode())


def principal(*names):
    return tlv(0x30, ctx(0, integer(1 if len(names) == 1 else 2)), ctx(1, tlv(0x30, *map(krb_str, names))))


def krb_request(kind, service, user=None):
    cname = ctx(1, principal(user)) if user else b""
    body = tlv(0x30, ctx(0, tlv(3, bytes(5))), cname, ctx(2, krb_str("EXAMPLE.ORG")),
               ctx(3, principal(*service)), ctx(5, tlv(0x18, b"20300102000000Z")),
               ctx(7, integer(1234)), ctx(8, tlv(0x30, integer(18), integer(17))))
    return tlv(0x60 + kind, tlv(0x30, ctx(1, integer(5)), ctx(2, integer(kind)), ctx(4, body)))


def krb_reply(kind, service, user, etype=18, cipher_size=48):
    enc = tlv(0x30, ctx(0, integer(etype)), ctx(2, tlv(4, bytes(cipher_size))))
    ticket = tlv(0x61, tlv(0x30, ctx(0, integer(5)), ctx(1, krb_str("EXAMPLE.ORG")),
                           ctx(2, principal(*service)), ctx(3, enc)))
    return tlv(0x60 + kind, tlv(0x30, ctx(0, integer(5)), ctx(1, integer(kind)),
                                ctx(3, krb_str("EXAMPLE.ORG")), ctx(4, principal(user)),
                                ctx(5, ticket), ctx(6, enc)))


def krb_error(code, service):
    return tlv(0x7e, tlv(0x30, ctx(0, integer(5)), ctx(1, integer(30)),
                          ctx(4, tlv(0x18, b"20260102000000Z")), ctx(5, integer(0)),
                          ctx(6, integer(code)), ctx(9, krb_str("EXAMPLE.ORG")),
                          ctx(10, principal(*service))))


def krb_tcp(data):
    return struct.pack("!I", len(data)) + data


def kerberos():
    tgt = ("krbtgt", "EXAMPLE.ORG")
    http = ("HTTP", "app.example.org")
    real = dict(auth_domain="EXAMPLE.ORG")
    yield "as-tcp", True, [
        (0, krb_tcp(krb_request(10, tgt, "alice")), 5),
        (1, krb_tcp(krb_error(25, tgt)), 3),
        (0, krb_tcp(krb_request(10, tgt, "alice")), 0),
        (1, krb_tcp(krb_reply(11, tgt, "alice")), 11),
    ], [
        (0, 1, dict(real, auth_user="alice", auth_service="krbtgt/EXAMPLE.ORG",
                    auth_etype="aes256-cts-hmac-sha1-96", auth_result="failed", auth_fail_reason="preauth_required")),
        (2, 3, dict(real, auth_user="alice", auth_service="krbtgt/EXAMPLE.ORG",
                    auth_etype="aes256-cts-hmac-sha1-96", auth_result="success")),
    ]
    yield "tgs-udp", False, [(0, krb_request(12, http), 0), (1, krb_reply(13, http, "bob", 19), 0)], [
        (0, 1, dict(real, auth_user="bob", auth_service="HTTP/app.example.org",
                    auth_etype="aes128-cts-hmac-sha256-128", auth_result="success")),
    ]


    ldap_service = ("ldap", "app.example.org")
    yield "oversized-tgs-reply", True, [
        (0, krb_tcp(krb_request(10, tgt, "carol")), 0),
        (0, krb_tcp(krb_request(12, http)), 0),
        (0, krb_tcp(krb_request(12, ldap_service)), 0),
        (1, krb_tcp(krb_reply(13, http, "alice", cipher_size=8192)), 1200),
        (1, krb_tcp(krb_reply(13, ldap_service, "bob", 19)), 0),
        (1, krb_tcp(krb_reply(11, tgt, "carol")), 0),
    ], [
        (1, 3, dict(real, txn_state="incomplete", auth_service="HTTP/app.example.org",
                    auth_etype="aes256-cts-hmac-sha1-96")),
        (2, 4, dict(real, auth_user="bob", auth_service="ldap/app.example.org",
                    auth_etype="aes128-cts-hmac-sha256-128", auth_result="success")),
        (0, 5, dict(real, auth_user="carol", auth_service="krbtgt/EXAMPLE.ORG",
                    auth_etype="aes256-cts-hmac-sha1-96", auth_result="success")),
    ]


def ntlm():
    token = tlv(0xa1, tlv(0x30, tlv(0xa2, tlv(4, ntlm_auth("张三", "LAB", "HOST")))))
    yield "smb-session-setup", True, [
        (0, nb(setup(1, ntlm_negotiate())), 0),
        (1, nb(setup_rsp(1, 7, 0xc0000016, token=ntlm_challenge())), 0),
        (0, nb(setup(2, token, 7)), 3), (1, nb(setup_rsp(2, 7)), 2),
        (0, nb(setup(3, ntlm_auth("sam", "HQ", "HOST", False))), 31),
        (1, nb(setup_rsp(3, 0, 0xc000006d)), 0),
    ], [
        (2, 3, dict(auth_user="张三", auth_domain="LAB", auth_result="success")),
        (4, 5, dict(auth_user="sam", auth_domain="HQ", auth_result="failed", auth_fail_reason="logon_failure")),
    ]


    yield "smb-guest-fallback", True, [
        (0, nb(setup(1, ntlm_negotiate())), 0),
        (1, nb(setup_rsp(1, 7, 0xc0000016, token=ntlm_challenge())), 0),
        (0, nb(setup(2, token, 7)), 0), (1, nb(setup_rsp(2, 7, flags=1)), 0),
    ], [(2, 3, dict(auth_user="张三", auth_domain="LAB", auth_result="failed",
                    auth_fail_reason="guest_fallback"))]


def avp(kind, value):
    return bytes([kind, len(value) + 2]) + value


def rad(code, ident, *avps, authenticator=bytes(16)):
    body = authenticator + b"".join(avps)
    return struct.pack("!BBH", code, ident, 4 + len(body)) + body


def radius():
    state = avp(24, b"local-test-state")
    mac = avp(31, b"02-00-00-00-00-01")
    yield "access", False, [
        (0, rad(1, 5, avp(1, b"alice@lab.example"), mac), 0), (1, rad(11, 5, state), 0),
        (0, rad(1, 6, state), 0), (1, rad(2, 6, avp(8, bytes([203, 0, 113, 10]))) + bytes(3), 0),
        (0, rad(1, 7, avp(1, b"LAB\\bob")), 0), (1, rad(3, 7), 0),
        (0, rad(1, 8, avp(1, b"pending")), 0),
    ], [
        (0, 3, dict(auth_user="alice", auth_domain="lab.example", auth_calling_station="02-00-00-00-00-01",
                    auth_framed_ip="203.0.113.10", auth_result="success")),
        (4, 5, dict(auth_user="bob", auth_domain="LAB", auth_result="failed", auth_fail_reason="access_reject")),
        (6, None, dict(auth_user="pending")),
    ]


    alice = rad(1, 5, avp(1, b"alice"), authenticator=b"\x01" * 16)
    challenge = rad(11, 5, state, authenticator=b"\x11" * 16)
    yield "challenge-id-reuse", False, [
        (0, alice, 0), (1, challenge, 0), (0, alice, 0),
        (0, rad(1, 5, avp(1, b"bob"), authenticator=b"\x02" * 16), 0),
        (1, challenge, 0), (1, rad(3, 5), 0),
        (0, rad(1, 5, state, authenticator=b"\x03" * 16), 0),
        (1, rad(2, 5), 0),
    ], [
        (3, 5, dict(auth_user="bob", auth_result="failed", auth_fail_reason="access_reject")),
        (0, 7, dict(auth_user="alice", auth_result="success")),
    ]


class DatagramCapture(Capture):
    def send(self, direction, data, split=0):
        assert not split
        src, dst = (41000, self.port) if direction == 0 else (self.port, 41000)
        ips = (CLIENT, SERVER) if direction == 0 else (SERVER, CLIENT)
        l4 = udp_segment(src, dst, data)
        l3 = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(l4), 1, 0x4000, 64, 17, 0,
                         *(ipaddress.ip_address(a).packed for a in ips))
        self.frames.append(ethernet(l3 + l4))

    def close(self):
        return len(self.frames) - 1

    def generic(self):
        yield dict(src_ip=CLIENT, dst_ip=SERVER, src_port=41000, dst_port=self.port,
                   protocol="UDP", packets=len(self.frames))


def jsonl(path, rows):
    path.write_text("".join(json.dumps(r, ensure_ascii=False, sort_keys=True) + "\n" for r in rows),
                    encoding="utf-8")


def generate(corpus, manifest):
    for example in (ldap, kerberos, ntlm, radius):
        proto = example.__name__
        root = PCAP_ROOT / "protocols" / proto
        out = PCAP_ROOT / "expected" / "protocols" / proto
        target = corpus / proto if corpus else None
        for directory in ([target] if target else [root, out]):
            directory.mkdir(parents=True, exist_ok=True)
        for name, tcp, messages, records in example():
            if target:
                for split in (0, 2):
                    seed = b"".join(struct.pack("!BH", d | split | (4 if not tcp else 0), len(data)) + data
                                    for d, data, _ in messages)
                    (target / f"{name}-{split}").write_bytes(seed)
                continue
            cap = Capture(port=PORT[proto]) if tcp else DatagramCapture(port=PORT[proto])
            if tcp:
                cap.send(0, flags=2)
                cap.send(1, flags=0x12)
            ends = []
            for direction, data, chunk in messages:
                cap.send(direction, data, split=chunk)
                ends.append(len(cap.frames) - 1)
            last = cap.close()
            name_pcap = root / f"{name}.pcap"
            write_pcap(name_pcap, cap.frames)
            jsonl(out / f"{name}.pcap.jsonl", cap.generic())
            rows = []
            for i, (request, reply, fields) in enumerate(records, 1):
                end = last if reply is None else ends[reply]
                row = dict(record_type="auth", session_id="0000000000000001", schema_version="1.0.0",
                           txn_seq=i, txn_state="incomplete" if reply is None else "complete",
                           ts=BASE + end * 1000000, auth_proto=proto, src_ip=CLIENT, dst_ip=SERVER,
                           src_port=41000, dst_port=PORT[proto], proto=6 if tcp else 17)
                if reply is not None and "auth_result" in fields:
                    row["resp_time_ms"] = end - ends[request]
                row.update(fields)
                rows.append(row)
            jsonl(out / f"{name}.auth.jsonl", rows)
            if manifest:
                print(f"- file: tests/pcap/protocols/{proto}/{name}.pcap\n"
                      f"  kind: protocol\n  category: {proto}\n  name: T39 {proto} {name}\n"
                      "  source: 本项目 Python 标准库合成样本\n"
                      "  source_url: https://github.com/dayao307/probe/blob/feature/T39-part1/tests/pcap/gen/generate_auth.py\n"
                      "  license: 项目自有\n"
                      f"  sha256: {hashlib.sha256(name_pcap.read_bytes()).hexdigest()}\n"
                      f"  size_bytes: {name_pcap.stat().st_size}\n"
                      "  expected_points: 认证身份、事务状态与应答结果")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--fuzz-corpus", type=Path)
    parser.add_argument("--manifest", action="store_true")
    args = parser.parse_args()
    generate(args.fuzz_corpus, args.manifest)
