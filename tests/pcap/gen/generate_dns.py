#!/usr/bin/env python3
"""生成 T32 的合成 PCAP、独立预期话单及可选模糊测试语料。"""

import argparse
import ipaddress
import json
import struct
from pathlib import Path

from generate_samples import PCAP_ROOT, dns_query, ethernet, udp_segment, write_pcap

BASE = 1700000000000000000
CLIENT = "192.0.2.10"
SERVER = "198.51.100.20"


def labels(name):
    return b"".join(bytes((len(p),)) + p.encode("ascii") for p in name.split(".")) + b"\0"


def query(trans_id, name):
    return struct.pack("!6H", trans_id, 0x100, 1, 0, 0, 0) + labels(name) + b"\0\1\0\1"


def response(req, items):
    prefix = req[:2] + struct.pack("!5H", 0x8180, 1, len(items), 0, 0) + req[12:]
    return prefix + b"".join(
        b"\xc0\x0c" + struct.pack("!HHIH", t, 1, ttl, len(raw)) + raw
        for t, _, ttl, raw, _ in items
    )


def frame(proto, data, direction, seq=0):
    src, dst = (40000, 53) if direction == 0 else (53, 40000)
    ips = (CLIENT, SERVER) if direction == 0 else (SERVER, CLIENT)
    if proto == 17:
        segment = udp_segment(src, dst, data)
    else:
        segment = struct.pack("!HHIIHHHH", src, dst, seq, 1, 0x5018, 4096, 0, 0) + data
    ip = struct.pack(
        "!BBHHHBBH4s4s", 0x45, 0, len(segment) + 20, 1, 0x4000, 64, proto, 0,
        *(ipaddress.ip_address(addr).packed for addr in ips),
    )
    return ethernet(ip + segment)


def record(trans_id, name, seq, ts, transport, items=None, delay=None, retrans=0):
    complete = items is not None
    d = dict(
        record_type="dns", schema_version="1.0.0", txn_seq=seq,
        session_id=f"{1 if transport == 'udp' else 2:016x}",
        txn_state="complete" if complete else "incomplete", ts=ts,
        dns_trans_id=trans_id, dns_qname=name, dns_qtype="A", dns_qclass="IN",
        dns_rcode="NOERROR" if complete else "", dns_flags=["rd", "ra"] if complete else ["rd"],
        dns_answers=[
            json.dumps(dict(type=t, data=data, ttl=ttl), separators=(",", ":"))
            for _, t, ttl, _, data in (items or [])
        ],
        dns_answer_ips=[data for t, _, _, _, data in (items or []) if t in (1, 28)],
        dns_transport=transport, dns_retrans=retrans, dns_unanswered=False,
    )
    if complete:
        d["resp_time_ms"] = delay
    return d


def write_jsonl(path, records):
    path.write_text("".join(json.dumps(r, separators=(",", ":")) + "\n" for r in records))


def generate(corpus):
    dns_samples = PCAP_ROOT / "protocols" / "dns"
    baseline = PCAP_ROOT / "expected" / "protocols" / "dns"
    items = [
        (1, "A", 10, ipaddress.ip_address("192.0.2.7").packed, "192.0.2.7"),
        (28, "AAAA", 20, ipaddress.ip_address("2001:db8::7").packed, "2001:db8::7"),
        (5, "CNAME", 30, b"\x05alias\xc0\x10", "alias.test"),
        (2, "NS", 40, labels("ns.test"), "ns.test"),
        (15, "MX", 50, b"\x00\x0a" + labels("mail.test"), "10 mail.test"),
        (16, "TXT", 60, b"\x03foo\x03bar", '"foo" "bar"'),
        (12, "PTR", 70, labels("host.test"), "host.test"),
        (6, "SOA", 80, labels("ns.test") + labels("admin.test") + struct.pack("!5I", 1, 2, 3, 4, 5),
         "ns.test admin.test 1 2 3 4 5"),
        (33, "SRV", 90, struct.pack("!3H", 1, 2, 443) + labels("srv.test"), "1 2 443 srv.test"),
        (257, "CAA", 100, b"\0\5issueca.test", "0 issue ca.test"),
        (65, "HTTPS", 110, b"\0\1" + labels("svc.test") + b"\0\3\0\2\x01\xbb",
         "1 svc.test key3=01bb"),
        (65280, "TYPE65280", 120, b"\x00\xff", r"\# 2 00ff"),
    ]
    req = query(100, "www.test")
    res = response(req, items)
    q2 = query(200, "tcp.test")
    r2 = response(q2, items[:2])
    tq, tr = [struct.pack("!H", len(m)) + m for m in (q2, r2)]
    parts = [
        frame(17, req, 0), frame(17, req, 0), frame(17, res, 1),
        frame(6, tq[:1], 0, 100), frame(6, tq[8:], 0, 108), frame(6, tq[1:8], 0, 101),
        frame(6, tr[:3], 1, 200), frame(6, tr[3:], 1, 203),
    ]
    if corpus is None:
        write_pcap(dns_samples / "transactions.pcap", parts)
        write_jsonl(baseline / "transactions.pcap.jsonl", [
            dict(src_ip=CLIENT, dst_ip=SERVER, src_port=40000, dst_port=53, protocol="TCP", packets=5),
            dict(src_ip=CLIENT, dst_ip=SERVER, src_port=40000, dst_port=53, protocol="UDP", packets=3),
        ])
        write_jsonl(baseline / "transactions.dns.jsonl", [
            record(100, "www.test", 1, BASE + 2000000, "udp", items, 2, 1),
            record(200, "tcp.test", 1, BASE + 7000000, "tcp", items[:2], 2),
        ])
        for i in range(1, 6):
            write_jsonl(baseline / f"sample-{i:02}.dns.jsonl",
                        [record(i, f"sample{i}.test", 1, BASE, "udp")])
    else:
        corpus.mkdir(parents=True, exist_ok=True)
        for i, data in enumerate([req, res, q2, r2, dns_query(0)]):
            (corpus / f"udp-{i}").write_bytes(bytes((int(i in (1, 3)) << 1,)) + data)
        (corpus / "tcp-query").write_bytes(b"\x01" + tq)
        (corpus / "tcp-response").write_bytes(b"\x03" + tr)
        seed = query(23, "a.test")
        (corpus / "udp-paired").write_bytes(b"\x02" + response(seed, items[:2]))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--fuzz-corpus", type=Path)
    generate(parser.parse_args().fuzz_corpus)
