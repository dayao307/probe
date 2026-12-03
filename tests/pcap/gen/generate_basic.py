#!/usr/bin/env python3
"""生成项目自有 T39 DHCP 和基础协议 PCAP、期望话单和 fuzz 种子。"""

import argparse
import hashlib
import ipaddress
import struct
from pathlib import Path

from generate_auth import integer, jsonl, tlv
from generate_samples import PCAP_ROOT, ethernet, udp_segment, write_pcap

BASE = 1700000000000000000
CLIENT, SERVER = "192.0.2.10", "198.51.100.20"
CLIENT6, SERVER6 = "2001:db8::10", "2001:db8:1::20"
PROTOS = ("dhcp", "arp", "icmp", "ntp", "snmp")
MAC = "02:00:00:00:00:02"
ALT_MAC = "02:00:00:00:00:03"
PORT = {"dhcp": (68, 67), "ntp": (41000, 123), "snmp": (41000, 161)}
SRC = "https://github.com/dayao307/probe/blob/feature/T39-part2/tests/pcap/gen/generate_basic.py"


def ip(text):
    return ipaddress.ip_address(text).packed


def frame(proto, response, data, v6, broadcast_replies=False):
    if proto == "arp":
        return ethernet(data, 0x0806)
    a, b = (CLIENT6, SERVER6) if v6 else (CLIENT, SERVER)
    src, dst = (b, a) if response else (a, b)
    broadcast = response and broadcast_replies
    if broadcast:
        dst = "255.255.255.255"
    if proto == "icmp":
        l4 = 58 if v6 else 1
    else:
        l4 = 17
        ports = PORT[proto][::-1] if response else PORT[proto]
        data = udp_segment(*ports, data)
    if v6:
        header = struct.pack("!IHBB16s16s", 6 << 28, len(data), l4, 64, ip(src), ip(dst))
        return ethernet(header + data, 0x86DD)
    header = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(data), 1, 0x4000, 64, l4, 0,
                         ip(src), ip(dst))
    packet = ethernet(header + data)
    return b"\xff" * 6 + packet[6:] if broadcast else packet


def dhcp_msg(kind, xid, opts=b"", *, info=False):
    hdr = bytearray(240)
    hdr[:3] = bytes((2 if kind in (5, 6) else 1, 1, 6))
    hdr[4:8] = struct.pack("!I", xid)
    hdr[28:34] = bytes.fromhex(MAC.replace(":", ""))
    hdr[236:240] = bytes.fromhex("63825363")
    if info:
        hdr[12:16] = ip(CLIENT)
    elif kind == 5:
        hdr[16:20] = ip("203.0.113.11")
    return bytes(hdr) + bytes((53, 1, kind)) + opts + b"\xff"


def dhcp():
    yield "lease", False, [
        (0, dhcp_msg(3, 1, b"\x0c\x06sensor\x3c\x04test")),
        (1, dhcp_msg(5, 1, b"\x33\x04\0\0\x0e\x10")),
        (0, dhcp_msg(3, 2)), (1, dhcp_msg(6, 2)),
        (0, dhcp_msg(8, 3, info=True)), (1, dhcp_msg(5, 3, info=True)),
        (1, dhcp_msg(5, 3, info=True)),
    ], [
        (0, 1, dict(dhcp_msg_type="ACK", dhcp_client_mac=MAC, dhcp_assigned_ip="203.0.113.11",
                    dhcp_hostname="sensor", dhcp_vendor_class="test", dhcp_lease_s=3600)),
        (2, 3, dict(dhcp_msg_type="NAK", dhcp_client_mac=MAC)),
    ]
    yield "broadcast-replies", False, [
        (0, dhcp_msg(3, 1)), (1, dhcp_msg(5, 1, b"\x33\x04\0\0\x0e\x10")),
        (0, dhcp_msg(3, 2)), (1, dhcp_msg(6, 2)),
    ], [
        (0, 1, dict(dhcp_msg_type="ACK", dhcp_client_mac=MAC, dhcp_assigned_ip="203.0.113.11",
                    dhcp_lease_s=3600)),
        (2, 3, dict(dhcp_msg_type="NAK", dhcp_client_mac=MAC)),
    ], dict(broadcast_replies=True)


def arp_msg(mac):
    return struct.pack("!HHBBH6s4s6s4s", 1, 0x0800, 6, 4, 1, bytes.fromhex(mac.replace(":", "")),
                       ip(CLIENT), bytes(6), ip(SERVER))


def arp():
    yield "mapping-change", False, [(0, arp_msg(MAC)), (0, arp_msg(MAC)), (0, arp_msg(ALT_MAC))], [
        (None, 0, dict(arp_ip=CLIENT, arp_mac=MAC)),
        (None, 2, dict(arp_ip=CLIENT, arp_mac=ALT_MAC, arp_prev_mac=MAC)),
    ]
    yield "qinq", False, [(0, arp_msg(MAC))], [
        (None, 0, dict(arp_ip=CLIENT, arp_mac=MAC, vlan_id=[257, 0])),
    ], dict(vlans=(257, 0))


def icmp():
    for v6 in (False, True):
        req, rsp = (128, 129) if v6 else (8, 0)
        pack = lambda kind, ident: struct.pack("!BBHHH", kind, 0, 0, ident, 1)
        yield "echo6" if v6 else "echo4", v6, [
            (0, pack(req, 1)), (1, pack(rsp, 2)), (1, pack(rsp, 1))
        ], [(0, 2, dict(icmp_type=rsp, icmp_code=0))]


def ntp_msg(reply, mark):
    msg = bytearray(48)
    msg[0] = 0x24 if reply else 0x23
    msg[1] = 2 if reply else 0
    struct.pack_into("!Q", msg, 24 if reply else 40, mark)
    if reply:
        struct.pack_into("!QQ", msg, 32, 2 << 32, 3 << 32)
    return bytes(msg)


def ntp():
    yield "client-server", False, [
        (0, ntp_msg(False, 1)), (1, ntp_msg(True, 2)), (1, ntp_msg(True, 1)),
        (0, ntp_msg(False, 0)), (1, ntp_msg(True, 0)),
    ], [(0, 2, dict(ntp_version=4, ntp_mode=4, ntp_stratum=2)),
        (3, 4, dict(ntp_version=4, ntp_mode=4, ntp_stratum=2))]


def snmp_pdu(response, oid_count=1):
    varbind = tlv(0x30, tlv(6, b"\x2b\x06\x01\x02\x01\x01\x01\x00"), tlv(5))
    return tlv(0xA2 if response else 0xA0, integer(7), integer(0), integer(0),
               tlv(0x30, varbind * oid_count))


def snmp_usm(response, encrypted):
    flags = (0 if response else 4) | (3 if encrypted else 0)
    engine = tlv(4, b"\x80\x00\x00\x00\x01")
    header = tlv(0x30, integer(23), integer(1400), tlv(4, bytes([flags])), integer(3))
    usm = tlv(4, tlv(0x30, engine, integer(5), integer(12), tlv(4, b"observer"),
                     tlv(4, bytes(12) if encrypted else b""),
                     tlv(4, bytes(8) if encrypted else b"")))
    data = tlv(4, bytes(64)) if encrypted else tlv(0x30, engine, tlv(4), snmp_pdu(response))
    return tlv(0x30, integer(3), header, usm, data)


def snmp():
    oid = "1.3.6.1.2.1.1.1.0"
    for version, name, count in ((0, "v1", 1), (1, "v2c", 17)):
        messages = [(i, tlv(0x30, integer(version), tlv(4, b"synthetic"), snmp_pdu(i, count)))
                    for i in (0, 1)]
        expected = dict(snmp_version=name, snmp_community="***", snmp_pdu_type="response",
                        snmp_oids=[oid] * min(count, 16))
        if count > 16:
            expected["snmp_oids_truncated"] = True
        yield name, False, messages, [(0, 1, expected)]
    for encrypted in (False, True):
        yield "v3-priv" if encrypted else "v3", False, [(i, snmp_usm(i, encrypted)) for i in (0, 1)], [
            (0, 1, dict(snmp_version="v3", snmp_pdu_type="encrypted" if encrypted else "response",
                        snmp_oids=[] if encrypted else [oid])),
        ]


def expected_record(proto, seq, req, rsp, fields, v6):
    row = dict(record_type="dhcp" if proto == "dhcp" else "basic", schema_version="1.0.0",
               ingress_port=0, txn_seq=seq, txn_state="complete", ts=BASE + rsp * 1000000)
    if proto != "dhcp":
        row["basic_proto"] = proto
    if proto != "arp":
        row.update(src_ip=CLIENT6 if v6 else CLIENT, dst_ip=SERVER6 if v6 else SERVER,
                   proto=(58 if v6 else 1) if proto == "icmp" else 17, resp_time_ms=rsp - req)
    if proto in PORT:
        row.update(src_port=PORT[proto][0], dst_port=PORT[proto][1])
    row.update(fields)
    return row


def generic(proto, n, v6, broadcast_replies):
    if proto == "arp":
        return []
    ports = PORT.get(proto, (0, 0))
    src, dst = sorted((CLIENT6, SERVER6) if v6 else (CLIENT, SERVER))
    if broadcast_replies:
        return [
            dict(src_ip=src, dst_ip=dst, src_port=ports[0], dst_port=ports[1],
                 packets=n // 2, protocol="UDP"),
            dict(src_ip=dst, dst_ip="255.255.255.255", src_port=ports[1], dst_port=ports[0],
                 packets=n // 2, protocol="UDP"),
        ]
    return [dict(src_ip=src, dst_ip=dst,
                 src_port=ports[0], dst_port=ports[1], packets=n,
                 protocol=("ICMPv6" if v6 else "ICMP") if proto == "icmp" else "UDP")]


def generate(corpus, manifest):
    for example in (dhcp, arp, icmp, ntp, snmp):
        proto = example.__name__
        capture = PCAP_ROOT / "protocols" / proto
        out = PCAP_ROOT / "expected" / "protocols" / proto
        if corpus:
            corpus.mkdir(parents=True, exist_ok=True)
        else:
            for n in range(1, 6):
                expected = []
                if proto == "arp":
                    expected = [expected_record(proto, 1, None, 0,
                                dict(arp_ip=f"192.0.2.{9+n}", arp_mac=MAC), False)]
                jsonl(out / f"sample-{n:02d}.basic.jsonl", expected)
        for name, v6, messages, records, *fixture_options in example():
            if corpus:
                seed = bytes([PROTOS.index(proto)]) + b"".join(
                    struct.pack("!BH", direction, len(data)) + data for direction, data in messages)
                (corpus / f"{proto}-{name}").write_bytes(seed)
                continue
            path = capture / f"{name}.pcap"
            options = fixture_options[0] if fixture_options else {}
            vlans = options.get("vlans", ())
            broadcast_replies = options.get("broadcast_replies", False)
            packets = []
            for direction, data in messages:
                packet = frame(proto, direction, data, v6, broadcast_replies)
                for vlan in reversed(vlans):
                    packet = packet[:12] + struct.pack("!HH", 0x8100, vlan) + packet[12:]
                packets.append(packet)
            write_pcap(path, packets)
            jsonl(out / f"{name}.pcap.jsonl", generic(proto, len(messages), v6, broadcast_replies))
            jsonl(out / f"{name}.basic.jsonl", [
                expected_record(proto, seq, req, rsp, fields, v6)
                for seq, (req, rsp, fields) in enumerate(records, 1)])
            if manifest:
                print(f"- file: tests/pcap/protocols/{proto}/{name}.pcap\n"
                      f"  kind: protocol\n  category: {proto}\n  name: T39 {proto} {name}\n"
                      f"  source: 本项目 Python 标准库合成样本\n  source_url: {SRC}\n"
                      f"  license: 项目自有\n  sha256: {hashlib.sha256(path.read_bytes()).hexdigest()}\n"
                      f"  size_bytes: {path.stat().st_size}\n  expected_points: {', '.join(records[0][2])}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", action="store_true")
    parser.add_argument("--fuzz-corpus", type=Path)
    args = parser.parse_args()
    generate(args.fuzz_corpus, args.manifest)
