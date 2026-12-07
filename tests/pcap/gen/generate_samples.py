#!/usr/bin/env python3
"""生成离线回归用协议、攻击和畸形输入样本。"""

import hashlib
import ipaddress
import subprocess
import struct
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[3]
PCAP_ROOT = ROOT / "tests" / "pcap"
GENERATOR_URL = (
    "https://github.com/dayao307/probe/blob/feature/T13-testdata/"
    "tests/pcap/gen/generate_samples.py"
)

PROTOCOLS = [
    ("http-1x", "HTTP/1.x"),
    ("dns", "DNS"),
    ("tls-ssl", "TLS/SSL"),
    ("smtp", "SMTP"),
    ("pop3", "POP3"),
    ("imap", "IMAP"),
    ("ftp", "FTP"),
    ("tftp", "TFTP"),
    ("smb-cifs", "SMB/CIFS"),
    ("ssh", "SSH"),
    ("telnet", "Telnet"),
    ("rdp", "RDP"),
    ("vnc", "VNC"),
    ("dhcp", "DHCP"),
    ("arp", "ARP"),
    ("icmp", "ICMP"),
    ("ntp", "NTP"),
    ("snmp", "SNMP"),
]

ATTACKS = [
    ("vulnerability-exploitation", "漏洞利用"),
    ("sql-injection", "SQL 注入"),
    ("xss", "跨站脚本（XSS）"),
    ("command-injection", "命令注入"),
    ("file-inclusion", "文件包含"),
    ("webshell", "WebShell"),
    ("trojan-c2", "木马远控"),
    ("worm", "蠕虫"),
    ("scanning", "扫描探测"),
    ("brute-force", "暴力破解"),
    ("cryptomining", "挖矿"),
    ("dos-ddos", "DoS/DDoS"),
]


def ethernet(payload, ethertype=0x0800, variant=0):
    destination = bytes.fromhex("020000000001")
    source = bytes.fromhex(f"0200000000{variant + 2:02x}")
    return struct.pack("!6s6sH", destination, source, ethertype) + payload


def tcp_segment(source_port, destination_port, payload, flags=0x18):
    header = struct.pack(
        "!HHIIHHHH",
        source_port,
        destination_port,
        1,
        0,
        (5 << 12) | flags,
        64240,
        0,
        0,
    )
    return header + payload


def udp_segment(source_port, destination_port, payload):
    return struct.pack("!HHHH", source_port, destination_port, len(payload) + 8, 0) + payload


def ipv4_packet(protocol, transport, variant, *, src_variant=None, dst_variant=None):
    src = variant if src_variant is None else src_variant
    dst = variant if dst_variant is None else dst_variant
    source = ipaddress.IPv4Address(f"192.0.2.{10 + src}").packed
    destination = ipaddress.IPv4Address(f"198.51.100.{20 + dst}").packed
    header = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        len(transport) + 20,
        variant + 1,
        0x4000,
        64,
        protocol,
        0,
        source,
        destination,
    )
    return ethernet(header + transport, variant=variant)


def ipv6_packet(next_header, transport, variant):
    source = ipaddress.IPv6Address(f"2001:db8::{10 + variant}").packed
    destination = ipaddress.IPv6Address(f"2001:db8:1::{20 + variant}").packed
    header = struct.pack("!IHBB16s16s", 6 << 28, len(transport), next_header, 64, source, destination)
    return ethernet(header + transport, ethertype=0x86DD, variant=variant)


def write_pcap(path, packets, interval_ms=0):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("wb") as capture:
        capture.write(struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for index, packet in enumerate(packets):
            seconds, ms = divmod(index * interval_ms, 1000)
            capture.write(struct.pack("<IIII", 1 + seconds, 1000 * ms, len(packet), len(packet)))
            capture.write(packet)


def dns_query(variant):
    name = f"sample{variant + 1}.test"
    labels = b"".join(bytes([len(label)]) + label.encode() for label in name.split("."))
    return struct.pack("!HHHHHH", variant + 1, 0x0100, 1, 0, 0, 0) + labels + b"\0" + b"\0\x01\0\x01"


def dhcp_request(variant):
    bootp = bytearray(240)
    bootp[0:3] = bytes((1, 1, 6))
    bootp[4:8] = struct.pack("!I", variant + 1)
    bootp[10:12] = b"\x80\x00"
    bootp[28:34] = bytes.fromhex("020000000001")
    bootp[236:240] = bytes.fromhex("63825363")
    return bytes(bootp) + b"\x35\x01\x01\x37\x02\x01\x03\xff"


def protocol_frame(category, variant):
    tcp = {
        "http-1x": (40000 + variant, 80, f"GET /sample-{variant + 1} HTTP/1.1\r\nHost: example.test\r\n\r\n".encode()),
        "tls-ssl": (40000 + variant, 443, b"\x16\x03\x03\x00\x04\x01\x00\x00\x00"),
        "smtp": (40000 + variant, 25, b"EHLO example.test\r\n"),
        "pop3": (40000 + variant, 110, b"USER probe\r\n"),
        "imap": (40000 + variant, 143, b"A001 CAPABILITY\r\n"),
        "ftp": (40000 + variant, 21, b"USER probe\r\n"),
        "smb-cifs": (40000 + variant, 445, b"\xfeSMB" + bytes(60)),
        "ssh": (40000 + variant, 22, b"SSH-2.0-OpenSSH_9.6\r\n"),
        "telnet": (40000 + variant, 23, b"\xff\xfb\x01probe\r\n"),
        "rdp": (40000 + variant, 3389, b"\x03\x00\x00\x13\x0e\xe0\x00\x00\x00\x00\x00\x01\x00\x08\x00\x03\x00\x00\x00"),
        "vnc": (40000 + variant, 5900, b"RFB 003.008\n"),
        "tftp": None,
        "dhcp": None,
        "arp": None,
        "icmp": None,
        "ntp": None,
        "snmp": None,
        "dns": None,
    }
    if category == "arp":
        arp = struct.pack(
            "!HHBBH6s4s6s4s",
            1,
            0x0800,
            6,
            4,
            1,
            bytes.fromhex("020000000002"),
            ipaddress.IPv4Address(f"192.0.2.{10 + variant}").packed,
            bytes(6),
            ipaddress.IPv4Address(f"192.0.2.{1 + variant}").packed,
        )
        return ethernet(arp, ethertype=0x0806, variant=variant)
    if category == "icmp":
        message = struct.pack("!BBHHH", 8, 0, 0, variant + 1, 1) + b"probe"
        return ipv4_packet(1, message, variant)
    if category == "tftp":
        return ipv4_packet(17, udp_segment(40000 + variant, 69, b"\x00\x01sample.bin\x00octet\x00"), variant)
    if category == "dhcp":
        return ipv4_packet(17, udp_segment(68, 67, dhcp_request(variant)), variant)
    if category == "dns":
        return ipv4_packet(17, udp_segment(40000 + variant, 53, dns_query(variant)), variant)
    if category == "ntp":
        message = bytes((0x23,)) + bytes(47)
        return ipv4_packet(17, udp_segment(40000 + variant, 123, message), variant)
    if category == "snmp":
        request_id = bytes((variant + 1,))
        message = bytes.fromhex("302902010004067075626c6963a01c0201") + request_id + bytes.fromhex(
            "0201000201003011300f060b2b060102010101000500"
        )
        return ipv4_packet(17, udp_segment(40000 + variant, 161, message), variant)
    if category == "ftp" or category in {"http-1x", "tls-ssl", "smtp", "pop3", "imap", "smb-cifs",
                                         "ssh", "telnet", "rdp", "vnc"}:
        source_port, destination_port, payload = tcp[category]
        segment = tcp_segment(source_port, destination_port, payload)
        if category == "tls-ssl" and variant == 4:
            return ipv6_packet(6, segment, variant)
        return ipv4_packet(6, segment, variant)
    raise ValueError(f"未处理的协议类别: {category}")


def attack_frame(category, variant):
    harmless_markers = {
        "vulnerability-exploitation": b"GET /product?id=probe-canary HTTP/1.1\r\nHost: example.test\r\n\r\n",
        "sql-injection": b"GET /item?id=1%27%20OR%20%271%27%3D%271 HTTP/1.1\r\n\r\n",
        "xss": b"GET /search?q=%3Cscript%3Eprobe%3C%2Fscript%3E HTTP/1.1\r\n\r\n",
        "command-injection": b"GET /diagnostic?cmd=probe-canary HTTP/1.1\r\n\r\n",
        "file-inclusion": b"GET /view?file=sample.txt HTTP/1.1\r\n\r\n",
        "webshell": b"POST /upload HTTP/1.1\r\nContent-Length: 19\r\n\r\nprobe-canary-marker",
        "trojan-c2": b"GET /heartbeat?agent=synthetic HTTP/1.1\r\n\r\n",
        "worm": b"GET /replication-marker HTTP/1.1\r\n\r\n",
        "cryptomining": b"synthetic-mining-job-probe",
    }
    if category == "brute-force":
        services = ((22, b"probe-auth-attempt\n"), (3389, b"probe-rdp-attempt"),
                    (21, b"USER probe\r\nPASS probe\r\n"), (23, b"probe-telnet-attempt"),
                    (445, b"probe-smb-attempt"), (1433, b"probe-db-attempt"),
                    (80, b"Authorization: Basic cHJvYmU6cHJvYmU=\r\n"))
        port, payload = services[variant % len(services)]
        return ipv4_packet(6, tcp_segment(41000 + variant, port, payload), variant)
    payload = harmless_markers[category]
    destination_port = 3333 if category == "cryptomining" else 80
    return ipv4_packet(6, tcp_segment(43000 + variant, destination_port, payload), variant)


def behavior_frame(category, variant, index, *, split_key=False, syn_ack=False):
    if category == "scanning":
        src, dst = variant, index
        if split_key:
            src = index
        if variant < 4:
            flags = 0x12 if syn_ack else (0x02, 0x01, 0, 0x29)[variant]
            proto, segment = 6, tcp_segment(40000 + index, 8080 + index, b"", flags)
        elif variant == 4:
            proto, segment = 1, struct.pack("!BBHHH", 8, 0, 0, 1, index)
        else:
            proto, segment = 17, udp_segment(40000 + index, 33434 + index, b"")
    else:
        src, dst = index % 4, index % 3 if split_key else variant
        if variant == 0:
            proto, segment = 6, tcp_segment(42000 + index, 80, b"", 0x02)
        elif variant == 2:
            proto, segment = 1, struct.pack("!BBHHH", 8, 0, 0, src + 1, index)
        else:
            payloads = {1: (80, b"probe"), 3: (53, dns_query(variant)),
                        4: (123, bytes((0x23,)) + bytes(47)), 5: (11211, b"version\r\n")}
            port, payload = payloads[variant]
            proto, segment = 17, udp_segment(42000 + index, port, payload)
    return ipv4_packet(proto, segment, variant, src_variant=src, dst_variant=dst)


def write_behavior(entries, category, name, variant):
    path = PCAP_ROOT / "attacks" / category / f"sample-{variant + 1:02}.pcap"
    count = 6 if category == "scanning" else 12
    write_pcap(path, (behavior_frame(category, variant, i) for i in range(count)), 100)
    add_entry(entries, "attack", category, name, path,
              "仅离线多包时序；验证扫描按源或 DoS/DDoS 按目的计数，不发送报文")


def write_behavior_controls(entries):
    controls = [
        ("single-syn", "scanning", 0, 1, 100, {}),
        ("spaced-syn", "scanning", 0, 6, 2000, {}),
        ("split-sources", "scanning", 0, 6, 100, {"split_key": True}),
        ("syn-ack", "scanning", 0, 6, 100, {"syn_ack": True}),
        ("split-destinations", "dos-ddos", 3, 12, 100, {"split_key": True}),
        ("spaced-dns", "dos-ddos", 3, 12, 2000, {}),
    ]
    for name, category, variant, count, interval_ms, options in controls:
        path = PCAP_ROOT / "protocols" / "behavior-controls" / f"{name}.pcap"
        write_pcap(path, (behavior_frame(category, variant, i, **options) for i in range(count)),
                   interval_ms)
        add_entry(entries, "protocol", "behavior-controls", name, path,
                  "行为规则负对照：单包、时间窗、地址分组或 TCP 标志不满足")


def add_entry(entries, kind, category, name, path, points):
    content = path.read_bytes()
    entries.append({
        "file": path.relative_to(ROOT).as_posix(),
        "kind": kind,
        "category": category,
        "name": name,
        "source": "本项目 Python 标准库合成样本",
        "source_url": GENERATOR_URL,
        "license": "项目自有",
        "sha256": hashlib.sha256(content).hexdigest(),
        "size_bytes": len(content),
        "expected_points": points,
    })


def generate_fuzz_seeds():
    corpus = ROOT / "tests" / "fuzz" / "corpus"
    corpus.mkdir(parents=True, exist_ok=True)
    seeds = {
        "truncated-ethernet.seed": bytes.fromhex("001122"),
        "truncated-ipv4.seed": bytes.fromhex("02000000000102000000000208004500"),
        "invalid-ipv4-ihl.seed": bytes.fromhex(
            "02000000000102000000000208004400001400004040010000c0000201c6336414"
        ),
        "truncated-vlan.seed": bytes.fromhex("0200000000010200000000028100"),
    }
    for name, content in seeds.items():
        (corpus / name).write_bytes(content)


def main():
    if sys.argv[1:] == ["--behavior-only"]:
        manifest_path = PCAP_ROOT / "MANIFEST.yaml"
        manifest = yaml.safe_load(manifest_path.read_text(encoding="utf-8"))
        updated = []
        for category, name in ATTACKS:
            if category in {"scanning", "dos-ddos"}:
                for variant in range(6):
                    write_behavior(updated, category, name, variant)
        write_behavior_controls(updated)
        by_path = {entry["file"]: entry for entry in updated}
        manifest["samples"] = [by_path.pop(entry["file"], entry) for entry in manifest["samples"]]
        manifest["samples"].extend(by_path.values())
        manifest_path.write_text(yaml.safe_dump(manifest, allow_unicode=True, sort_keys=False,
                                                width=160),
                                 encoding="utf-8")
        return
    entries = []
    protocol_points = "基础链路层/网络层/传输层五元组与包数；应用层字段待 T12/解析器任务补充"
    for category, name in PROTOCOLS:
        for variant in range(5):
            path = PCAP_ROOT / "protocols" / category / f"sample-{variant + 1:02}.pcap"
            write_pcap(path, [protocol_frame(category, variant)])
            add_entry(entries, "protocol", category, name, path, protocol_points)

    attack_counts = {category: 3 for category, _ in ATTACKS}
    attack_counts["scanning"] = 6
    attack_counts["dos-ddos"] = 6
    for category, name in ATTACKS:
        for variant in range(attack_counts[category]):
            if category in {"scanning", "dos-ddos"}:
                write_behavior(entries, category, name, variant)
                continue
            path = PCAP_ROOT / "attacks" / category / f"sample-{variant + 1:02}.pcap"
            write_pcap(path, [attack_frame(category, variant)])
            add_entry(
                entries,
                "attack",
                category,
                name,
                path,
                "单个离线合成报文与无害标记；仅验证 PCAP 读取，不执行利用、认证或流量放大",
            )

    write_behavior_controls(entries)
    subprocess.run(
        [sys.executable, str(ROOT / "tests" / "regress" / "create_smoke.py")],
        check=True,
    )
    smoke_path = PCAP_ROOT / "smoke" / "one-flow.pcap"
    add_entry(
        entries,
        "support",
        "regression-smoke",
        "PCAP 回归框架自测",
        smoke_path,
        "双向 TCP 五元组聚合与包数；用于测试回归工具",
    )
    generate_fuzz_seeds()
    manifest = {
        "version": 1,
        "license_policy": "仅收录项目自有的离线合成样本；不含来源或许可证未确认的第三方数据。",
        "priority_basis": {
            "protocols": "需求文档 DP-META-01 表中标记 P0 的协议行；组内协议分别计数。",
            "attacks": "DP-IDS-02 的 12 类攻击；扫描、DoS/DDoS 与暴力破解同时覆盖 DP-ANO-01~03 的代表性子类。",
        },
        "p0_protocols": [
            {"category": category, "name": name, "requirement": "DP-META-01", "minimum": 5}
            for category, name in PROTOCOLS
        ],
        "p0_attacks": [
            {"category": category, "name": name, "requirement": "DP-IDS-02", "minimum": 3}
            for category, name in ATTACKS
        ],
        "samples": entries,
    }
    (PCAP_ROOT / "MANIFEST.yaml").write_text(
        yaml.safe_dump(manifest, allow_unicode=True, sort_keys=False, width=110),
        encoding="utf-8",
    )
    print(f"生成 {len(entries)} 个 PCAP 样本和 {len(list((ROOT / 'tests/fuzz/corpus').iterdir()))} 个 fuzz 种子")


if __name__ == "__main__":
    main()
