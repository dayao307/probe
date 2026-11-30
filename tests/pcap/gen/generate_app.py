"""生成 T30 应用识别的确定性 PCAP，并可导出模糊测试种子。"""

import argparse
import struct
from pathlib import Path


def checksum(packet):
    if len(packet) % 2:
        packet += b"\0"
    total = sum(struct.unpack(f"!{len(packet) // 2}H", packet))
    return (~((total & 0xFFFF) + (total >> 16))) & 0xFFFF


def ipv4_bytes(text):
    return bytes(int(part) for part in text.split("."))


def tcp_frame(src_ip, dst_ip, sport, dport, flags, seq, ack, payload):
    src = ipv4_bytes(src_ip)
    dst = ipv4_bytes(dst_ip)
    tcp = struct.pack("!HHIIBBHHH", sport, dport, seq, ack, 0x50, flags, 8192, 0, 0)
    pseudo = src + dst + struct.pack("!BBH", 0, 6, len(tcp) + len(payload))
    tcp = tcp[:16] + struct.pack("!H", checksum(pseudo + tcp + payload)) + tcp[18:]
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 40 + len(payload), 0, 0, 64, 6, 0, src, dst)
    ip = ip[:10] + struct.pack("!H", checksum(ip)) + ip[12:]
    return bytes.fromhex("0200000000020200000000010800") + ip + tcp + payload


def udp_frame(src_ip, dst_ip, sport, dport, payload):
    src = ipv4_bytes(src_ip)
    dst = ipv4_bytes(dst_ip)
    udp = struct.pack("!HHHH", sport, dport, 8 + len(payload), 0)
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 28 + len(payload), 0, 0, 64, 17, 0, src, dst)
    ip = ip[:10] + struct.pack("!H", checksum(ip)) + ip[12:]
    return bytes.fromhex("0200000000020200000000010800") + ip + udp + payload


def frame(reverse, flags, seq, ack, payload):
    if reverse:
        return tcp_frame("198.51.100.2", "192.0.2.2", 8443, 53145, flags, seq, ack, payload)
    return tcp_frame("192.0.2.2", "198.51.100.2", 53145, 8443, flags, seq, ack, payload)


def tls_client_hello(sni: str) -> bytes:
    name = sni.encode("ascii")
    sni_list = struct.pack("!BH", 0, len(name)) + name
    sni_ext = struct.pack("!HHH", 0, 2 + len(sni_list), len(sni_list)) + sni_list
    exts = struct.pack("!H", len(sni_ext)) + sni_ext
    body = (
        b"\x03\x03"
        + (b"\x5a" * 32)
        + b"\x00"
        + b"\x00\x02\x13\x01"
        + b"\x01\x00"
        + exts
    )
    hs = b"\x01" + struct.pack("!I", len(body))[1:] + body
    return b"\x16\x03\x01" + struct.pack("!H", len(hs)) + hs


def dns_query(domain: str) -> bytes:
    header = struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0)
    qname = b"".join(bytes([len(p)]) + p.encode("ascii") for p in domain.split(".")) + b"\x00"
    return header + qname + struct.pack("!HH", 1, 1)


def write_pcap(path: Path, frames):
    with path.open("wb") as file:
        file.write(struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for i, packet in enumerate(frames):
            file.write(struct.pack("<IIII", 1700000000, 1000 * i, len(packet), len(packet)))
            file.write(packet)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--fuzz-corpus", type=Path)
    parser.add_argument("--sig-fuzz-corpus", type=Path)
    parser.add_argument("--pcap", type=Path)
    parser.add_argument("--sig-pcap", type=Path)
    args = parser.parse_args()

    request = b"GET /probe HTTP/1.1\r\nHost: example.test\r\n\r\n"
    response = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
    frames = [
        frame(False, 2, 100, 0, b""),
        frame(True, 18, 200, 101, b""),
        frame(False, 16, 101, 201, b""),
        frame(False, 24, 101, 201, request),
        frame(True, 24, 201, 101 + len(request), response),
        frame(False, 16, 101 + len(request), 201 + len(response), b""),
    ]
    if args.pcap:
        write_pcap(args.pcap, frames)
    if args.fuzz_corpus:
        args.fuzz_corpus.mkdir(parents=True, exist_ok=True)
        for index, packet in enumerate(frames[3:5]):
            (args.fuzz_corpus / f"http-{index}").write_bytes(bytes([index]) + packet)

    sni_payload = tls_client_hello("szshort.weixin.qq.com")
    erp_payload = b"CORP-ERP-V1 hello"
    opaque_udp = bytes.fromhex("ff014127abfd02f93154273cef4375fa2a4589")
    sig_frames = [
        tcp_frame("192.0.2.10", "198.51.100.10", 52000, 443, 24, 101, 201, sni_payload),
        tcp_frame("192.0.2.10", "198.51.100.10", 52000, 443, 24, 101 + len(sni_payload), 201, b"\x17\x03\x03\x00\x02hi"),
        tcp_frame("192.0.2.11", "10.20.1.50", 52001, 9443, 24, 301, 401, erp_payload),
        tcp_frame("192.0.2.11", "10.20.1.50", 52001, 9443, 24, 301 + len(erp_payload), 401, b"followup"),
    ]
    for _ in range(8):
        sig_frames.append(udp_frame("192.0.2.12", "101.226.129.88", 53000, 55000, opaque_udp))

    if args.sig_pcap:
        write_pcap(args.sig_pcap, sig_frames)
    if args.sig_fuzz_corpus:
        args.sig_fuzz_corpus.mkdir(parents=True, exist_ok=True)
        sample_json = (
            b'{"version":1,"apps":[{"id":32768,"name":"WeChat","category":"IM"}],'
            b'"domains":[{"domain":"*.weixin.qq.com","app_id":32768}],'
            b'"ip_prefixes":[{"cidr":"101.226.129.0/24","app_id":32768}],'
            b'"custom_apps":[{"rule_id":1,"app_id":49152,"proto":"tcp","port":9443,"payload":"ERP"}]}'
        )
        (args.sig_fuzz_corpus / "json-0").write_bytes(b"\x00" + sample_json)
        (args.sig_fuzz_corpus / "sni-1").write_bytes(b"\x01" + sni_payload)
        (args.sig_fuzz_corpus / "http-1").write_bytes(b"\x01" + request)
        (args.sig_fuzz_corpus / "dns-2").write_bytes(b"\x02" + dns_query("szshort.weixin.qq.com"))
        (args.sig_fuzz_corpus / "ip-3").write_bytes(b"\x03" + bytes(36) + erp_payload)


if __name__ == "__main__":
    main()
