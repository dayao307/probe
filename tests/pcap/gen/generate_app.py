"""生成非标准端口 HTTP 的确定性 PCAP，并可导出模糊测试种子。"""

import argparse
import struct
from pathlib import Path


def checksum(packet):
    if len(packet) % 2:
        packet += b"\0"
    total = sum(struct.unpack(f"!{len(packet) // 2}H", packet))
    return (~((total & 0xFFFF) + (total >> 16))) & 0xFFFF


def frame(reverse, flags, seq, ack, payload):
    client = bytes([192, 0, 2, 2])
    server = bytes([198, 51, 100, 2])
    src, dst = (server, client) if reverse else (client, server)
    sport, dport = (8443, 53145) if reverse else (53145, 8443)
    tcp = struct.pack("!HHIIBBHHH", sport, dport, seq, ack, 0x50, flags, 8192, 0, 0)
    pseudo = src + dst + struct.pack("!BBH", 0, 6, len(tcp) + len(payload))
    tcp = tcp[:16] + struct.pack("!H", checksum(pseudo + tcp + payload)) + tcp[18:]
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 40 + len(payload), 0, 0, 64, 6, 0, src, dst)
    ip = ip[:10] + struct.pack("!H", checksum(ip)) + ip[12:]
    return bytes.fromhex("0200000000020200000000010800") + ip + tcp + payload


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--fuzz-corpus", type=Path)
    parser.add_argument("--pcap", type=Path)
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
        with args.pcap.open("wb") as file:
            file.write(struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
            for i, packet in enumerate(frames):
                file.write(struct.pack("<IIII", 1700000000, 1000 * i, len(packet), len(packet)))
                file.write(packet)
    if args.fuzz_corpus:
        args.fuzz_corpus.mkdir(parents=True, exist_ok=True)
        for index, packet in enumerate(frames[3:5]):
            (args.fuzz_corpus / f"http-{index}").write_bytes(bytes([index]) + packet)


if __name__ == "__main__":
    main()
