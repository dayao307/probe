#!/usr/bin/env python3
"""生成本项目自有 FTP/TFTP 样本及独立的传输层、协议层期望输出。"""

import argparse
import ipaddress
import json
import struct
from pathlib import Path

from generate_samples import PCAP_ROOT, ethernet, write_pcap

CLIENT = "192.0.2.30"
SERVER = "198.51.100.40"
BASE = 1700000000000000000


class Capture:
    def __init__(self):
        self.frames = []
        self.flows = {}
        self.seq = {}

    def send(self, proto, direction, client, server, data=b"", flags=0x18, split=False):
        if isinstance(data, str):
            data = data.encode()
        if split:
            for byte in data:
                self.send(proto, direction, client, server, bytes([byte]))
            return len(self.frames) - 1
        src, dst = (client, server) if direction == 0 else (server, client)
        ips = (CLIENT, SERVER) if direction == 0 else (SERVER, CLIENT)
        flow = (CLIENT, SERVER, client, server, proto)
        self.flows[flow] = self.flows.get(flow, 0) + 1
        if proto == 6:
            seq = self.seq.get((flow, direction), 1000)
            l4 = struct.pack("!HHIIHHHH", src, dst, seq, 1, 0x5000 | flags, 65535, 0, 0)
            self.seq[flow, direction] = seq + len(data) + bool(flags & 3)
        else:
            l4 = struct.pack("!HHHH", src, dst, 8 + len(data), 0)
        l3 = struct.pack(
            "!BBHHHBBH4s4s", 0x45, 0, 20 + len(l4) + len(data), 1, 0x4000, 64, proto, 0,
            *(ipaddress.ip_address(addr).packed for addr in ips),
        )
        self.frames.append(ethernet(l3 + l4 + data))
        return len(self.frames) - 1

    def ftp(self, direction, data, split=False):
        return self.send(6, direction, 41000, 21, data, split=split)

    def data(self, direction, client, server, payload):
        self.send(6, direction, client, server, payload)
        self.send(6, direction, client, server, flags=0x11)
        return self.send(6, 1 - direction, client, server, flags=0x11)

    def tftp(self, direction, port, data):
        return self.send(17, direction, 42000, port, data)

    def generic(self):
        for (src, dst, sport, dport, proto), count in sorted(self.flows.items()):
            yield dict(src_ip=src, dst_ip=dst, src_port=sport, dst_port=dport,
                       protocol="TCP" if proto == 6 else "UDP", packets=count)


def record(seq, end, event, state="complete", start=None, reply=None, **fields):
    result = dict(record_type="ftp", session_id="0000000000000001", schema_version="1.0.0",
                  txn_seq=seq, txn_state=state, ts=BASE + end * 1000000, ftp_event=event)
    if reply is not None:
        result.update(ftp_reply_code=reply, resp_time_ms=end - start)
    result.update({f"ftp_{key}": value for key, value in fields.items()})
    return result


def passive():
    c = Capture()
    c.ftp(1, "220-Welcome\r\n250 ignored\r\n220 Ready\r\n", split=True)
    login = c.ftp(0, "USER operator\r\n", split=True)
    c.ftp(1, "331 Password required\r\n")
    c.ftp(0, "PASS sample-only\r\n")
    accepted = c.ftp(1, "230 Logged in\r\n")
    c.ftp(0, "PASV\r\n")
    c.ftp(1, "227 Entering Passive Mode (192,0,2,99,160,41).\r\n")
    retr = c.ftp(0, "RETR report.bin\r\n", split=True)
    c.ftp(1, "150 Starting\r\n")
    c.data(1, 41001, 41001, b"probe123")
    done = c.ftp(1, "226 Transfer complete\r\n")
    return c, [
        record(1, accepted, "login", start=login, reply=230, user="operator"),
        record(4, done, "transfer", start=retr, reply=226, user="operator",
               mode="passive", transfer_dir="download", file_name="report.bin",
               file_size=8, data_session_id="0000000000000002"),
    ]


def active():
    c = Capture()
    c.ftp(0, "PORT 192,0,2,30,160,42\r\n")
    c.ftp(1, "200 PORT accepted\r\n")
    c.ftp(0, "REST 8\r\n")
    c.ftp(1, "350 Restarting\r\n")
    stor = c.ftp(0, "STOR next.bin\r\n")
    c.ftp(1, "125 Data ready\r\n")
    c.send(6, 1, 41002, 20, flags=0x02)
    c.send(6, 0, 41002, 20, b"continued")
    done = c.ftp(1, "226 Done\r\n")
    c.send(6, 0, 41002, 20, flags=0x11)
    close = c.send(6, 1, 41002, 20, flags=0x11)
    row = record(3, close, "transfer", start=stor, reply=226, mode="active",
                 transfer_dir="upload", file_name="next.bin", file_size=9,
                 data_session_id="0000000000000002")
    row["resp_time_ms"] = done - stor
    return c, [row]


def extended():
    c = Capture()
    c.ftp(0, "EPSV\r\n")
    c.ftp(1, "229 Extended Passive Mode (!!!41003!)\r\n")
    retr = c.ftp(0, "RETR missing.bin\r\n")
    denied = c.ftp(1, "550 Unavailable\r\n")
    return c, [record(2, denied, "transfer", start=retr, reply=550, mode="passive",
                      transfer_dir="download", file_name="missing.bin")]


def read():
    c = Capture()
    c.tftp(0, 69, b"\0\1tftp.bin\0octet\0blksize\0" b"8\0")
    c.tftp(1, 42001, b"\0\6blksize\0" b"8\0")
    c.tftp(0, 42001, b"\0\4\0\0")
    c.tftp(1, 42001, b"\0\3\0\1" b"12345678")
    c.tftp(1, 42001, b"\0\3\0\1" b"12345678")
    c.tftp(0, 42001, b"\0\4\0\1")
    c.tftp(1, 42001, b"\0\3\0\2" b"end")
    end = c.tftp(0, 42001, b"\0\4\0\2")
    return c, [record(1, end, "transfer", mode="tftp", transfer_dir="download",
                      file_name="tftp.bin", file_size=11, data_session_id="0000000000000002")]


def write_error():
    c = Capture()
    start = c.tftp(0, 69, b"\0\2denied.bin\0octet\0")
    end = c.tftp(1, 42002, b"\0\5\0\2Access violation\0")
    return c, [record(1, end, "transfer", mode="tftp", transfer_dir="upload", start=start,
                      reply=2, file_name="denied.bin", file_size=0,
                      data_session_id="0000000000000002")]


def jsonl(path, rows):
    path.write_text("".join(json.dumps(r, sort_keys=True, separators=(",", ":")) + "\n"
                            for r in rows), encoding="utf-8")


def generate(corpus):
    if corpus is not None:
        corpus.mkdir(parents=True, exist_ok=True)
        cmd = b"PORT 192,0,2,31,156,66\r\n"
        reply = b"200 OK\r\n"
        names = b"RETR example.bin\r\n"
        (corpus / "ftp-port").write_bytes(
            b"\0" + bytes([(len(cmd) - 1) << 2]) + cmd +
            bytes([((len(reply) - 1) << 2) | 1]) + reply + bytes([(len(names) - 1) << 2]) +
            names)
        data, ack = b"\0\3\0\1abc", b"\0\4\0\1"
        (corpus / "tftp-eof").write_bytes(b"\3" + struct.pack("!BH", 1, len(data)) + data +
                                          struct.pack("!BH", 0, len(ack)) + ack)
        return
    f = [("ftp", "active", active), ("ftp", "passive", passive), ("ftp", "epsv", extended),
         ("tftp", "read", read), ("tftp", "write-error", write_error)]
    for proto, stem, make in f:
        c, records = make()
        write_pcap(PCAP_ROOT / "protocols" / proto / (stem + ".pcap"), c.frames)
        out = PCAP_ROOT / "expected" / "protocols" / proto
        jsonl(out / (stem + ".pcap.jsonl"), c.generic())
        jsonl(out / (stem + ".ftp.jsonl"), records)
    for i in range(1, 6):
        ftp = record(1, 0, "login", state="incomplete", user="probe")
        tftp = record(1, 0, "transfer", state="incomplete", mode="tftp",
                      transfer_dir="download", file_name="sample.bin")
        for proto, row in (("ftp", ftp), ("tftp", tftp)):
            name = f"sample-{i:02}.ftp.jsonl"
            jsonl(PCAP_ROOT / "expected" / "protocols" / proto / name, [row])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--fuzz-corpus", type=Path)
    generate(parser.parse_args().fuzz_corpus)
