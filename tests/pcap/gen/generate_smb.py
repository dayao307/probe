#!/usr/bin/env python3
"""生成本项目自有 SMB2/3 样本（协商、NTLMSSP 登录、Tree Connect、加密）及期望输出。"""

import argparse
import ipaddress
import json
import struct
from pathlib import Path

from generate_samples import PCAP_ROOT, ethernet, write_pcap

CLIENT = "192.0.2.50"
SERVER = "198.51.100.60"
BASE = 1700000000000000000
OUT = PCAP_ROOT / "expected" / "protocols" / "smb-cifs"


class Capture:
    def __init__(self, port=445):
        self.frames, self.flows, self.seq, self.port = [], {}, {}, port

    def send(self, direction, data=b"", flags=0x18, split=0, skip=0):
        if split:
            first = len(self.frames)
            for i in range(0, len(data), split):
                self.send(direction, data[i:i + split])
            return first
        src, dst = (41000, self.port) if direction == 0 else (self.port, 41000)
        ips = (CLIENT, SERVER) if direction == 0 else (SERVER, CLIENT)
        flow = (CLIENT, SERVER, 41000, self.port)
        self.flows[flow] = self.flows.get(flow, 0) + 1
        seq = self.seq.get(direction, 1000) + skip
        l4 = struct.pack("!HHIIHHHH", src, dst, seq, 1, 0x5000 | flags, 65535, 0, 0)
        self.seq[direction] = seq + len(data) + bool(flags & 3)
        l3 = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(l4) + len(data), 1, 0x4000, 64, 6, 0,
                         *(ipaddress.ip_address(a).packed for a in ips))
        self.frames.append(ethernet(l3 + l4 + data))
        return len(self.frames) - 1

    def close(self):
        self.send(0, flags=0x11)
        return self.send(1, flags=0x11)

    def generic(self):
        for (src, dst, sport, dport), count in sorted(self.flows.items()):
            yield dict(src_ip=src, dst_ip=dst, src_port=sport, dst_port=dport, protocol="TCP",
                       packets=count)


def nb(payload, kind=0):
    return struct.pack("!BBH", kind, len(payload) >> 16, len(payload) & 0xFFFF) + payload


def hdr(cmd, mid, response=False, status=0, sid=0, tree=0, next_cmd=0):
    return (b"\xfeSMB" + struct.pack("<HHIHHIIQIIQ", 64, 1, status, cmd, 1, int(response),
                                     next_cmd, mid, 0, tree, sid) + bytes(16))


def utf16(text):
    return text.encode("utf-16-le")


def negotiate(dialects):
    body = struct.pack("<HHHHI16sQ", 36, len(dialects), 1, 0, 0, bytes(16), 0)
    return hdr(0, 0) + body + b"".join(struct.pack("<H", d) for d in dialects)


def negotiate_rsp(dialect, caps=0):
    body = struct.pack("<HHHH16sIIIIQQHHI", 65, 1, dialect, 0, bytes(16), caps, 65536, 65536,
                       65536, 0, 0, 128, 0, 0)
    return hdr(0, 0, True) + body


def ntlm_negotiate():
    return b"NTLMSSP\0" + struct.pack("<II", 1, 0xE2088297) + bytes(16)


def ntlm_challenge():
    return b"NTLMSSP\0" + struct.pack("<IHHII8s8s", 2, 0, 0, 56, 0xE2898215, b"\x11" * 8,
                                      bytes(8)) + bytes(16)


def ntlm_auth(user, domain, host, unicode=True):
    enc = utf16 if unicode else (lambda s: s.encode())
    fields = [b"\0" * 24, b"\0" * 24, enc(domain), enc(user), enc(host), b""]
    off, out, payload = 64 + 8, b"", b""
    for f in fields:
        out += struct.pack("<HHI", len(f), len(f), off + len(payload))
        payload += f
    flags = 0xE2888215 if unicode else 0xE2888214
    return b"NTLMSSP\0" + struct.pack("<I", 3) + out + struct.pack("<I", flags) + bytes(8) + payload


def spnego(token):
    # 简化的 GSS-API/SPNEGO 外层，仅用于让解析器在安全缓冲区中定位 NTLMSSP。
    inner = b"\xa2" + bytes([len(token) + 2]) + b"\x04" + bytes([len(token)]) + token
    return b"\xa1\x82" + struct.pack("!H", len(inner)) + inner


def setup(mid, token, sid=0):
    body = struct.pack("<HBBIIHHQ", 25, 0, 1, 1, 0, 64 + 24, len(token), 0)
    return hdr(1, mid, sid=sid) + body + token


def setup_rsp(mid, sid, status=0, flags=0, token=b""):
    body = struct.pack("<HHHH", 9, flags, 64 + 8 if token else 0, len(token))
    return hdr(1, mid, True, status, sid) + body + token


def tree(mid, sid, path, next_cmd=0):
    p = utf16(path)
    msg = hdr(3, mid, sid=sid, next_cmd=next_cmd) + struct.pack("<HHHH", 9, 0, 72, len(p)) + p
    return msg + bytes((-len(msg)) % 8) if next_cmd else msg


def tree_rsp(mid, sid, status=0, share_flags=0):
    return hdr(3, mid, True, status, sid, tree=5) + struct.pack("<HBBIII", 16, 1, 0, share_flags,
                                                                  0, 0x1F01FF)


def record(seq, end, event, start=None, status=None, encrypted=False, state="complete", **f):
    row = dict(record_type="smb", session_id="0000000000000001", schema_version="1.0.0",
               txn_seq=seq, txn_state=state, ts=BASE + end * 1000000, smb_event=event,
               smb_encrypted=encrypted)
    if status is not None:
        row.update(smb_status=status, resp_time_ms=end - start)
    row.update({f"smb_{k}": v for k, v in f.items()})
    return row


def ntlm_login():
    c, sid = Capture(), 0x0000400000000011
    c.send(0, nb(negotiate([0x0202, 0x0210, 0x0300, 0x0302, 0x0311])))
    c.send(1, nb(negotiate_rsp(0x0311)))
    c.send(0, nb(setup(1, spnego(ntlm_negotiate()))))
    c.send(1, nb(setup_rsp(1, sid, 0xC0000016, token=spnego(ntlm_challenge()))))
    start = c.send(0, nb(setup(2, spnego(ntlm_auth("alice", "EXAMPLE", "WS-01")), sid)), split=7)
    done = c.send(1, nb(setup_rsp(2, sid)))
    first = tree(3, sid, "\\\\198.51.100.60\\IPC$", next_cmd=1)
    first = first[:20] + struct.pack("<I", len(first)) + first[24:]
    t1 = c.send(0, nb(first + tree(4, sid, "\\\\198.51.100.60\\财务")))
    r1 = c.send(1, nb(tree_rsp(3, sid)))
    r2 = c.send(1, nb(tree_rsp(4, sid, 0xC0000022)))
    c.close()
    ident = dict(user="alice", domain="EXAMPLE", host="WS-01", version="3.1.1")
    return c, [
        record(1, done, "login", start, "0x00000000", **ident),
        record(2, r1, "tree_connect", t1, "0x00000000", share="\\\\198.51.100.60\\IPC$", **ident),
        record(3, r2, "tree_connect", t1, "0xC0000022", share="\\\\198.51.100.60\\财务", **ident),
    ]


def netbios_fail():
    c, sid = Capture(139), 0x99
    c.send(0, nb(b"\x20" + b"CKFDENECFDEFFCFGEFFCCACACACACACA" + b"\0" * 2, 0x81))
    c.send(1, nb(b"", 0x82))
    c.send(0, nb(b"\xffSMBr" + bytes(27) + b"\x02NT LM 0.12\0\x02SMB 2.???\0"))
    c.send(1, nb(negotiate_rsp(0x02FF)))
    c.send(0, nb(negotiate([0x0202, 0x0210])))
    c.send(1, nb(negotiate_rsp(0x0210)))
    c.send(0, nb(b"", 0x85))
    start = c.send(0, nb(setup(5, ntlm_auth("guest", "WORKGROUP", "PRINTER", unicode=False))))
    fail = c.send(1, nb(setup_rsp(5, sid, 0xC000006D)))
    pending = c.send(0, nb(tree(6, sid, "\\\\srv\\pub")))
    c.close()
    v = dict(version="2.1")
    return c, [
        record(1, fail, "login", start, "0xC000006D", user="guest", domain="WORKGROUP",
               host="PRINTER", **v),
        record(2, len(c.frames) - 1, "tree_connect", state="incomplete", share="\\\\srv\\pub",
               **v),
    ]


def encrypted():
    c, sid = Capture(), 0x77
    c.send(0, nb(negotiate([0x0300])))
    c.send(1, nb(negotiate_rsp(0x0300, caps=0x40)))
    start = c.send(0, nb(setup(1, ntlm_auth("bob", "CORP", "LAPTOP"))))
    done = c.send(1, nb(setup_rsp(1, sid, flags=4)))
    transform = b"\xfdSMB" + bytes(16) + bytes(16) + struct.pack("<IHHQ", 80, 0, 1, sid) + bytes(80)
    c.send(0, nb(transform))
    c.send(1, nb(transform))
    c.close()
    return c, [record(1, done, "login", start, "0x00000000", True, user="bob", domain="CORP",
                      host="LAPTOP", version="3.0")]


def jsonl(path, rows):
    path.write_text("".join(json.dumps(r, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
                            + "\n" for r in rows), encoding="utf-8")


def generate(corpus):
    if corpus is not None:
        corpus.mkdir(parents=True, exist_ok=True)
        for name, make in (("ntlm", ntlm_login), ("netbios", netbios_fail), ("enc", encrypted)):
            c, _ = make()
            seed = b""
            for frame in c.frames:
                payload = frame[14 + 40:]
                direction = int(frame[14 + 12:14 + 16] == ipaddress.ip_address(SERVER).packed)
                seed += struct.pack("!BH", direction, len(payload)) + payload
            (corpus / f"smb-{name}").write_bytes(seed)
        return
    for stem, make in (("ntlm-login", ntlm_login), ("netbios-fail", netbios_fail),
                       ("encrypted", encrypted)):
        c, rows = make()
        write_pcap(PCAP_ROOT / "protocols" / "smb-cifs" / f"{stem}.pcap", c.frames)
        jsonl(OUT / f"{stem}.pcap.jsonl", c.generic())
        jsonl(OUT / f"{stem}.smb.jsonl", rows)
    for i in range(1, 6):
        jsonl(OUT / f"sample-{i:02}.smb.jsonl", [])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--fuzz-corpus", type=Path)
    generate(parser.parse_args().fuzz_corpus)
