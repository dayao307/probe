#!/usr/bin/env python3
"""生成 T34 邮件协议合成 PCAP、独立预期话单及可选模糊测试语料（本项目自有样本）。"""

import argparse
import base64
import ipaddress
import json
import struct
from pathlib import Path

from generate_samples import PCAP_ROOT, ethernet, write_pcap

BASE = 1700000000000000000
MS = 1000000
CLIENT = "192.0.2.30"
SERVER = "198.51.100.40"
PORTS = {"smtp": 25, "pop3": 110, "imap": 143}


class Conn:
    """按方向维护 TCP 序号，产出以太网帧。"""

    def __init__(self, proto, client_port=41000):
        self.port = PORTS[proto]
        self.client_port = client_port
        self.seq = [1000, 5000]
        self.frames = []

    def raw(self, direction, data, seq):
        src, dst = (self.client_port, self.port) if direction == 0 else (self.port, self.client_port)
        ips = (CLIENT, SERVER) if direction == 0 else (SERVER, CLIENT)
        segment = struct.pack("!HHIIHHHH", src, dst, seq, 1, 0x5018, 65535, 0, 0) + data
        ip = struct.pack(
            "!BBHHHBBH4s4s", 0x45, 0, len(segment) + 20, 1, 0x4000, 64, 6, 0,
            *(ipaddress.ip_address(addr).packed for addr in ips),
        )
        return ethernet(ip + segment)

    def send(self, direction, data, chunks=1, reorder=False):
        """发送一段数据，可切成多个 TCP 段并交换后两段顺序。返回最后一帧的序号。"""
        data = data.encode() if isinstance(data, str) else data
        step = max(1, -(-len(data) // chunks))
        parts = []
        for off in range(0, len(data), step):
            parts.append(self.raw(direction, data[off:off + step], self.seq[direction] + off))
        if reorder and len(parts) >= 3:
            parts[-1], parts[-2] = parts[-2], parts[-1]
        self.seq[direction] += len(data)
        self.frames.extend(parts)
        return len(self.frames) - 1


def b64(text):
    return base64.b64encode(text.encode()).decode()


def common(record_type, seq, state, ts):
    return dict(record_type=record_type, schema_version="1.0.0", session_id="0000000000000001",
                txn_seq=seq, txn_state=state, ts=BASE + ts * MS)


def auth(proto, seq, ts, user, result=None, reason="", start=None, state=None):
    d = common("auth", seq, state or ("complete" if result else "incomplete"), ts)
    d.update(auth_proto=proto, auth_user=user)
    if result:
        d.update(auth_result=result, resp_time_ms=ts - start)
        if result == "failed":
            d["auth_fail_reason"] = reason
    return d


def mail(proto, seq, ts, state="complete", start=None, **fields):
    d = common("mail", seq, state, ts)
    d.update(mail_proto=proto, mail_to=[], mail_cc=[], mail_starttls=False, mail_size=0,
             mail_attachments=[])
    for key, value in fields.items():
        d["mail_" + key] = value
    if start is not None:
        d["resp_time_ms"] = ts - start
    return d


SMTP_MESSAGE = (
    "From: \"Alice A\" <alice@example.test>\r\n"
    "To: Bob <bob@example.test>, carol@example.test\r\n"
    "Cc: Dave (team) <dave@example.test>\r\n"
    "Subject: =?UTF-8?B?5rWL6K+V6YKu5Lu2?= =?UTF-8?Q?_report?=\r\n"
    "Message-ID: <t34-1@example.test>\r\n"
    "Date: Tue, 1 Dec 2026 08:00:00 +0800\r\n"
    "X-Mailer: probe-gen 1.0\r\n"
    "\r\n"
    "Hello Bob,\r\n"
    "..leading dot line\r\n"
    "Bye\r\n"
)


def smtp_session():
    c = Conn("smtp")
    c.send(1, "220 mx.example.test ESMTP\r\n")
    c.send(0, "EHLO client.example.test\r\n")
    c.send(1, "250-mx.example.test\r\n250-AUTH PLAIN LOGIN\r\n250 STARTTLS\r\n")
    t_auth = c.send(0, "AUTH PLAIN " + b64("\0alice\0s3cret") + "\r\n")
    t_auth_ok = c.send(1, "235 2.7.0 Authentication successful\r\n")
    c.send(0, "MAIL FROM:<alice@example.test> SIZE=512\r\n")
    c.send(1, "250 2.1.0 Ok\r\n")
    c.send(0, "RCPT TO:<bob@example.test>\r\n")
    c.send(1, "250 2.1.5 Ok\r\n")
    c.send(0, "RCPT TO:<carol@example.test>\r\n")
    c.send(1, "250 2.1.5 Ok\r\n")
    t_data = c.send(0, "DATA\r\n")
    c.send(1, "354 End data with <CR><LF>.<CR><LF>\r\n")
    c.send(0, SMTP_MESSAGE + ".\r\n", chunks=4, reorder=True)
    t_done = c.send(1, "250 2.0.0 Ok: queued as 1A2B\r\n")
    c.send(0, "QUIT\r\n")
    c.send(1, "221 2.0.0 Bye\r\n")
    size = len(SMTP_MESSAGE) - 1  # 去掉一个透明点
    expected = [
        auth("smtp", 1, t_auth_ok, "alice", "success", start=t_auth),
        mail("smtp", 2, t_done, start=t_data, **{
            "from": "alice@example.test", "to": ["bob@example.test", "carol@example.test"],
            "cc": ["dave@example.test"], "subject": "测试邮件 report",
            "message_id": "<t34-1@example.test>", "date": "Tue, 1 Dec 2026 08:00:00 +0800",
            "x_mailer": "probe-gen 1.0", "status": "250 2.0.0 Ok: queued as 1A2B", "size": size}),
    ]
    return c.frames, expected


def smtp_starttls():
    c = Conn("smtp")
    c.send(1, "220 mx.example.test ESMTP\r\n")
    c.send(0, "EHLO client.example.test\r\n")
    c.send(1, "250-mx.example.test\r\n250 STARTTLS\r\n")
    c.send(0, "STARTTLS\r\n")
    t = c.send(1, "220 2.0.0 Ready to start TLS\r\n")
    c.send(0, b"\x16\x03\x01\x00\x05\x01\x00\x00\x01\x00MAIL FROM:<x@y>\r\n")
    c.send(1, b"\x16\x03\x03\x00\x02\x02\x00")
    return c.frames, [mail("smtp", 1, t, state="incomplete", starttls=True,
                           status="220 2.0.0 Ready to start TLS")]


POP3_MESSAGE = (
    "From: Bob <bob@example.test>\r\n"
    "To: alice@example.test\r\n"
    "Subject: =?ISO-8859-1?Q?caf=E9?= menu\r\n"
    "Message-ID: <pop-1@example.test>\r\n"
    "\r\n"
    "..dotted\r\n"
    "lunch\r\n"
)


def pop3_session():
    c = Conn("pop3")
    c.send(1, "+OK POP3 ready\r\n")
    t_user = c.send(0, "USER alice\r\n")
    c.send(1, "+OK\r\n")
    c.send(0, "PASS s3cret\r\n")
    t_ok = c.send(1, "+OK maildrop locked\r\n")
    c.send(0, "LIST\r\n")
    c.send(1, "+OK 1 messages\r\n1 %d\r\n.\r\n" % len(POP3_MESSAGE))
    t_retr = c.send(0, "RETR 1\r\n")
    t_body = c.send(1, "+OK %d octets\r\n" % len(POP3_MESSAGE) + POP3_MESSAGE + ".\r\n",
                    chunks=3, reorder=True)
    c.send(0, "QUIT\r\n")
    c.send(1, "+OK bye\r\n")
    expected = [
        auth("pop3", 1, t_ok, "alice", "success", start=t_user),
        mail("pop3", 2, t_body, start=t_retr, **{
            "from": "bob@example.test", "to": ["alice@example.test"], "subject": "café menu",
            "message_id": "<pop-1@example.test>", "status": "+OK %d octets" % len(POP3_MESSAGE),
            "size": len(POP3_MESSAGE) - 1}),
    ]
    return c.frames, expected


def pop3_stls():
    c = Conn("pop3")
    c.send(1, "+OK ready\r\n")
    c.send(0, "CAPA\r\n")
    c.send(1, "+OK\r\nSTLS\r\nUSER\r\n.\r\n")
    c.send(0, "STLS\r\n")
    t = c.send(1, "+OK Begin TLS\r\n")
    c.send(0, b"\x16\x03\x01\x00\x01\x01USER x\r\n")
    return c.frames, [mail("pop3", 1, t, state="incomplete", starttls=True,
                           status="+OK Begin TLS")]


IMAP_MESSAGE = (
    "From: Carol <carol@example.test>\r\n"
    "To: dave@example.test, \"Erin E\" <erin@example.test>\r\n"
    "Subject: IMAP sample\r\n"
    "Date: Wed, 2 Dec 2026 09:00:00 +0000\r\n"
    "\r\n"
    "hello imap\r\n"
)


def imap_session():
    c = Conn("imap")
    c.send(1, "* OK IMAP4rev1 ready\r\n")
    t_login = c.send(0, "a1 LOGIN alice s3cret\r\n")
    t_ok = c.send(1, "a1 OK LOGIN completed\r\n")
    c.send(0, "a2 SELECT INBOX\r\n")
    c.send(1, "* 1 EXISTS\r\n* FLAGS (\\Seen)\r\na2 OK [READ-WRITE] SELECT completed\r\n")
    t_fetch = c.send(0, "a3 FETCH 1 (RFC822.SIZE BODY[])\r\n")
    c.send(1, "* 1 FETCH (RFC822.SIZE %d BODY[] {%d}\r\n%s)\r\n" % (
        len(IMAP_MESSAGE), len(IMAP_MESSAGE), IMAP_MESSAGE), chunks=3, reorder=True)
    t_done = c.send(1, "a3 OK FETCH completed\r\n")
    c.send(0, "a4 LOGOUT\r\n")
    c.send(1, "* BYE\r\na4 OK LOGOUT completed\r\n")
    expected = [
        auth("imap", 1, t_ok, "alice", "success", start=t_login),
        mail("imap", 2, t_done, start=t_fetch, **{
            "from": "carol@example.test", "to": ["dave@example.test", "erin@example.test"],
            "subject": "IMAP sample", "date": "Wed, 2 Dec 2026 09:00:00 +0000",
            "status": "OK FETCH completed", "size": len(IMAP_MESSAGE)}),
    ]
    return c.frames, expected


def imap_starttls():
    c = Conn("imap")
    c.send(1, "* OK ready\r\n")
    t_auth = c.send(0, "b1 AUTHENTICATE PLAIN\r\n")
    c.send(1, "+ \r\n")
    c.send(0, b64("\0bob\0wrong") + "\r\n")
    t_fail = c.send(1, "b1 NO [AUTHENTICATIONFAILED] Invalid credentials\r\n")
    c.send(0, "b2 STARTTLS\r\n")
    t_tls = c.send(1, "b2 OK Begin TLS negotiation now\r\n")
    c.send(0, b"\x16\x03\x01\x00\x01\x01b3 LOGIN x y\r\n")
    return c.frames, [
        auth("imap", 1, t_fail, "bob", "failed",
             reason="NO [AUTHENTICATIONFAILED] Invalid credentials", start=t_auth),
        mail("imap", 2, t_tls, state="incomplete", starttls=True,
             status="OK Begin TLS negotiation now"),
    ]


def attach_json(name, size, mime, file_id, md5="", sha256=""):
    return json.dumps(
        dict(name=name, size=size, mime=mime, md5=md5, sha256=sha256,
             file_id="%016x" % file_id if file_id else ""),
        ensure_ascii=False, separators=(",", ":"),
    )


SMTP_MIME_MESSAGE = (
    "From: Alice <alice@example.test>\r\n"
    "To: bob@example.test\r\n"
    "Subject: MIME report\r\n"
    "Content-Type: multipart/mixed; boundary=\"OUTER_M\"\r\n"
    "\r\n"
    "--OUTER_M\r\n"
    "Content-Type: multipart/alternative; boundary=\"ALT_M\"\r\n"
    "\r\n"
    "--ALT_M\r\n"
    "Content-Type: text/plain; charset=utf-8\r\n"
    "Content-Transfer-Encoding: quoted-printable\r\n"
    "\r\n"
    "Hello=20=\r\n"
    "MIME!\r\n"
    "--ALT_M--\r\n"
    "--OUTER_M\r\n"
    "Content-Type: application/pdf\r\n"
    "Content-Disposition: attachment; filename*=UTF-8''%E6%8A%A5%E5%91%8A.pdf\r\n"
    "Content-Transfer-Encoding: base64\r\n"
    "\r\n"
    "JVBERi0xLjQK\r\n"
    "JSVFT0YK\r\n"
    "--OUTER_M\r\n"
    "Content-Type: text/plain\r\n"
    "Content-Disposition: attachment; filename=\"note.txt\"\r\n"
    "Content-Transfer-Encoding: quoted-printable\r\n"
    "\r\n"
    "a=3D1\r\n"
    "--OUTER_M--\r\n"
)


def smtp_mime():
    c = Conn("smtp")
    c.send(1, "220 mx.example.test ESMTP\r\n")
    c.send(0, "EHLO client.example.test\r\n")
    c.send(1, "250 mx.example.test\r\n")
    c.send(0, "MAIL FROM:<alice@example.test>\r\n")
    c.send(1, "250 2.1.0 Ok\r\n")
    c.send(0, "RCPT TO:<bob@example.test>\r\n")
    c.send(1, "250 2.1.5 Ok\r\n")
    t_data = c.send(0, "DATA\r\n")
    c.send(1, "354 End data\r\n")
    c.send(0, SMTP_MIME_MESSAGE + ".\r\n", chunks=5, reorder=True)
    t_done = c.send(1, "250 2.0.0 Ok\r\n")
    c.send(0, "QUIT\r\n")
    c.send(1, "221 Bye\r\n")
    expected = [
        mail("smtp", 1, t_done, start=t_data, **{
            "from": "alice@example.test", "to": ["bob@example.test"],
            "subject": "MIME report", "status": "250 2.0.0 Ok",
            "size": len(SMTP_MIME_MESSAGE),
            "attachments": [
                attach_json("报告.pdf", 15, "application/pdf", 1),
                attach_json("note.txt", 3, "text/plain", 2),
            ]}),
    ]
    return c.frames, expected


POP3_MIME_MESSAGE = (
    "From: Bob <bob@example.test>\r\n"
    "To: alice@example.test\r\n"
    "Subject: POP3 attachment\r\n"
    "Content-Type: multipart/mixed; boundary=P3M\r\n"
    "\r\n"
    "--P3M\r\n"
    "Content-Type: application/octet-stream\r\n"
    "Content-Disposition: attachment; filename=\"pop.bin\"\r\n"
    "Content-Transfer-Encoding: base64\r\n"
    "\r\n"
    "cG9wMy1iaW4=\r\n"
    "--P3M--\r\n"
)


def pop3_mime():
    c = Conn("pop3")
    c.send(1, "+OK POP3 ready\r\n")
    t_retr = c.send(0, "RETR 1\r\n")
    t_body = c.send(1, "+OK %d octets\r\n" % len(POP3_MIME_MESSAGE) + POP3_MIME_MESSAGE + ".\r\n",
                    chunks=4, reorder=True)
    c.send(0, "QUIT\r\n")
    c.send(1, "+OK bye\r\n")
    expected = [
        mail("pop3", 1, t_body, start=t_retr, **{
            "from": "bob@example.test", "to": ["alice@example.test"],
            "subject": "POP3 attachment", "status": "+OK %d octets" % len(POP3_MIME_MESSAGE),
            "size": len(POP3_MIME_MESSAGE),
            "attachments": [attach_json("pop.bin", 8, "application/octet-stream", 1)]}),
    ]
    return c.frames, expected


IMAP_MIME_MESSAGE = (
    "From: Carol <carol@example.test>\r\n"
    "To: dave@example.test\r\n"
    "Subject: IMAP attachment\r\n"
    "Content-Type: application/pdf; name=\"imap.pdf\"\r\n"
    "Content-Transfer-Encoding: base64\r\n"
    "\r\n"
    "aW1hcC1wZGY=\r\n"
)


def imap_mime():
    c = Conn("imap")
    c.send(1, "* OK IMAP4rev1 ready\r\n")
    t_fetch = c.send(0, "a1 FETCH 1 (RFC822.SIZE BODY[])\r\n")
    c.send(1, "* 1 FETCH (RFC822.SIZE %d BODY[] {%d}\r\n%s)\r\n" % (
        len(IMAP_MIME_MESSAGE), len(IMAP_MIME_MESSAGE), IMAP_MIME_MESSAGE),
        chunks=4, reorder=True)
    t_done = c.send(1, "a1 OK FETCH completed\r\n")
    c.send(0, "a2 LOGOUT\r\n")
    c.send(1, "* BYE\r\na2 OK LOGOUT completed\r\n")
    expected = [
        mail("imap", 1, t_done, start=t_fetch, **{
            "from": "carol@example.test", "to": ["dave@example.test"],
            "subject": "IMAP attachment", "status": "OK FETCH completed",
            "size": len(IMAP_MIME_MESSAGE),
            "attachments": [attach_json("imap.pdf", 8, "application/pdf", 1)]}),
    ]
    return c.frames, expected


SAMPLES = {
    "smtp": {"session": smtp_session, "starttls": smtp_starttls, "mime": smtp_mime},
    "pop3": {"session": pop3_session, "stls": pop3_stls, "mime": pop3_mime},
    "imap": {"session": imap_session, "starttls": imap_starttls, "mime": imap_mime},
}

# T13 最小样本：SMTP EHLO、IMAP CAPABILITY 不产生事务；POP3 USER 在会话结束时冲刷为未完成认证。
MINIMAL = {
    "smtp": lambda i: [],
    "pop3": lambda i: [auth("pop3", 1, 0, "probe")],
    "imap": lambda i: [],
}


def write_jsonl(path, records):
    path.write_text("".join(json.dumps(r, ensure_ascii=False, separators=(",", ":")) + "\n"
                            for r in records))


def generate(corpus):
    if corpus is not None:
        corpus.mkdir(parents=True, exist_ok=True)
        for p_index, (proto, samples) in enumerate(SAMPLES.items()):
            for name, build in samples.items():
                frames, _ = build()
                for d in (0, 1):
                    payload = b"\xff".join(f[54:] for f in frames if f[34 + 2:34 + 4] == (
                        struct.pack("!H", PORTS[proto]) if d == 0 else f[34 + 2:34 + 4]))
                    (corpus / f"{proto}-{name}-{d}").write_bytes(bytes((p_index | d << 2,)) + payload)
        return
    for proto, samples in SAMPLES.items():
        pcap_dir = PCAP_ROOT / "protocols" / proto
        baseline = PCAP_ROOT / "expected" / "protocols" / proto
        baseline.mkdir(parents=True, exist_ok=True)
        for name, build in samples.items():
            frames, expected = build()
            write_pcap(pcap_dir / f"{name}.pcap", frames)
            write_jsonl(baseline / f"{name}.mail.jsonl", expected)
            write_jsonl(baseline / f"{name}.pcap.jsonl", [dict(
                src_ip=CLIENT, dst_ip=SERVER, src_port=41000, dst_port=PORTS[proto],
                protocol="TCP", packets=len(frames))])
        for i in range(1, 6):
            write_jsonl(baseline / f"sample-{i:02}.mail.jsonl", MINIMAL[proto](i))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--fuzz-corpus", type=Path)
    generate(parser.parse_args().fuzz_corpus)
