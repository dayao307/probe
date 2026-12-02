#!/usr/bin/env python3
"""生成 T38 第 1 部分的合成 PCAP、期望话单和 fuzz 种子。"""

import argparse
import json
import struct
from pathlib import Path

from generate_samples import PCAP_ROOT, write_pcap
from generate_smb import BASE, Capture

PORT = {"mysql": 3306, "pgsql": 5432, "tds": 1433}
TYPE = {"mysql": "mysql", "pgsql": "pgsql", "tds": "mssql"}
TLS = bytes.fromhex("160303000401000000")


def my(body, seq=0):
    return len(body).to_bytes(3, "little") + bytes([seq]) + body


def my_ok(rows=0, seq=1):
    return my(bytes([0, rows, 0, 2, 0, 0, 0]), seq)


def pg(body, kind=b""):
    return kind + struct.pack("!I", 4 + len(body)) + body


def tds(body, kind, eom=1, num=1):
    return struct.pack("!BBHHBB", kind, eom, 8 + len(body), 0, num, 0) + body


def utf16(s):
    return s.encode("utf-16-le")


def txn(q, r, sql, kind, code=0, rows=None, msg=None):
    fields = dict(db_sql=sql, db_sql_type=kind)
    if r is not None:
        fields["db_ret_code"] = code
    if rows is not None:
        fields["db_affected_rows"] = rows
    if msg is not None:
        fields["db_ret_msg"] = msg
    return (q, r, fields)


def mysql():
    caps = 0x8208
    greeting = my(b"\x0a8.4.0\0" + struct.pack("<I", 17) + b"abcdefgh\x00" +
                  struct.pack("<HBHHB", (caps | 0x800) & 0xffff, 45, 2, caps >> 16, 0) + bytes(10))
    login_prefix = struct.pack("<IIB", caps, 1 << 20, 45) + bytes(23)
    eof = b"\xfe\x00\x00\x02\x00"
    column = b"\x03def\x05sales\x00\x00\x011\x00\x0c\x3f\x00\x01\x00\x00\x00\x03\x81\x00\x00\x00\x00"
    plain = [(1, greeting, 5), (0, my(login_prefix + b"alice\0\x00sales\0", 1), 3),
             (1, my_ok(seq=2), 0), (0, my(b"\x03SELECT 1"), 1),
             (1, my(b"\x01", 1) + my(column, 2) + my(eof, 3) +
              my(b"\x011", 4) + my(eof, 5), 7),
             (0, my(b"\x02reporting"), 2), (1, my_ok(), 0),
             (0, my(b"\x03UPDATE item SET sold=1"), 3), (1, my_ok(12), 2),
             (0, my(b"\x03DELETE FROM missing"), 2),
             (1, my(b"\xff\x7a\x04#42S02missing table", 1), 4),
             (0, my(b"\x03SELECT pending"), 2)]
    yield "queries", plain, [
        txn(3, 4, "SELECT 1", "select"),
        txn(7, 8, "UPDATE item SET sold=1", "update", rows=12),
        txn(9, 10, "DELETE FROM missing", "delete", code=1146, msg="missing table"),
        txn(11, None, "SELECT pending", "select"),
    ], [("alice", "sales")] + [("alice", "reporting")] * 3
    ssl = my(struct.pack("<I", caps | 0x800) + login_prefix[4:], 1)
    yield "tls", [(1, greeting, 0), (0, ssl, 1), (0, TLS, 0)], [
        (None, 1, {"db_encrypted": True})
    ], []


def pgsql():
    start = pg(b"\x00\x03\x00\x00user\0bob\0database\0warehouse\0\x00")
    ready = pg(b"I", b"Z")
    q1 = pg(b"SELECT 1\0", b"Q")
    q2 = pg(b"SELECT bad\0", b"Q")
    err = pg(b"SERROR\0C42P01\0Mrelation missing\0\x00", b"E")
    prepare = pg(b"st\0INSERT INTO item VALUES ($1)\0\x00\x00", b"P")
    bind = pg(b"p\0st\0\x00\x00\x00\x01\x00\x00\x00\x01" + b"7\x00\x00", b"B")
    execute = pg(b"p\0\x00\x00\x00\x00", b"E")
    extended = prepare + bind + execute
    plain = [(0, pg(struct.pack("!I", 80877103)), 2), (1, b"N", 0), (0, start, 3),
             (1, pg(bytes(4), b"R") + ready, 2), (0, pg(b"", b"S") + q1 + q2, 0),
             (1, ready + pg(b"SELECT 1\0", b"C") + ready, 1), (1, err + ready, 6),
             (0, extended, 9), (0, pg(b"", b"S"), 0),
             (1, pg(b"", b"1") + pg(b"", b"2") + pg(b"INSERT 0 3\0", b"C") + ready, 7)]
    yield "queries", plain, [
        txn(4, 5, "SELECT 1", "select", rows=1),
        txn(4, 6, "SELECT bad", "select", code=-int("42P01", 36), msg="relation missing"),
        txn(7, 9, "INSERT INTO item VALUES ($1)", "insert", rows=3),
    ], [("bob", "warehouse")] * 3
    yield "tls", [(0, pg(struct.pack("!I", 80877103)), 1), (1, b"S" + TLS, 0)], [
        (None, 1, {"db_encrypted": True})
    ], []


def mssql():
    pre = bytes.fromhex("0100060001ff")
    name, db = utf16("张三"), utf16("inventory")
    login = bytearray(94)
    struct.pack_into("<II", login, 0, len(login) + len(name) + len(db), 0x74000004)
    struct.pack_into("<HH", login, 40, len(login), len(name) // 2)
    struct.pack_into("<HH", login, 68, len(login) + len(name), len(db) // 2)
    header = struct.pack("<IIHQI", 22, 18, 2, 0, 1)
    sql = header + utf16("SELECT 7")
    batch = tds(sql[:25], 1, eom=0) + tds(sql[25:], 1, num=2)
    done = b"\xfd" + struct.pack("<HHQ", 0x10, 0xc1, 1)
    meta = b"\x81\x01\x00" + bytes(6) + b"\x38\x00"
    row = b"\xd1\x07\x00\x00\x00"
    msg = utf16("无此对象")
    err = struct.pack("<IBBH", 208, 1, 16, len(msg) // 2) + msg + bytes(6)
    fail = b"\xaa" + struct.pack("<H", len(err)) + err + b"\xfd" + struct.pack("<HHQ", 2, 0, 0)
    plain = [(0, tds(pre + b"\x02", 0x12), 2), (1, tds(pre + b"\x02", 4), 3),
             (0, tds(login + name + db, 0x10), 5),
             (0, batch, 3), (1, tds(meta + row + done, 4), 2),
             (0, tds(header + utf16("SELECT missing"), 1), 4), (1, tds(fail, 4), 8)]
    yield "queries", plain, [
        txn(3, 4, "SELECT 7", "select", rows=1),
        txn(5, 6, "SELECT missing", "select", code=208, msg="无此对象"),
    ], [("张三", "inventory")] * 2
    yield "tls", [(0, tds(pre + b"\x01", 0x12), 1), (1, tds(pre + b"\x03", 4), 1),
                  (0, tds(TLS, 0x12), 0)], [(None, 1, {"db_encrypted": True})], []


def write_rows(path, rows):
    path.write_text("".join(json.dumps(r, ensure_ascii=False, sort_keys=True) + "\n" for r in rows),
                    encoding="utf-8")


def generate(corpus):
    for proto, examples in (("mysql", mysql), ("pgsql", pgsql), ("tds", mssql)):
        root = PCAP_ROOT / "protocols" / proto
        out = PCAP_ROOT / "expected" / "protocols" / proto
        target = corpus / proto if corpus else None
        for directory in ([target] if target else [root, out]):
            directory.mkdir(parents=True, exist_ok=True)
        for name, messages, records, identities in examples():
            if target:
                for split in (0, 2):
                    seed = b"".join(struct.pack("!BH", direction | split, len(data)) + data
                                    for direction, data, _ in messages)
                    (target / f"{name}-{split}").write_bytes(seed)
                continue
            cap = Capture(port=PORT[proto])
            cap.send(0, flags=2)
            cap.send(1, flags=0x12)
            ends = []
            for direction, data, chunk in messages:
                cap.send(direction, data, split=chunk)
                ends.append(len(cap.frames) - 1)
            last = cap.close()
            write_pcap(root / f"{name}.pcap", cap.frames)
            write_rows(out / f"{name}.pcap.jsonl", cap.generic())
            rows = []
            for i, (q, r, fields) in enumerate(records, 1):
                row = dict(record_type="db", session_id="0000000000000001", schema_version="1.0.0",
                           txn_seq=i, txn_state="complete" if r is not None else "incomplete",
                           ts=BASE + (ends[r] if r is not None else last) * 1000000,
                           db_type=TYPE[proto], db_encrypted=False)
                if q is not None:
                    row.update(db_user=identities[i - 1][0], db_name=identities[i - 1][1])
                    if r is not None:
                        row["resp_time_ms"] = ends[r] - ends[q]
                row.update(fields)
                rows.append(row)
            write_rows(out / f"{name}.db.jsonl", rows)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--fuzz-corpus", type=Path)
    generate(parser.parse_args().fuzz_corpus)
