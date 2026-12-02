#!/usr/bin/env python3
"""生成 T38 数据库协议的合成 PCAP、期望话单和 fuzz 种子。"""

import argparse
import json
import struct
from pathlib import Path

from generate_samples import PCAP_ROOT, write_pcap
from generate_smb import BASE, Capture

PORT = {"mysql": 3306, "pgsql": 5432, "tds": 1433, "tns": 1521, "redis": 6379, "mongodb": 27017}
TYPE = {"mysql": "mysql", "pgsql": "pgsql", "tds": "mssql", "tns": "oracle", "redis": "redis",
        "mongodb": "mongodb"}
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


def tns(kind, body, large=True):
    size = len(body) + 8
    head = struct.pack("!I", size) if large else struct.pack("!HH", size, 0)
    return head + bytes([kind, 0, 0, 0]) + body


def tns_data(payload):
    return tns(6, b"\x00\x00" + payload)


def ub4(value):
    raw = value.to_bytes(4, "big").lstrip(b"\x00")
    return bytes([len(raw)]) + raw


def clr(text):
    data = text.encode()
    if len(data) <= 252:
        return bytes([len(data)]) + data
    return b"\xfe" + ub4(len(data)) + data + ub4(0)


def ttc_auth(function, seq, user, pairs):
    return (bytes([3, function, seq, 1]) + ub4(len(user)) + ub4(1) + b"\x01" + ub4(len(pairs)) +
            b"\x01\x01" + user.encode() + b"".join(clr(k) + clr(v) for k, v in pairs))


def oall8(seq, sql):
    return bytes([3, 0x5e, seq]) + bytes.fromhex("0280610001010d0001010000") + clr(sql) + bytes(12)


def oracle():
    connect_data = ("(DESCRIPTION=(CONNECT_DATA=(SERVICE_NAME=ORCLPDB1)(CID=(PROGRAM=sqlplus)"
                    "(HOST=probe)(USER=oracle)))(ADDRESS=(PROTOCOL=TCP)(HOST=10.0.0.2)"
                    "(PORT=1521)))").encode()
    connect = bytearray(50)
    struct.pack_into("!HHHHHHHHHH", connect, 0, 318, 300, 0, 8192, 65535, 0x7f08, 0, 1,
                     len(connect_data), 58)
    accept = bytearray(32)
    struct.pack_into("!HHHHHHH", accept, 0, 318, 0, 8192, 65535, 1, 0, 0)
    struct.pack_into("!II", accept, 24, 8192, 65535)
    ano = bytes.fromhex("deadbeef00920a2001000004000004000300000000")
    status = b"\x04\x01\x02\x00\x00"
    rows = b"\x06\x02" + b"\x07" + b"KING  " * 1500
    long_sql = "INSERT INTO audit_log (note) VALUES ('" + "x" * 280 + "')"
    plain = [(0, tns(1, bytes(connect) + connect_data, large=False), 40),
             (1, tns(2, bytes(accept), large=False), 0),
             (0, tns_data(ano), 0), (1, tns_data(ano), 0),
             (0, tns_data(b"\x01\x06\x05\x04\x03\x02\x01\x00x86_64/Linux\x00"), 7),
             (1, tns_data(b"\x01\x06\x00Linux\x00"), 0),
             (0, tns_data(ttc_auth(0x76, 1, "SCOTT", [("AUTH_TERMINAL", "pts/0")])), 9),
             (1, tns_data(b"\x08\x01\x0cAUTH_SESSKEY" + bytes(16) + status), 0),
             (0, tns_data(ttc_auth(0x73, 2, "SCOTT", [("AUTH_PASSWORD", "0123456789ABCDEF")])), 11),
             (1, tns_data(b"\x08\x02\x00" + status), 0),
             (0, tns_data(oall8(3, "SELECT ename FROM emp WHERE deptno = 10")), 13)]
    big = rows + status + b"ORA-01403: no data found\n"
    first = 8192 - 10
    plain += [(1, tns_data(big[:first]) + tns_data(big[first:]), 1400),
              (0, tns_data(oall8(4, long_sql)), 100), (1, tns_data(status), 0),
              (0, tns_data(oall8(5, "DELETE FROM missing_table")), 0),
              (1, tns_data(status + b"ORA-00942: table or view does not exist\n"), 9),
              (0, tns_data(b"\x03\x0e\x06"), 0), (1, tns_data(b"\x08" + status), 0),
              (0, tns_data(oall8(7, "UPDATE emp SET sal = sal + 1")), 0)]
    yield "queries", plain, [
        txn(10, 11, "SELECT ename FROM emp WHERE deptno = 10", "select"),
        txn(12, 13, long_sql, "insert"),
        txn(14, 15, "DELETE FROM missing_table", "delete", code=942,
            msg="ORA-00942: table or view does not exist"),
        txn(16, 17, "COMMIT", "other"),
        txn(18, None, "UPDATE emp SET sal = sal + 1", "update"),
    ], [("SCOTT", "ORCLPDB1")] * 5
    yield "tls", [(0, TLS, 0)], [(None, 0, {"db_encrypted": True})], []


def resp(*args):
    return b"*%d\r\n" % len(args) + b"".join(b"$%d\r\n%s\r\n" % (len(a), a) for a in args)


def redis():
    plain = [(0, resp(b"AUTH", b"alice", b"s3cret"), 3), (1, b"+OK\r\n", 0),
             (0, resp(b"SELECT", b"2"), 0), (1, b"+OK\r\n", 1),
             (0, resp(b"SET", b"k", b"v") + resp(b"GET", b"k") + resp(b"DEL", b"k", b"missing"), 0),
             (1, b"+OK\r\n$1\r\nv\r\n:1\r\n", 0),
             (0, resp(b"LRANGE", b"l", b"0", b"-1"), 0),
             (1, b"*2\r\n$1\r\na\r\n*1\r\n:5\r\n", 3),
             (0, b"INCR counter\r\n", 2),
             (1, b"-ERR value is not an integer or out of range\r\n", 7),
             (0, resp(b"HELLO", b"3", b"AUTH", b"bob", b"pw"), 0),
             (1, b"%1\r\n+server\r\n+redis\r\n", 2),
             (0, resp(b"GET", b"pending"), 0)]
    yield "queries", plain, [
        txn(0, 1, "AUTH alice", "other"),
        txn(2, 3, "SELECT 2", "other"),
        txn(4, 5, "SET k v", "update"),
        txn(4, 5, "GET k", "select"),
        txn(4, 5, "DEL k missing", "delete", rows=1),
        txn(6, 7, "LRANGE l 0 -1", "select"),
        txn(8, 9, "INCR counter", "update", code=-1,
            msg="ERR value is not an integer or out of range"),
        txn(10, 11, "HELLO 3 AUTH bob", "other"),
        txn(12, None, "GET pending", "select"),
    ], [("", "")] + [("alice", "")] + [("alice", "2")] * 6 + [("bob", "2")]
    yield "tls", [(0, TLS, 0)], [(None, 0, {"db_encrypted": True})], []


def bson(doc):
    out = b""
    for key, value in doc.items():
        name = key.encode() + b"\x00"
        if isinstance(value, tuple):
            tag, raw = value
            out += {"oid": b"\x07", "i64": b"\x12", "date": b"\x09", "ts": b"\x11",
                    "regex": b"\x0b", "dec": b"\x13", "min": b"\xff", "max": b"\x7f"}[tag] + name
            out += raw
        elif value is None:
            out += b"\x0a" + name
        elif isinstance(value, bool):
            out += b"\x08" + name + bytes([value])
        elif isinstance(value, float):
            out += b"\x01" + name + struct.pack("<d", value)
        elif isinstance(value, int):
            out += b"\x10" + name + struct.pack("<i", value)
        elif isinstance(value, str):
            data = value.encode() + b"\x00"
            out += b"\x02" + name + struct.pack("<i", len(data)) + data
        elif isinstance(value, bytes):
            out += b"\x05" + name + struct.pack("<iB", len(value), 0) + value
        elif isinstance(value, list):
            out += b"\x04" + name + bson({str(i): v for i, v in enumerate(value)})
        else:
            out += b"\x03" + name + bson(value)
    return struct.pack("<i", len(out) + 5) + out + b"\x00"


def op_msg(request, response_to, doc, sequence=None):
    body = struct.pack("<I", 0) + b"\x00" + bson(doc)
    if sequence:
        ident, docs = sequence
        data = ident.encode() + b"\x00" + b"".join(bson(d) for d in docs)
        body += b"\x01" + struct.pack("<i", len(data) + 4) + data
    return struct.pack("<iiii", len(body) + 16, request, response_to, 2013) + body


def op_query(request, collection, doc):
    body = struct.pack("<I", 0) + collection.encode() + b"\x00" + struct.pack("<ii", 0, -1) + bson(doc)
    return struct.pack("<iiii", len(body) + 16, request, 0, 2004) + body


def op_reply(request, response_to, doc):
    body = struct.pack("<IqII", 8, 0, 0, 1) + bson(doc)
    return struct.pack("<iiii", len(body) + 16, request, response_to, 1) + body


def mongodb_legacy():
    item = {"_id": ("oid", bytes(range(12))), "big": ("i64", struct.pack("<q", -(1 << 40))),
            "at": ("date", struct.pack("<q", 1700000000000)), "ts": ("ts", struct.pack("<II", 1, 7)),
            "re": ("regex", b"^a\"b\x00i\x00"), "none": None, "dec": ("dec", bytes(16)),
            "lo": ("min", b""), "hi": ("max", b""), "f": 1.5, "bin": b"\x01\x02", "s": "\u4e2d\n"}
    plain = [(0, op_query(1, "admin.$cmd", {"saslStart": 1, "mechanism": "PLAIN",
                                            "payload": b"\x00carol\x00pw"}), 5),
             (1, op_reply(201, 1, {"done": True, "ok": 1.0}), 0),
             (0, op_query(2, "inv.$cmd", {"insert": "items", "documents": [item]}), 17),
             (1, op_reply(202, 2, {"n": 0, "writeErrors": [{"index": 0, "code": 11000,
                                                            "errmsg": "E11000 duplicate key"}],
                                   "ok": 1.0}), 0)]
    yield "legacy", plain, [
        txn(2, 3, '{"insert":"items","documents":[{"_id":{"$oid":"000102030405060708090a0b"},'
            '"big":-1099511627776,"at":{"$date":1700000000000},"ts":{"$timestamp":{"t":7,"i":1}},'
            '"re":{"$regex":"^a\\"b","$options":"i"},"none":null,"dec":"<opaque>",'
            '"lo":{"$minKey":1},"hi":{"$maxKey":1},"f":1.5,"bin":{"$binary":2},'
            '"s":"\u4e2d\\u000a"}]}', "insert", code=11000,
            msg="E11000 duplicate key", rows=0),
    ], [("carol", "inv")]


def mongodb():
    lsid = {"id": b"0123456789abcdef"}
    plain = [(0, op_msg(1, 0, {"saslStart": 1, "mechanism": "SCRAM-SHA-256",
                               "payload": b"n,,n=bob,r=abc", "$db": "admin"}), 7),
             (1, op_msg(101, 1, {"conversationId": 1, "done": False, "payload": b"r=abcd",
                                 "ok": 1.0}), 0),
             (0, op_msg(2, 0, {"find": "orders", "filter": {"status": "A", "qty": {"$gt": 5}},
                               "limit": 10, "lsid": lsid, "$db": "shop"}), 11),
             (1, op_msg(102, 2, {"cursor": {"firstBatch": [{"_id": 1}], "id": 0,
                                            "ns": "shop.orders"}, "ok": 1.0}), 0),
             (0, op_msg(3, 0, {"insert": "orders", "ordered": True, "$db": "shop"},
                        ("documents", [{"_id": 2, "item": "pen"}, {"_id": 3, "item": "ink"}])), 9),
             (1, op_msg(103, 3, {"n": 2, "ok": 1.0}), 0),
             (0, op_msg(4, 0, {"update": "orders", "updates": [{"q": {"_id": 2},
                               "u": {"$set": {"qty": 7}}}], "$db": "shop"}), 0),
             (1, op_msg(104, 4, {"n": 1, "nModified": 1, "ok": 1.0}), 5),
             (0, op_msg(5, 0, {"drop": "audit", "$db": "shop"}), 0),
             (1, op_msg(105, 5, {"ok": 0.0, "errmsg": "not authorized on shop to execute command",
                                 "code": 13, "codeName": "Unauthorized"}), 0),
             (0, op_msg(6, 0, {"delete": "orders", "deletes": [{"q": {"_id": 9}, "limit": 1}],
                               "$db": "shop"}), 0),
             (1, op_msg(106, 6, {"n": 0, "ok": 1.0}), 0),
             (0, op_msg(7, 0, {"find": "pending", "$db": "shop"}), 0)]
    yield "queries", plain, [
        txn(2, 3, '{"find":"orders","filter":{"status":"A","qty":{"$gt":5}},"limit":10}',
            "select"),
        txn(4, 5, '{"insert":"orders","ordered":true,"documents":[{"_id":2,"item":"pen"},'
            '{"_id":3,"item":"ink"}]}', "insert", rows=2),
        txn(6, 7, '{"update":"orders","updates":[{"q":{"_id":2},"u":{"$set":{"qty":7}}}]}',
            "update", rows=1),
        txn(8, 9, '{"drop":"audit"}', "ddl", code=13,
            msg="not authorized on shop to execute command"),
        txn(10, 11, '{"delete":"orders","deletes":[{"q":{"_id":9},"limit":1}]}', "delete",
            rows=0),
        txn(12, None, '{"find":"pending"}', "select"),
    ], [("bob", "shop")] * 6
    hello = bytes.fromhex("160303000b010000070303") + bytes(5)
    yield "tls", [(0, hello, 0)], [(None, 0, {"db_encrypted": True})], []
    yield from mongodb_legacy()


def write_rows(path, rows):
    path.write_text("".join(json.dumps(r, ensure_ascii=False, sort_keys=True) + "\n" for r in rows),
                    encoding="utf-8")


def generate(corpus):
    for proto, examples in (("mysql", mysql), ("pgsql", pgsql), ("tds", mssql),
                            ("tns", oracle), ("redis", redis), ("mongodb", mongodb)):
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
                    user, database = identities[i - 1]
                    row.update({k: v for k, v in (("db_user", user), ("db_name", database)) if v})
                    if r is not None:
                        row["resp_time_ms"] = ends[r] - ends[q]
                row.update(fields)
                rows.append(row)
            write_rows(out / f"{name}.db.jsonl", rows)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--fuzz-corpus", type=Path)
    generate(parser.parse_args().fuzz_corpus)
