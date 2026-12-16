#!/usr/bin/env python3
"""验证生产 net_pcap 回放的话单、文件清单与 ClickHouse 行。"""

import argparse
from collections import Counter
import hashlib
from http.server import BaseHTTPRequestHandler, HTTPServer
import ipaddress
import json
import os
from pathlib import Path
import re
import struct
import sys
from tempfile import TemporaryDirectory
from threading import Thread
from time import perf_counter
import uuid
import zlib

from run import MODE_CPUS, ROOT, read_pcap, read_pcap_frames, run_probe, write_pcap

sys.path.insert(0, str(ROOT / "dp/output"))
from test_clickhouse import IMAGE, docker, reserved_port, wait_for_server

MODES = tuple(MODE_CPUS)
SCHEMA = ROOT / "schema/gen/clickhouse.sql"
RULES = ROOT / "tests/detect/t13.rules"
ATTACK_SIDS = {
    "vulnerability-exploitation": (42001,) * 3,
    "sql-injection": (42002,) * 3,
    "xss": (42003,) * 3,
    "command-injection": (42004,) * 3,
    "file-inclusion": (42005,) * 3,
    "webshell": (42006,) * 3,
    "trojan-c2": (42007,) * 3,
    "worm": (42008,) * 3,
    "cryptomining": (42009,) * 3,
    "scanning": (42016, 42017, 42018, 42019, 42020, 42010),
    "brute-force": (42011, 42012, 42013),
    "dos-ddos": (42021, 42014, 42022, 42023, 42024, 42015),
}
TIME_CONTROLS = tuple(ROOT / "tests/pcap/protocols/behavior-controls" / f"spaced-{name}.pcap"
                      for name in ("syn", "dns"))
SCAN = ROOT / "tests/pcap/attacks/scanning/sample-01.pcap"
DHCP = ROOT / "tests/pcap/protocols/dhcp/broadcast-replies.pcap"
IOC = ROOT / "tests/pcap/protocols/ioc/t43-ioc.pcap"
IOC_IPS = ("192.0.2.1", "198.51.100.14", "2001:db8:1::2")
IOC_FIELDS = {
    "dns/sample-01.pcap": ((2, "sample1.test"),),
    "http-1x/t31-split.pcap": ((2, "split.example.test"),
                              (4, "http://split.example.test/split/path"),
                              (7, hashlib.sha256(b"abcdefghijklmnopqrstuvwxyz").hexdigest())),
    "tls-ssl/t33-certificate.pcap": (
        (2, "probe.fixture"), (8, "2e69d70ae69ab605ef8e8b948b0dbd5f"),
        (9, "084f01263cc1fb5649879a851841816a966888fa"),
        (10, "4305b08f7202eeeca54fa59627a9b40ace3f6623b4649d567063caf99aee6249")),
}
BASIC_EXPECTED = {**dict.fromkeys(("arp", "icmp", "ntp", "snmp"), "basic"),
                  "dhcp": "dhcp", "dns": "dns"}
MAIL_PROTOCOLS = ("smtp", "pop3", "imap")
MAIL_SMOKE = tuple(ROOT / f"tests/pcap/protocols/{proto}/{sample}.pcap"
                   for proto in MAIL_PROTOCOLS for sample in ("session", "mime"))
MAIL_MASKED_STRINGS = {"auth_user", "mail_from", "mail_subject", "mail_message_id"}
MAIL_MASKED_LISTS = {"mail_to", "mail_cc"}
HTTP_SMOKE = tuple(ROOT / "tests/pcap/protocols" / name for name in
                   ("http-1x/t31-split.pcap", "http-2/upgrade.pcap", "http-2/multiplex.pcap"))
HTTP_GAPS = tuple(ROOT / "tests/pcap/protocols" / name for name in
                  ("http-1x/t31-gap.pcap", "http-2/gap.pcap"))
HTTP_MASKED = {"http_cookie", "http_auth_user"}
HTTP_OPTIONAL = {"http_req_headers", "http_resp_headers", "http_req_body"}
SECURE_EXPECTED = {
    name: json.loads((ROOT / f"tests/pcap/expected/protocols/{stem}-t33.json").read_text())
    for name, stem in (("tls-ssl", "tls"), ("quic", "quic"))
}
BUFFER_SMOKE = {
    "dns/sample-01.pcap": ('udp', 'dns.query; content:"sample1.test"', 42902),
    "tls-ssl/t33-alert.pcap": ('tcp', 'tls.sni; content:"probe.fixture"', 42903),
    "tls-ssl/t33-certificate.pcap": ('tcp', 'tls.cert_subject; content:"CN=probe.fixture"', 42904),
    "tls-ssl/t33-retry.pcap": ('tcp', 'ja3.hash; content:"2e69d70ae69ab605ef8e8b948b0dbd5f"',
                              42905),
    "quic/t33-reordered-initial.pcap": ('udp', 'tls.sni; content:"quic.fixture"', 42906),
    "ftp/passive.pcap": ('tcp', 'file.data; content:"probe123"', 42907),
    "ftp/active.pcap": ('tcp', 'ftp.filename; content:"next.bin"', 42908),
    "ssh/t37-handshake.pcap": ('tcp', 'remote.client_version; content:"SSH-2.0-TestClient"', 42909),
    "mysql/queries.pcap": ('tcp', 'db.sql; content:"SELECT 1"', 42910),
    "ldap/bind.pcap": ('tcp', 'auth.user; content:"Li, Mei"', 42911),
    "smb-cifs/ntlm-login.pcap": ('tcp', 'smb.host; content:"WS-01"', 42912),
}
APP_EXPECTED = {
    **dict.fromkeys(("ssh", "telnet", "rdp", "vnc"), "remote"),
    **dict.fromkeys(("mysql", "pgsql", "tds", "tns", "redis", "mongodb"), "db"),
    **dict.fromkeys(("ldap", "kerberos", "ntlm", "radius"), "auth"),
    **dict.fromkeys(("ftp", "tftp"), "ftp"),
    "smb-cifs": "smb",
}
APP_SMOKE = tuple(ROOT / "tests/pcap/protocols" / name for name in
                  ("ssh/t37-handshake.pcap", "mysql/queries.pcap", "ldap/bind.pcap",
                   "kerberos/tgs-udp.pcap", "radius/access.pcap", "ftp/passive.pcap",
                   "ftp/active.pcap",
                   "tftp/read.pcap", "smb-cifs/ntlm-login.pcap", "telnet/t37-handshake.pcap",
                   "vnc/t37-handshake.pcap", "ntlm/smb-guest-fallback.pcap"))
SANITIZER_SAMPLES = (
    SCAN, DHCP, IOC, *TIME_CONTROLS,
    *(ROOT / "tests/pcap/protocols" / name for name in (
        "dns/sample-01.pcap", "smtp/mime.pcap", "http-1x/t31-split.pcap",
        "http-2/multiplex.pcap", "tls-ssl/t33-certificate.pcap", "quic/t33-reordered-initial.pcap",
        "ftp/active.pcap", "ftp/passive.pcap", "smb-cifs/ntlm-login.pcap",
        "mysql/queries.pcap", "ldap/bind.pcap")),
)
APP_MASKED = {"remote_user", "db_user", "db_sql", "auth_user", "auth_domain", "auth_service",
              "auth_calling_station", "ftp_user", "smb_user", "smb_domain"}
TIMING = {"ts", "start_ts", "end_ts", "duration_ms", "resp_time_ms",
          "rtt_client_us", "rtt_server_us", "first_resp_ms"}
RUN_IDS = {"boot_id", "out_seq", "record_id", "session_id"}


def file_rows(path, summary):
    rows, listed = [], set()
    for ok in sorted(path.glob("*.ok")):
        manifest = json.loads(ok.read_text(encoding="utf-8"))
        data = path / manifest["file"]
        assert data.parent == path and data not in listed, manifest
        listed.add(data)
        raw = data.read_bytes()
        assert manifest["file_size"] == len(raw), manifest
        assert manifest["sha256"] == hashlib.sha256(raw).hexdigest(), manifest
        batch = list(map(json.loads, raw.splitlines()))
        assert len(batch) == manifest["record_count"] > 0, manifest
        seq = [row["out_seq"] for row in batch]
        assert seq == sorted(set(seq)), manifest
        assert (seq[0], seq[-1]) == (manifest["first_out_seq"], manifest["last_out_seq"]), manifest
        assert all(row["record_type"] == manifest["record_type"] and
                   row["device_id"] == manifest["device_id"] for row in batch), manifest
        rows.extend(batch)
    assert listed == set(path.glob("*.jsonl"))
    assert not list(path.glob("*.part"))
    assert sorted(row["out_seq"] for row in rows) == list(range(1, len(rows) + 1))
    assert summary["out_seq"] == summary["written"] == len(rows), summary
    assert len({row["record_id"] for row in rows}) == len(rows)
    assert len({row["boot_id"] for row in rows}) <= 1
    final = [row for row in rows if row["record_type"] == "session" and row["is_final"]]
    assert len({row["session_id"] for row in final}) == len(final)
    assert summary["ended"] == summary["final"] == len(final), summary
    return rows


def normalize(value, type_name):
    if type_name == "IPv6":
        addr = ipaddress.ip_address(value or "::")
        return str(addr if addr.version == 6 else ipaddress.IPv6Address("::ffff:" + str(addr)))
    if type_name.startswith("Array("):
        return [] if value is None else [normalize(v, type_name[6:-1]) for v in value]
    if type_name.startswith(("String", "LowCardinality")):
        return "" if value is None else value
    if type_name == "Bool":
        return bool(value)
    if type_name.startswith(("UInt", "Int", "DateTime64")):
        return 0 if value is None else int(value)
    if type_name.startswith("Float"):
        return 0.0 if value is None else float(value)
    raise ValueError(f"Unsupported ClickHouse type: {type_name}")


def read_clickhouse(container, all_rows):
    by_boot = {row["boot_id"] for row in all_rows}
    assert all(re.fullmatch(r"[0-9a-f]{32}", boot) for boot in by_boot)
    actual = 0
    for table, block in re.findall(r"CREATE TABLE IF NOT EXISTS (\w+)\s*\(\n(.*?)\n\)",
                                   SCHEMA.read_text(encoding="utf-8"), flags=re.S):
        columns = dict(re.findall(r"^ +`(\w+)` (.*?),?$", block, flags=re.M))
        kind = table.removeprefix("probe_xdr_")
        want = [row for row in all_rows if row["record_type"] == kind]
        projection = ", ".join(f"toUnixTimestamp64Nano(`{key}`) AS `{key}`"
                               if typ.startswith("DateTime64") else f"`{key}`"
                               for key, typ in columns.items())
        query = (f"SELECT {projection} FROM {table} ORDER BY boot_id, out_seq "
                 "FORMAT JSONEachRow")
        result = docker("exec", container, "clickhouse-client", "--query", query, check=True)
        observed = list(map(json.loads, result.stdout.splitlines()))
        assert len(observed) == len(want), (kind, len(observed), len(want))
        for got, row in zip(observed, sorted(want, key=lambda r: (r["boot_id"], r["out_seq"]))):
            expected = {key: normalize(row.get(key), typ) for key, typ in columns.items()}
            actual_fields = {key: normalize(got[key], typ) for key, typ in columns.items()}
            diff = {key: (expected[key], actual_fields[key]) for key in columns
                    if expected[key] != actual_fields[key]}
            assert not diff, (kind, row["record_id"], diff)
        actual += len(observed)
    assert actual == len(all_rows), (actual, len(all_rows))
    return actual


def content(rows):
    def fields(row):
        return {key: value for key, value in row.items()
                if key not in RUN_IDS | TIMING | {"ftp_data_session_id"}}

    sessions = {row["session_id"]: fields(row) for row in rows
                if row["record_type"] == "session" and row["is_final"]}
    by_short_id = {key.rsplit("-", 1)[-1]: value for key, value in sessions.items()}
    return Counter(json.dumps([fields(row), sessions.get(row["session_id"]),
                               by_short_id[row["ftp_data_session_id"]]
                               if "ftp_data_session_id" in row else None], sort_keys=True)
                   for row in rows)


def check_mail(capture, rows):
    baseline = (ROOT / "tests/pcap/expected/protocols" / capture.parent.name /
                f"{capture.stem}.mail.jsonl")
    expected = list(map(json.loads, baseline.read_text(encoding="utf-8").splitlines()))
    observed = sorted((r for r in rows if r["record_type"] in {"auth", "mail"}),
                      key=lambda r: r["out_seq"])
    assert len(observed) == len(expected), (observed, expected)
    for got, want in zip(observed, expected):
        projected = {k: "***" if k in MAIL_MASKED_STRINGS else v for k, v in want.items()
                     if k not in TIMING | RUN_IDS | MAIL_MASKED_LISTS}
        assert all(got.get(k) == v for k, v in projected.items()), (got, projected)
        assert MAIL_MASKED_LISTS.isdisjoint(got), got


def check_http(capture, rows):
    path = ROOT / "tests/pcap/expected/protocols" / capture.parent.name
    baseline = (path / "app" / f"{capture.stem}.pcap.jsonl" if capture.parent.name == "http-1x"
                else path / f"{capture.stem}.http2.jsonl")
    if not baseline.is_file():
        return
    expected = [r for r in map(json.loads, baseline.read_text().splitlines())
                if r["record_type"] == "http"]
    observed = sorted((r for r in rows if r["record_type"] == "http"), key=lambda r: r["out_seq"])
    assert len(observed) == len(expected), (len(observed), len(expected))
    for got, want in zip(observed, expected):
        projected = {k: "***" if k in HTTP_MASKED else v
                     for k, v in want.items() if k not in TIMING | RUN_IDS | HTTP_OPTIONAL}
        diff = {k: (got.get(k), v) for k, v in projected.items() if got.get(k) != v}
        assert not diff, diff
        assert HTTP_OPTIONAL.isdisjoint(got), got.keys()


def check_secure(capture, rows):
    expected = SECURE_EXPECTED[capture.parent.name][capture.name]
    observed = sorted((r for r in rows if r["record_type"] in {"tls", "quic"}),
                      key=lambda r: r["out_seq"])
    assert len(observed) == len(expected), (observed, expected)
    for got, want in zip(observed, expected):
        diff = {k: (got.get(k), v) for k, v in want.items() if got.get(k) != v}
        assert not diff, diff


def check_rule_free_tls(binary, work):
    capture = ROOT / "tests/pcap/protocols/tls-ssl/t33-certificate.pcap"
    timestamps = {ts for ts, _ in read_pcap_frames(capture)}
    work.mkdir()
    dest = work / "xdr"
    summary = run_probe(binary, [capture], work, 0, extra=[f"output.xdr_dir = {dest}"])
    rows = file_rows(dest, summary["xdr"])
    check_secure(capture, rows)
    assert all(r["ts"] in timestamps for r in rows if r["record_type"] == "tls"), rows


def check_flow_capacity(binary, work):
    work.mkdir()
    capture = work / "many-flows.pcap"
    frame = bytearray(read_pcap(ROOT / "tests/pcap/protocols/dns/sample-01.pcap")[0])
    assert frame[12:14] == b"\x08\x00" and frame[23] == 17
    udp = 14 + 4 * (frame[14] & 15)
    struct.pack_into("!H", frame, udp + 6, 0)
    count = 1030
    with capture.open("wb") as handle:
        handle.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for i in range(count):
            struct.pack_into("!H", frame, udp, 20000 + i)
            handle.write(struct.pack("<IIII", 1, i, len(frame), len(frame)))
            handle.write(frame)
    for capacity, active in ((None, 1024), (4096, count)):
        dest = work / str(active)
        overrides = [f"output.xdr_dir = {dest}"]
        if capacity is not None:
            overrides.append(f"dataplane.flow_capacity = {capacity}")
        summary = run_probe(binary, [capture], work, 0, extra=overrides)
        assert summary["flow"] == {
            "created": count, "evicted": count - active, "expired": 0, "active": active
        }, summary
        assert summary["xdr"]["final"] == count, summary


def check_tcp_rule_state(binary, work):
    work.mkdir()
    source = HTTP_SMOKE[0]
    handshake = read_pcap_frames(source)[:3]
    capture = work / "handshake.pcap"
    capture.write_bytes(source.read_bytes()[:24 + sum(16 + len(f) for _, f in handshake)])
    rules = work / "tcp-state.rules"
    rules.write_text(
        'alert tcp any any -> any any (msg:"Established"; flow:established; sid:42913;)\n'
        'alert tcp any any -> any any (msg:"Pending"; flow:not_established; sid:42914;)\n',
        encoding="utf-8")
    expected = [(handshake[0][0], 42914), (handshake[1][0], 42914), (handshake[2][0], 42913)]
    for mode in MODES:
        mode_dir = work / mode
        mode_dir.mkdir()
        dest = mode_dir / "xdr"
        summary = run_probe(binary, [capture], mode_dir, 0, mode, [
            f"output.xdr_dir = {dest}", f"detect.rules = {rules}"])
        rows = file_rows(dest, summary["xdr"])
        alerts = sorted((r["ts"], r["rule_id"]) for r in rows if r["record_type"] == "alert")
        assert alerts == expected, (mode, alerts, expected)


def check_spool_restart(binary, capture, work):
    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            self.rfile.read(int(self.headers["Content-Length"]))
            self.send_response(200)
            self.end_headers()

        def log_message(self, *_args):
            pass

    failed, recovered = work / "failed", work / "recovered"
    failed.mkdir(parents=True)
    recovered.mkdir()
    sock, port = reserved_port()
    spool = work / "spool"
    extra = ["output.clickhouse_host = 127.0.0.1", f"output.clickhouse_port = {port}",
             f"output.spool_dir = {spool}"]
    with sock:
        try:
            run_probe(binary, [capture], failed, 0, extra=[
                *extra, f"output.xdr_dir = {failed / 'xdr'}"])
        except RuntimeError as error:
            assert "data-plane service did not flush all records" in str(error), error
        else:
            raise AssertionError("ClickHouse unavailable but replay succeeded")
    with HTTPServer(("127.0.0.1", port), Handler) as server:
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            dest = recovered / "xdr"
            summary = run_probe(binary, [capture], recovered, 0, extra=[
                *extra, f"output.xdr_dir = {dest}"])
            rows = file_rows(dest, summary["xdr"])
            assert rows and summary["xdr"]["clickhouse"] == 2 * len(rows), summary
        finally:
            server.shutdown()
            thread.join()


def check_app(capture, rows):
    record_type = APP_EXPECTED[capture.parent.name]
    baseline = (ROOT / "tests/pcap/expected/protocols" / capture.parent.name /
                f"{capture.stem}.{record_type}.jsonl")
    expected = list(map(json.loads, baseline.read_text(encoding="utf-8").splitlines()))
    observed = sorted((r for r in rows if r["record_type"] == record_type),
                      key=lambda r: r["out_seq"])
    assert len(observed) == len(expected), (observed, expected)
    sessions = {r["session_id"] for r in rows if r["record_type"] == "session" and r["is_final"]}
    short_ids = {key.rsplit("-", 1)[-1] for key in sessions}
    for got, want in zip(observed, expected):
        projected = {k: "***" if k in APP_MASKED else v
                     for k, v in want.items() if k not in TIMING | RUN_IDS | {"ftp_data_session_id"}}
        diff = {k: (got.get(k), v) for k, v in projected.items() if got.get(k) != v}
        assert not diff, diff
        assert got["session_id"] in sessions, got
        if "ftp_data_session_id" in want:
            assert got["ftp_data_session_id"] in short_ids - {got["session_id"].rsplit("-", 1)[-1]}, got


def check_basic(capture, rows):
    protocol = capture.parent.name
    kind = BASIC_EXPECTED[protocol]
    suffix = "dns" if kind == "dns" else "basic"
    baseline = ROOT / "tests/pcap/expected/protocols" / protocol / f"{capture.stem}.{suffix}.jsonl"
    expected = list(map(json.loads, baseline.read_text(encoding="utf-8").splitlines()))
    observed = sorted((r for r in rows if r["record_type"] == kind), key=lambda r: r["out_seq"])
    assert len(observed) == len(expected), (observed, expected)
    for got, want in zip(observed, expected):
        diff = {k: (got.get(k), v) for k, v in want.items()
                if k not in TIMING | RUN_IDS and got.get(k) != v}
        assert not diff, diff


def check_dhcp_shared_flow(binary, work):
    work.mkdir()
    frames = read_pcap(DHCP)
    for index in (2, 3):
        frame = bytearray(frames[index])
        frame[75] = 3
        frames[index] = frame
    capture = work / "two-clients.pcap"
    write_pcap(capture, frames)
    for mode in MODES:
        mode_dir = work / mode
        mode_dir.mkdir()
        dest = mode_dir / "xdr"
        summary = run_probe(binary, [capture], mode_dir, 0, mode, [f"output.xdr_dir = {dest}"])
        rows = file_rows(dest, summary["xdr"])
        replies = sorted((r for r in rows if r["record_type"] == "dhcp"),
                         key=lambda r: r["txn_seq"])
        assert [(r["txn_seq"], r["dhcp_client_mac"]) for r in replies] == [
            (1, "02:00:00:00:00:02"), (2, "02:00:00:00:00:03")], replies
        assert len({r["session_id"] for r in replies}) == 1, replies


def write_ioc_fixture(work, fields):
    if fields:
        records = [(kind, 0, value.encode()) for kind, value in fields]
        limits = (0, 0, 0, 0, len(records), 4096)
    else:
        networks = map(ipaddress.ip_network, ("192.0.2.1", "198.51.100.0/24", "2001:db8:1::/48"))
        records = [(int(net.version == 6), net.prefixlen, net.network_address.packed)
                   for net in networks]
        limits = (2, 1, 1, 8, 0, 0)
    body = b"".join(struct.pack("<BBHI", kind, depth, len(key), index) + key
                    for index, (kind, depth, key) in enumerate(records, 1))
    header = struct.pack("<4sHH7IQI16x", b"PIOC", 1, 0, len(records), *limits, len(body),
                         zlib.crc32(body))
    (work / "ioc.pioc").write_bytes(header + body)
    (work / "ioc.meta.jsonl").write_text("".join(
        json.dumps({"id": i, "source": "T43 fixture", "threat_type": "test", "confidence": 80 + i})
        + "\n" for i in range(1, len(records) + 1)), encoding="utf-8")


def check_long_url_ioc(binary, work):
    work.mkdir()
    host = "split.example.test"
    path = "/" + "a" * 2030
    request = f"GET {path} HTTP/1.1\r\nHost: {host}\r\n\r\n".encode()
    frames = read_pcap(HTTP_SMOKE[0])[:4]
    header = frames.pop()[:54]
    sequence = struct.unpack_from("!I", header, 38)[0]
    for offset in range(0, len(request), 1200):
        payload = request[offset:offset + 1200]
        frame = bytearray(header)
        struct.pack_into("!H", frame, 16, 40 + len(payload))
        struct.pack_into("!I", frame, 38, sequence + offset)
        frames.append(frame + payload)
    capture = work / "long-url.pcap"
    write_pcap(capture, frames)
    write_ioc_fixture(work, [(4, f"http://{host}{path}")])
    dest = work / "xdr"
    summary = run_probe(binary, [capture], work, 0, extra=[
        f"output.xdr_dir = {dest}", f"detect.ioc_dir = {work}"])
    rows = file_rows(dest, summary["xdr"])
    alerts = [r for r in rows if r["record_type"] == "alert"]
    assert len(alerts) == 1, alerts
    alert = alerts[0]
    assert (alert["rule_id"], alert["ioc_source"], alert["confidence"], alert["category"]) == (
        1, "T43 fixture", 81, "test"), alert
    assert "ioc" not in alert, alert


def check_ioc(rows, fields):
    alerts = sorted((r for r in rows if r["record_type"] == "alert" and
                     r.get("ioc_source") == "T43 fixture"), key=lambda r: r["rule_id"])
    indicators = tuple(value for _, value in fields) if fields else IOC_IPS
    assert [(r["rule_id"], r["ioc"], r["ioc_source"], r["confidence"], r["category"])
            for r in alerts] == [(i, ip, "T43 fixture", 80 + i, "test")
                                 for i, ip in enumerate(indicators, 1)], alerts
    sessions = {r["session_id"]: r for r in rows if r["record_type"] == "session" and r["is_final"]}
    if fields:
        assert len({r["session_id"] for r in alerts}) == 1
        assert alerts[0]["session_id"] in sessions
        if any(kind == 7 for kind, _ in fields):
            assert alerts[-1]["record_id"].endswith("-file")
    else:
        assert alerts[0]["session_id"] == alerts[1]["session_id"] != alerts[2]["session_id"]
        counts = Counter(r["session_id"] for r in alerts)
        for alert in alerts:
            session = sessions[alert["session_id"]]
            assert session["alert_count"] == counts[alert["session_id"]]
            assert (alert["src_ip"], alert["dst_ip"]) == (session["src_ip"], session["dst_ip"])


def ipv4_tuple(frame):
    header = 14
    assert frame[12:14] == b"\x08\x00"
    proto = frame[header + 9]
    src = str(ipaddress.IPv4Address(frame[header + 12:header + 16]))
    dst = str(ipaddress.IPv4Address(frame[header + 16:header + 20]))
    transport = header + 4 * (frame[header] & 15)
    ports = struct.unpack_from("!HH", frame, transport) if proto in (6, 17) else (0, 0)
    return src, dst, *ports, proto


def check_t13_alerts(sample, capture, rows):
    alerts = [row for row in rows if row["record_type"] == "alert"]
    if sample["kind"] == "attack":
        category = sample["category"]
        sid = ATTACK_SIDS[category][int(capture.stem.rsplit("-", 1)[1]) - 1]
        assert [(row["rule_id"], row["rule_name"], row.get("category")) for row in alerts] == [
            (sid, f"T13 {category}", category)], alerts
        packets = read_pcap_frames(capture)
        trigger = 5 if category == "scanning" else 11 if category == "dos-ddos" else 0
        timestamp, frame = packets[trigger]
        want = ipv4_tuple(frame)
        keys = ("src_ip", "dst_ip", "src_port", "dst_port", "proto")
        alert = alerts[0]
        assert alert["ts"] == timestamp, (alert, timestamp)
        assert tuple(alert.get(key, 0) for key in keys) == want, (alert, want)
        final = {row["session_id"]: row for row in rows
                 if row["record_type"] == "session" and row["is_final"]}
        session = final[alert["session_id"]]
        assert tuple(session.get(key, 0) for key in keys) == want, (session, want)
        assert {key: row.get("alert_count", 0) for key, row in final.items()
                if row.get("alert_count", 0)} == {alert["session_id"]: 1}
    elif sample["kind"] == "protocol":
        assert not alerts, [row["rule_id"] for row in alerts]


def replay(binary, captures, root, port, manifest=None, ioc_fields=False, report_timing=False):
    all_rows, failures = [], 0
    for index, capture in enumerate(captures):
        fields = IOC_FIELDS.get(f"{capture.parent.name}/{capture.name}", ()) if ioc_fields else ()
        rows_by_mode = {}
        for mode in MODES:
            work = root / str(index) / mode
            dest = work / "xdr"
            dest.mkdir(parents=True)
            rules = RULES
            buffer_rule = BUFFER_SMOKE.get(f"{capture.parent.name}/{capture.name}")
            if capture in HTTP_SMOKE:
                rules = work / "http.rules"
                term = ('http.method; content:"POST"' if capture.stem == "multiplex"
                        else 'http.host; content:"example.test"')
                rules.write_text(
                    f'alert tcp any any -> any any (msg:"HTTP buffer"; {term}; sid:42901; rev:1;)\n')
            elif buffer_rule:
                proto, term, sid = buffer_rule
                rules = work / "parsed.rules"
                rules.write_text(
                    f'alert {proto} any any -> any any (msg:"Parsed buffer"; {term}; sid:{sid}; rev:1;)\n')
            extra = [f"output.xdr_dir = {dest}", f"detect.rules = {rules}"]
            if capture == IOC or fields:
                write_ioc_fixture(work, fields)
                extra += [f"detect.ioc_dir = {work}"]
                if capture == IOC:
                    extra += ["eal.memory_mb = 512"]
            if port:
                extra += ["output.clickhouse_host = 127.0.0.1", f"output.clickhouse_port = {port}",
                          f"output.spool_dir = {work / 'spool'}"]
            started = perf_counter() if report_timing else 0.0
            probe_done = None
            try:
                summary = run_probe(binary, [capture], work, 0, mode, extra)
                if report_timing:
                    probe_done = perf_counter()
                assert not summary["stage_errors"], summary
                assert summary["ports"][0]["ipackets"] == len(read_pcap(capture)), summary
                xdr = summary["xdr"]
                rows = file_rows(dest, xdr)
                ordered = summary["ordered"]
                assert not any(ordered[key] for key in ("rejected", "expired", "worker_full",
                                                        "late", "dhcp_full")), ordered
                if port:
                    assert xdr["clickhouse"] == len(rows), xdr
                all_rows.extend(rows)
                rows_by_mode[mode] = content(rows)
                if capture == IOC or fields:
                    check_ioc(rows, fields)
                elif manifest is not None and rules == RULES:
                    check_t13_alerts(manifest[capture], capture, rows)
                if capture in TIME_CONTROLS:
                    assert not any(row["record_type"] == "alert" for row in rows), (
                        "capture timestamps place packets outside the detection window")
                elif capture == SCAN:
                    alerts = [row for row in rows if row["record_type"] == "alert"]
                    assert [(row["rule_id"], row["src_port"]) for row in alerts] == [(42016, 40005)]
                    by_session = {row["session_id"]: row for row in rows
                                  if row["record_type"] == "session" and row["is_final"]}
                    trigger = by_session[alerts[0]["session_id"]]
                    assert trigger["src_port"] == 40005 and trigger["alert_count"] == 1
                elif capture.parent.name in BASIC_EXPECTED:
                    check_basic(capture, rows)
                elif capture.parent.name in MAIL_PROTOCOLS:
                    check_mail(capture, rows)
                elif capture.parent.name in SECURE_EXPECTED:
                    check_secure(capture, rows)
                    assert summary["tls"]["pool_full"] == 0, summary["tls"]
                elif capture.parent.name in APP_EXPECTED:
                    check_app(capture, rows)
                    if capture.parent.name == "ftp":
                        assert summary["ftp"]["ordered_timeout"] == 0, summary["ftp"]
                elif capture.parent.name in {"http-1x", "http-2"}:
                    check_http(capture, rows)
                    assert summary["http"]["pool_full"] == 0, summary["http"]
                    if capture in HTTP_SMOKE:
                        alerts = [r for r in rows if r["record_type"] == "alert" and not r.get("ioc")]
                        assert [r["rule_id"] for r in alerts] == [42901], alerts
                        sessions = {r["session_id"] for r in rows if r["record_type"] == "http"}
                        assert {r["session_id"] for r in alerts} == sessions, alerts
                if buffer_rule:
                    alerts = [r for r in rows if r["record_type"] == "alert" and not r.get("ioc")]
                    assert [r["rule_id"] for r in alerts] == [buffer_rule[2]], alerts
                    if buffer_rule[2] == 42907:
                        ids = {r["ftp_data_session_id"] for r in rows if "ftp_data_session_id" in r}
                        sessions = {r["session_id"] for r in rows if r["record_type"] == "session"
                                    and r["session_id"].rsplit("-", 1)[-1] in ids}
                    else:
                        kind = APP_EXPECTED.get(capture.parent.name)
                        sessions = {r["session_id"] for r in rows
                                    if r["record_type"] in {"dns", "tls", "quic", kind}}
                    assert {r["session_id"] for r in alerts} == sessions, alerts
            except (AssertionError, RuntimeError) as error:
                failures += 1
                print(f"FAIL: {mode} {capture.relative_to(ROOT)}: {error}", flush=True)
            finally:
                if report_timing:
                    finished = perf_counter()
                    probe_end = finished if probe_done is None else probe_done
                    print(f"TIMING: {mode} {capture.relative_to(ROOT)} "
                          f"probe={probe_end - started:.3f}s checks={finished - probe_end:.3f}s",
                          flush=True)
        if rows_by_mode:
            reference = next(iter(rows_by_mode))
            for mode, rows in rows_by_mode.items():
                if rows != rows_by_mode[reference]:
                    failures += 1
                    print(f"FAIL: {capture.relative_to(ROOT)} {reference}/{mode} xDR differ",
                          flush=True)
    print(f"net_pcap xDR: {len(captures)} samples × {len(MODES)} modes; "
          f"{len(all_rows)} records; {failures} failures", flush=True)
    return all_rows, failures


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    coverage = parser.add_mutually_exclusive_group()
    coverage.add_argument("--manifest", type=Path)
    coverage.add_argument("--sanitizer-subset", action="store_true",
                          help="replay the representative sanitizer samples in all modes")
    parser.add_argument("--clickhouse", action="store_true")
    args = parser.parse_args()
    if len(os.sched_getaffinity(0)) < max(MODE_CPUS[mode] for mode in MODES):
        print(f"SKIP: insufficient CPUs for {', '.join(MODES)}")
        return 77
    if args.manifest:
        import yaml
        samples = yaml.safe_load(args.manifest.read_text(encoding="utf-8"))["samples"]
        captures = [ROOT / sample["file"] for sample in samples]
        assert captures and len(set(captures)) == len(captures)
        assert all(hashlib.sha256(path.read_bytes()).hexdigest() == sample["sha256"]
                   for path, sample in zip(captures, samples))
    elif args.sanitizer_subset:
        captures = SANITIZER_SAMPLES
    else:
        captures = [ROOT / "tests/pcap/protocols/dns/sample-01.pcap",
                    ROOT / "tests/pcap/attacks/vulnerability-exploitation/sample-01.pcap"]
    port = None
    container = f"probe-t70-{uuid.uuid4().hex[:12]}"
    try:
        if args.clickhouse:
            sock, port = reserved_port()
            sock.close()
            docker("run", "-d", "--name", container, "-p", f"127.0.0.1:{port}:8123",
                   "-e", "CLICKHOUSE_SKIP_USER_SETUP=1", IMAGE, check=True)
            wait_for_server(container)
            docker("exec", "-i", container, "clickhouse-client", "--multiquery",
                   input=SCHEMA.read_text(encoding="utf-8"), check=True)
        with TemporaryDirectory(prefix="probe-t70-") as directory:
            manifest = dict(zip(captures, samples)) if args.manifest else None
            rows, failures = replay(args.binary.resolve(), captures, Path(directory), port,
                                    manifest, ioc_fields=args.sanitizer_subset,
                                    report_timing=args.sanitizer_subset)
            if not args.manifest and not args.sanitizer_subset:
                check_rule_free_tls(args.binary.resolve(), Path(directory) / "rule-free")
                check_flow_capacity(args.binary.resolve(), Path(directory) / "flow-capacity")
                check_tcp_rule_state(args.binary.resolve(), Path(directory) / "tcp-state")
                check_spool_restart(args.binary.resolve(), captures[0], Path(directory) / "spool")
                check_long_url_ioc(args.binary.resolve(), Path(directory) / "long-url")
                check_dhcp_shared_flow(args.binary.resolve(), Path(directory) / "shared-dhcp")
                assert Counter(row["record_type"] for row in rows) == {
                    "session": 2 * len(MODES), "dns": len(MODES), "alert": 2 * len(MODES),
                    "http": len(MODES)}
                control_rows, control_failures = replay(args.binary.resolve(), TIME_CONTROLS,
                                                         Path(directory) / "controls", port)
                rows.extend(control_rows)
                failures += control_failures
                ordered_rows, ordered_failures = replay(args.binary.resolve(), (SCAN, DHCP),
                                                         Path(directory) / "ordered", port)
                rows.extend(ordered_rows)
                failures += ordered_failures
                ioc_rows, ioc_failures = replay(args.binary.resolve(), (IOC,),
                                                 Path(directory) / "ioc", port)
                rows.extend(ioc_rows)
                failures += ioc_failures
                mail_rows, mail_failures = replay(args.binary.resolve(), MAIL_SMOKE,
                                                   Path(directory) / "mail", port)
                rows.extend(mail_rows)
                failures += mail_failures
                http_rows, http_failures = replay(args.binary.resolve(), HTTP_SMOKE + HTTP_GAPS,
                                                   Path(directory) / "http", port, ioc_fields=True)
                rows.extend(http_rows)
                failures += http_failures
                secure_samples = tuple(ROOT / "tests/pcap/protocols" / name
                                       for name in BUFFER_SMOKE
                                       if name.split("/")[0] in SECURE_EXPECTED)
                secure_rows, secure_failures = replay(args.binary.resolve(), secure_samples,
                                                       Path(directory) / "secure", port,
                                                       ioc_fields=True)
                rows.extend(secure_rows)
                failures += secure_failures
                app_rows, app_failures = replay(args.binary.resolve(), APP_SMOKE,
                                                Path(directory) / "application", port)
                rows.extend(app_rows)
                failures += app_failures
                dns_ioc_rows, dns_ioc_failures = replay(
                    args.binary.resolve(), (captures[0],), Path(directory) / "dns-ioc", port,
                    ioc_fields=True)
                rows.extend(dns_ioc_rows)
                failures += dns_ioc_failures
        if port:
            count = read_clickhouse(container, rows)
            print(f"ClickHouse: {count} rows match every generated DDL column")
        return bool(failures)
    finally:
        if port:
            docker("rm", "-f", container)


if __name__ == "__main__":
    sys.exit(main())
