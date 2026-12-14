#!/usr/bin/env python3
"""验证生产 net_pcap 回放的话单、文件清单与 ClickHouse 行。"""

import argparse
from collections import Counter
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import sys
from tempfile import TemporaryDirectory
import uuid

from run import MODE_CPUS, ROOT, read_pcap, run_probe

sys.path.insert(0, str(ROOT / "dp/output"))
from test_clickhouse import IMAGE, docker, reserved_port, wait_for_server

MODES = ("rtc", "pipeline3")
SCHEMA = ROOT / "schema/gen/clickhouse.sql"
RULES = ROOT / "tests/detect/t13.rules"
RULE_CATEGORIES = {int(sid): category for category, sid in re.findall(
    r'msg:"T13 ([a-z0-9-]+)";.*?sid:(\d+);', RULES.read_text(encoding="utf-8"))}
TIME_CONTROLS = tuple(ROOT / "tests/pcap/protocols/behavior-controls" / f"spaced-{name}.pcap"
                      for name in ("syn", "dns"))
SCAN = ROOT / "tests/pcap/attacks/scanning/sample-01.pcap"
DHCP = ROOT / "tests/pcap/protocols/dhcp/broadcast-replies.pcap"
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
                   "tftp/read.pcap", "smb-cifs/ntlm-login.pcap", "telnet/t37-handshake.pcap",
                   "vnc/t37-handshake.pcap", "ntlm/smb-guest-fallback.pcap"))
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
    if type_name.startswith(("UInt", "DateTime64")):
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
        diff = {k: (got.get(k), v) for k, v in want.items()
                if k != "tls_cert_self_signed" and got.get(k) != v}
        assert not diff, diff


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


def check_t13_alerts(sample, rows):
    alerts = [row for row in rows if row["record_type"] == "alert"]
    if sample["kind"] == "attack":
        assert alerts, "no T13 alert"
        assert {RULE_CATEGORIES.get(row["rule_id"]) for row in alerts} == {sample["category"]}, (
            sample["category"], [row["rule_id"] for row in alerts])
        final = {row["session_id"]: row for row in rows
                 if row["record_type"] == "session" and row["is_final"]}
        counts = Counter(row["session_id"] for row in alerts)
        for session, count in counts.items():
            assert session in final and final[session]["alert_count"] == count, (session, count)
    elif sample["kind"] == "protocol":
        assert not alerts, [row["rule_id"] for row in alerts]


def replay(binary, captures, root, port, manifest=None):
    all_rows, failures = [], 0
    for index, capture in enumerate(captures):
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
            if port:
                extra += ["output.clickhouse_host = 127.0.0.1", f"output.clickhouse_port = {port}",
                          f"output.spool_dir = {work / 'spool'}"]
            try:
                summary = run_probe(binary, [capture], work, 0, mode, extra)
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
                if manifest is not None and rules == RULES:
                    check_t13_alerts(manifest[capture], rows)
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
                elif capture.parent.name in {"http-1x", "http-2"}:
                    check_http(capture, rows)
                    assert summary["http"]["pool_full"] == 0, summary["http"]
                    if capture in HTTP_SMOKE:
                        alerts = [r for r in rows if r["record_type"] == "alert"]
                        assert [r["rule_id"] for r in alerts] == [42901], alerts
                        sessions = {r["session_id"] for r in rows if r["record_type"] == "http"}
                        assert {r["session_id"] for r in alerts} == sessions, alerts
                if buffer_rule:
                    alerts = [r for r in rows if r["record_type"] == "alert"]
                    assert [r["rule_id"] for r in alerts] == [buffer_rule[2]], alerts
                    if capture.parent.name == "ftp":
                        ids = {r["ftp_data_session_id"] for r in rows if "ftp_data_session_id" in r}
                        sessions = {r["session_id"] for r in rows if r["record_type"] == "session"
                                    and r["session_id"].rsplit("-", 1)[-1] in ids}
                    else:
                        sessions = {r["session_id"] for r in rows
                                    if r["record_type"] in {"dns", "tls", "quic"}}
                    assert {r["session_id"] for r in alerts} == sessions, alerts
            except (AssertionError, RuntimeError) as error:
                failures += 1
                print(f"FAIL: {mode} {capture.relative_to(ROOT)}: {error}", flush=True)
        if len(rows_by_mode) == len(MODES) and rows_by_mode[MODES[0]] != rows_by_mode[MODES[1]]:
            failures += 1
            print(f"FAIL: {capture.relative_to(ROOT)} RTC/pipeline3 xDR differ", flush=True)
    print(f"net_pcap xDR: {len(captures)} samples × {len(MODES)} modes; "
          f"{len(all_rows)} records; {failures} failures", flush=True)
    return all_rows, failures


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--manifest", type=Path)
    parser.add_argument("--clickhouse", action="store_true")
    args = parser.parse_args()
    if len(os.sched_getaffinity(0)) < max(MODE_CPUS[mode] for mode in MODES):
        print("SKIP: insufficient CPUs for pipeline3")
        return 77
    if args.manifest:
        import yaml
        samples = yaml.safe_load(args.manifest.read_text(encoding="utf-8"))["samples"]
        captures = [ROOT / sample["file"] for sample in samples]
        assert captures and len(set(captures)) == len(captures)
        assert all(hashlib.sha256(path.read_bytes()).hexdigest() == sample["sha256"]
                   for path, sample in zip(captures, samples))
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
            rows, failures = replay(args.binary.resolve(), captures, Path(directory), port, manifest)
            if not args.manifest:
                assert Counter(row["record_type"] for row in rows) == {
                    "session": 4, "dns": 2, "alert": 4, "http": 2}
                control_rows, control_failures = replay(args.binary.resolve(), TIME_CONTROLS,
                                                         Path(directory) / "controls", port)
                rows.extend(control_rows)
                failures += control_failures
                ordered_rows, ordered_failures = replay(args.binary.resolve(), (SCAN, DHCP),
                                                         Path(directory) / "ordered", port)
                rows.extend(ordered_rows)
                failures += ordered_failures
                mail_rows, mail_failures = replay(args.binary.resolve(), MAIL_SMOKE,
                                                   Path(directory) / "mail", port)
                rows.extend(mail_rows)
                failures += mail_failures
                http_rows, http_failures = replay(args.binary.resolve(), HTTP_SMOKE + HTTP_GAPS,
                                                   Path(directory) / "http", port)
                rows.extend(http_rows)
                failures += http_failures
                secure_samples = tuple(ROOT / "tests/pcap/protocols" / name
                                       for name in BUFFER_SMOKE if not name.startswith("dns/"))
                secure_rows, secure_failures = replay(args.binary.resolve(), secure_samples,
                                                       Path(directory) / "secure", port)
                rows.extend(secure_rows)
                failures += secure_failures
                app_rows, app_failures = replay(args.binary.resolve(), APP_SMOKE,
                                                Path(directory) / "application", port)
                rows.extend(app_rows)
                failures += app_failures
        if port:
            count = read_clickhouse(container, rows)
            print(f"ClickHouse: {count} rows match every generated DDL column")
        return bool(failures)
    finally:
        if port:
            docker("rm", "-f", container)


if __name__ == "__main__":
    sys.exit(main())
