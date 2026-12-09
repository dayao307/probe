#!/usr/bin/env python3
"""同一策略 PCAP 与 T42 RTC/pipeline3 逐命中对照。"""

import json
from pathlib import Path
import struct
import subprocess
import sys
from tempfile import TemporaryDirectory


offline, reference, capture = map(Path, sys.argv[1:])
rules = """\
alert tcp any any -> any any (content:"GET "; sid:811; rev:3; msg:"absolute";)
alert tcp any any -> any any (pcre:"/example[.]test/i"; sid:812;)
alert tcp any any -> any any (content:"not-found"; sid:813;)
"""


def pcapng_block(kind, data):
    size = len(data) + 12
    return struct.pack("<II", kind, size) + data + struct.pack("<I", size)


def pcapng_copy(source):
    raw = source.read_bytes()
    assert raw[:4] == bytes.fromhex("d4c3b2a1")
    blocks = [
        pcapng_block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1)),
        pcapng_block(1, struct.pack("<HHIHH4sI", 1, 0, 65535, 9, 1, b"\x09\0\0\0", 0)),
    ]
    offset = 24
    while offset < len(raw):
        sec, us, size, original = struct.unpack_from("<IIII", raw, offset)
        offset += 16
        ns = (sec * 1_000_000 + us) * 1_000
        head = struct.pack("<IIIII", 0, ns >> 32, ns & 0xFFFFFFFF, size, original)
        frame = raw[offset:offset + size]
        blocks.append(pcapng_block(6, head + frame + b"\0" * (-size % 4)))
        offset += size
    return b"".join(blocks)


def concurrent_flows(source, ports):
    raw = source.read_bytes()
    size = struct.unpack_from("<I", raw, 32)[0]
    frame = raw[40:40 + size]
    assert frame[12:14] == b"\x08\x00" and frame[23] == 6
    tcp_offset = 14 + (frame[14] & 0x0F) * 4
    return raw[:24] + b"".join(
        raw[24:40] + frame[:tcp_offset] + struct.pack("!H", port) + frame[tcp_offset + 2:]
        for port in ports
    )


with TemporaryDirectory() as directory:
    online_rules = Path(directory) / "online.rules"
    online_rules.write_text(rules)
    offline_rules = Path(directory) / "offline.rules"
    offline_rules.write_text(
        rules.replace(";)", "; metadata:tier T3;)") +
        'alert tcp any any -> any any (content:"GET "; sid:814;)\n'
    )
    output = subprocess.check_output([offline, offline_rules, capture], text=True)
    alerts = [json.loads(line) for line in output.splitlines()]
    assert [a["rule_id"] for a in alerts] == [811, 812], alerts
    assert all(a["record_type"] == "alert" and a["detect_mode"] == "offline" for a in alerts)
    seconds, microseconds = struct.unpack_from("<II", capture.read_bytes(), 24)
    assert all(a["ts"] == seconds * 10**9 + microseconds * 10**3 for a in alerts), alerts
    observed = [
        {"sid": a["rule_id"], "rev": a["rule_rev"], "hits": a["hits"]} for a in alerts
    ]
    for mode in ("rtc", "pipeline"):
        output = subprocess.check_output([reference, capture, mode, online_rules], text=True)
        expected = [json.loads(line) for line in output.splitlines()]
        for a in expected:
            del a["session_id"]
        assert observed == expected, (mode, observed, expected)
    policy_capture = Path(directory) / "probe-0-01700000000000000000-000001.pcapng"
    policy_capture.write_bytes(pcapng_copy(capture))
    output = subprocess.check_output([offline, offline_rules, policy_capture], text=True)
    assert [json.loads(line) for line in output.splitlines()] == alerts
    corrupt = Path(directory) / "corrupt.pcap"
    corrupt.write_bytes(capture.read_bytes() + b"truncated")
    incomplete = subprocess.run([offline, offline_rules, corrupt], capture_output=True, check=False)
    assert incomplete.returncode != 0, incomplete
    offline_rules.write_text(
        'alert tcp any any -> any any (content:"GET "; flowbits:set,seed; sid:820;)\n'
        'alert tcp any any -> any any (content:"GET "; flowbits:isset,seed; '
        'flowbits:set,request; sid:821; metadata:tier T2;)\n'
        'alert tcp any any -> any any (content:"GET "; flowbits:isset,request; '
        'sid:822; metadata:tier T3;)\n'
        'alert tcp any any -> any any (content:"GET "; flowbits:isnotset,request; '
        'sid:823; metadata:tier T3;)\n'
    )
    output = subprocess.check_output([offline, offline_rules, capture], text=True)
    assert [json.loads(line)["rule_id"] for line in output.splitlines()] == [822], output
    ports = range(40000, 40000 + 4097)
    concurrent = Path(directory) / "concurrent.pcap"
    concurrent.write_bytes(concurrent_flows(capture, ports))
    output = subprocess.check_output([offline, offline_rules, concurrent], text=True)
    assert [(a["rule_id"], a["src_port"]) for a in map(json.loads, output.splitlines())] == [
        (822, port) for port in ports
    ]
    offline_rules.write_text('alert tcp any any -> any any (dsize:2; sid:815;)\n')
    unsupported = subprocess.run([offline, offline_rules, capture], capture_output=True, check=False)
    assert unsupported.returncode == 2 and not unsupported.stdout, unsupported
    check_unsup = subprocess.run(
        [offline, "--check", "--mode=offline", offline_rules],
        capture_output=True, text=True, check=False,
    )
    assert check_unsup.returncode == 2, check_unsup
    unsup_report = json.loads(check_unsup.stdout)
    assert unsup_report["engine"] == "suricata" and unsup_report["target_sids"] == [815], unsup_report
    check_retro_ok = subprocess.run(
        [offline, "--check", "--mode=retro", online_rules],
        capture_output=True, text=True, check=False,
    )
    assert check_retro_ok.returncode == 0, check_retro_ok
    retro_report = json.loads(check_retro_ok.stdout)
    assert retro_report["engine"] == "native" and retro_report["target_sids"] == [811, 812, 813], retro_report
    retro_out = subprocess.check_output([offline, "--mode=retro", online_rules, capture], text=True)
    retro_alerts = [json.loads(line) for line in retro_out.splitlines()]
    assert [a["rule_id"] for a in retro_alerts] == [811, 812], retro_alerts
    assert all(a["detect_mode"] == "retro" for a in retro_alerts), retro_alerts
    retro_unsup = Path(directory) / "retro_unsup.rules"
    retro_unsup.write_text(
        'alert http any any -> any any (http.uri; content:"/admin"; sid:830;)\n'
    )
    check_retro_unsup = subprocess.run(
        [offline, "--check", "--mode=retro", retro_unsup],
        capture_output=True, text=True, check=False,
    )
    assert check_retro_unsup.returncode == 2, check_retro_unsup
    assert json.loads(check_retro_unsup.stdout)["engine"] == "suricata"
    bad_rules = Path(directory) / "bad.rules"
    bad_rules.write_text("not a valid rule\n")
    check_bad = subprocess.run(
        [offline, "--check", bad_rules], capture_output=True, text=True, check=False,
    )
    assert check_bad.returncode == 1 and not check_bad.stdout, check_bad
    t1_only = Path(directory) / "t1_only.rules"
    t1_only.write_text('alert tcp any any -> any any (content:"GET "; sid:840; metadata:tier T1;)\n')
    check_t1 = subprocess.run(
        [offline, "--check", "--mode=offline", t1_only],
        capture_output=True, text=True, check=False,
    )
    assert check_t1.returncode == 0, check_t1
    t1_report = json.loads(check_t1.stdout)
    assert t1_report["engine"] == "native" and t1_report["target_sids"] == [], t1_report
    t1_replay = subprocess.run(
        [offline, "--mode=offline", t1_only, capture],
        capture_output=True, text=True, check=False,
    )
    assert t1_replay.returncode == 0 and not t1_replay.stdout, t1_replay
    t1_corrupt = subprocess.run(
        [offline, "--mode=offline", t1_only, corrupt],
        capture_output=True, text=True, check=False,
    )
    assert t1_corrupt.returncode != 0, t1_corrupt
print("T3 net_pcap hits match T42 RTC and pipeline3; retro and --check verified")
