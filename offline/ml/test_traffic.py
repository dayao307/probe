# author : devin_ai

import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from traffic import build_traffic, main

MONDAY = 4 * 86400
WEEK = 7 * 86400


def minute(ts, count, scope="link", key="uplink"):
    return {"start_unix_s": ts, "scope": scope, "key": key, "bytes": count}


def session(ts, peer, port=443, transport="tcp"):
    return {"start_unix_s": ts, "asset": "server", "peer": peer, "transport": transport, "service_port": port}


class TrafficTests(unittest.TestCase):
    def test_nearline_scope_key_uses_utf8_byte_limit(self):
        name = "网" * 85 + "A"
        snapshot = build_traffic([minute(MONDAY, 0, key="WAN Uplink"), minute(MONDAY, 1, "asset", name)],
                                 [session(MONDAY, "peer") | {"asset": name}], MONDAY, MONDAY + 60, 1)
        self.assertEqual([row["key"] for row in snapshot["baselines"]], [name, "WAN Uplink"])
        self.assertEqual(snapshot["assets"][0]["asset"], name)
        for invalid in ("", name + "B", chr(0xD800)):
            with self.subTest(invalid=invalid), self.assertRaisesRegex(ValueError, "minute row"):
                build_traffic([minute(MONDAY, 0, key=invalid)], [], MONDAY, MONDAY + 60, 1)

    def test_seasonal_minutes_keep_zero_and_exclude_gaps(self):
        rows = [
            minute(MONDAY, 0), minute(MONDAY + 60, 120), minute(MONDAY + WEEK, 30),
            minute(MONDAY + 3600, 999), minute(MONDAY + 23 * 3600, 60, "asset", "server"),
            minute(MONDAY + 23 * 3600 + 60, 60, "asset", "server"),
            minute(MONDAY + 23 * 3600 + 120, 120, "asset", "server"),
        ]
        snapshot = build_traffic(rows, [], MONDAY, MONDAY + 2 * WEEK)
        self.assertEqual(snapshot["baselines"], [
            {"scope": "asset", "key": "server", "hour_of_week": 23, "samples": 3,
             "mean_bytes": 80, "p05_bytes": 60, "p95_bytes": 120},
            {"scope": "link", "key": "uplink", "hour_of_week": 0, "samples": 3,
             "mean_bytes": 50, "p05_bytes": 0, "p95_bytes": 120},
        ])
        self.assertEqual(snapshot, build_traffic(reversed(rows), [], MONDAY, MONDAY + 2 * WEEK))

    def test_asset_rank_and_week_boundary(self):
        rows = [session(MONDAY - 1, "other", 53, "udp")]
        rows += [session(MONDAY, f"peer{i:02}") for i in range(22)]
        rows += [session(MONDAY + 1, "peer21")]
        profile, = build_traffic([], rows, MONDAY - 60, MONDAY + 60)["assets"]
        self.assertEqual(profile["sessions"], 24)
        self.assertEqual(profile["hours"], [{"hour_of_week": 0, "sessions": 23},
                                           {"hour_of_week": 167, "sessions": 1}])
        self.assertEqual(profile["services"], [{"transport": "tcp", "port": 443, "sessions": 23},
                                              {"transport": "udp", "port": 53, "sessions": 1}])
        self.assertEqual(profile["peers"][:3], [{"peer": "peer21", "sessions": 2},
                                               {"peer": "other", "sessions": 1},
                                               {"peer": "peer00", "sessions": 1}])
        self.assertEqual(len(profile["peers"]), 20)

    def test_invalid_inputs(self):
        row = minute(MONDAY, 0)
        for rows in ([row, row], [row | {"bytes": True}], [row | {"bytes": -1}],
                     [row | {"extra": "bad"}], [minute(MONDAY + 1, 0)],
                     [minute(MONDAY + 60, 0)], [minute(MONDAY, 1, "worker")]):
            with self.subTest(rows=rows), self.assertRaisesRegex(ValueError, "minute row"):
                build_traffic(rows, [], MONDAY, MONDAY + 60)
        for row in (None, session(MONDAY, "peer", 0), session(MONDAY, "has space")):
            with self.subTest(row=row), self.assertRaisesRegex(ValueError, "session row"):
                build_traffic([], [row], MONDAY, MONDAY + 60)
        with self.assertRaisesRegex(ValueError, "training window"):
            build_traffic([], [], MONDAY, MONDAY)
        with self.assertRaisesRegex(ValueError, "minimum"):
            build_traffic([], [], MONDAY, MONDAY + 60, 0)

    def test_jsonl_cli(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source, sessions, out = (root / name for name in ("minutes", "sessions", "out"))
            source.write_text(json.dumps(minute(MONDAY, 4)) + "\n")
            sessions.write_text(json.dumps(session(MONDAY, "peer")) + "\n")
            args = ["traffic.py", "--minutes", str(source), "--sessions", str(sessions), "--output", str(out),
                    "--start", str(MONDAY), "--end", str(MONDAY + 60), "--min-samples", "1"]
            with patch("sys.argv", args):
                main()
            self.assertEqual(json.loads(out.read_bytes())["baselines"][0]["mean_bytes"], 4)
            source.write_text('{"bytes":0,"bytes":4}\n')
            with patch("sys.argv", args), patch("sys.stderr"), self.assertRaises(SystemExit):
                main()
            self.assertEqual(json.loads(out.read_bytes())["baselines"][0]["mean_bytes"], 4)
