import hashlib
import http.server
import json
import struct
import subprocess
import sys
import tempfile
import threading
import urllib.parse
from pathlib import Path


class ClickHouse(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        query = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query)["query"][0]
        data = self.rfile.read(int(self.headers["Content-Length"]))
        self.server.received.append((query, data))
        self.send_response(200)
        self.end_headers()

    def log_message(self, *_args):
        pass


def row_prefix(row):
    def string(name):
        value = row.get(name, "").encode()
        assert len(value) < 128
        return bytes([len(value)]) + value

    return (string("device_id") + string("link_tag") +
            struct.pack("<H", row.get("ingress_port", 0)) +
            b"".join(map(string, ("session_id", "record_id", "record_type", "schema_version"))) +
            struct.pack("<IQ", row["txn_seq"], row["out_seq"]) +
            b"".join(map(string, ("boot_id", "direction", "user_src", "user_dst",
                                  "asset_src", "asset_dst"))) +
            struct.pack("<Q", row["ts"]))


binary, fixture, expected = sys.argv[1:]
want = [json.loads(line) for line in Path(expected).read_text(encoding="utf-8").splitlines()]
for mode in ("rtc", "pipeline3"):
    with (tempfile.TemporaryDirectory(prefix=f"xdr-pcap-{mode}-") as out_dir,
          http.server.HTTPServer(("127.0.0.1", 0), ClickHouse) as server):
        server.received = []
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            result = subprocess.run(
                [binary, fixture, mode, out_dir, str(server.server_port), out_dir],
                capture_output=True, text=True, timeout=20)
        finally:
            server.shutdown()
            thread.join(timeout=5)
        if result.returncode != 0:
            sys.exit(f"{mode} replay failed ({result.returncode}): {result.stderr}")
        actual = [json.loads(line) for line in result.stdout.splitlines()]
        if actual != want:
            print("Expected:", json.dumps(want, indent=2))
            print("Actual:", json.dumps(actual, indent=2))
            sys.exit(1)
        ids = {row["record_id"] for row in actual}
        assert len(ids) == len(actual)
        assert [row["out_seq"] for row in actual] == list(range(1, len(actual) + 1))
        assert all(row["is_final"] for row in actual)

        out_path = Path(out_dir)
        ok_files = sorted(out_path.glob("*.ok"))
        assert len(ok_files) == 1, f"expected 1 .ok manifest, got {len(ok_files)}"
        manifest = json.loads(ok_files[0].read_text(encoding="utf-8"))
        data_file = out_path / manifest["file"]
        assert data_file.exists(), f"missing data file {data_file}"
        raw = data_file.read_bytes()
        assert manifest["file_size"] == len(raw)
        assert manifest["sha256"] == hashlib.sha256(raw).hexdigest()
        file_rows = [json.loads(line) for line in raw.decode("utf-8").splitlines()]
        assert len(file_rows) == manifest["record_count"] == len(actual)
        assert manifest["first_out_seq"] == 1
        assert manifest["last_out_seq"] == len(actual)
        assert file_rows == want
        assert all(query == "INSERT INTO probe_xdr_session FORMAT RowBinary"
                   for query, _ in server.received)
        payload = b"".join(data for _, data in server.received)
        stride, rest = divmod(len(payload), len(file_rows))
        assert rest == 0 and stride > 0
        for i, row in enumerate(file_rows):
            assert payload[i * stride:(i + 1) * stride].startswith(row_prefix(row))
        print(f"{mode} xDR completeness: {len(actual)} ended / {len(actual)} final, "
              f"out_seq 1..{len(actual)}, .ok SHA-256 and ClickHouse RowBinary identity verified")
