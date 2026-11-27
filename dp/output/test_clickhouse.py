"""测试本地 HTTP 批量写入、失败后的续传以及 ClickHouse 的实际解码。"""

import http.server
import pathlib
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
import uuid


IMAGE = "clickhouse/clickhouse-server:25.8"


def reserved_port():
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    return sock, sock.getsockname()[1]


def driver(binary, port, spool, action, pending, delivered, *options):
    subprocess.run([binary, str(port), spool, action, str(pending), str(delivered), *options],
                   check=True, timeout=40)


def local_mock(binary, spool):
    with tempfile.TemporaryDirectory() as small_spool, reserved_port()[0] as refused:
        driver(binary, refused.getsockname()[1], small_spool, "oversize", "some", 0, "4096")
    with reserved_port()[0] as refused:
        driver(binary, refused.getsockname()[1], spool, "produce", 4, 0)

    requests = []

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            query = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query)["query"][0]
            data = self.rfile.read(int(self.headers["Content-Length"]))
            requests.append((query, data))
            self.send_response(200)
            self.end_headers()
            if query.endswith("probe_xdr_alert FORMAT RowBinary") and not self.server.accept_alert:
                self.wfile.write(b"ClickHouse exception after status headers\n")

        def log_message(self, *_args):
            pass

    with http.server.HTTPServer(("127.0.0.1", 0), Handler) as httpd:
        httpd.accept_alert = False
        thread = threading.Thread(target=httpd.serve_forever, daemon=True)
        thread.start()
        try:
            driver(binary, httpd.server_port, spool, "replay", 1, 3)
            assert requests[0][0] == "INSERT INTO probe_xdr_session FORMAT RowBinary", requests
            body = requests[0][1]
            assert len(body) % 3 == 0 and len(body) > 0
            stride = len(body) // 3
            for i in range(3):
                row = body[i * stride:(i + 1) * stride]
                assert row.startswith(b"\x04test\x03lan\x00\x00\x10" +
                                      f"{i + 1:016x}".encode() + b"\x00\x07session\x051.0.0")
                assert struct.pack("<Q", 1700000000123456789) in row
                assert struct.pack("<Q", 67) in row
            assert all("probe_xdr_alert" in query for query, _ in requests[1:])
            assert len(requests) >= 2
            first_alert_body = requests[1][1]
            requests.clear()
            httpd.accept_alert = True
            driver(binary, httpd.server_port, spool, "replay", 0, 1)
            assert requests == [("INSERT INTO probe_xdr_alert FORMAT RowBinary", first_alert_body)]
        finally:
            httpd.shutdown()
            thread.join(timeout=5)
    print("ClickHouse mock: batch payload, failed final response, and restart checkpoint verified")
    return 0


def docker(*args, **kwargs):
    return subprocess.run(["docker", *args], text=True, capture_output=True,
                          timeout=kwargs.pop("timeout", 30), **kwargs)


def wait_for_server(name):
    for _ in range(30):
        if docker("exec", name, "clickhouse-client", "--query", "SELECT 1").returncode == 0:
            return
        time.sleep(1)
    raise RuntimeError("ClickHouse did not start within 30 seconds")


def real_server(binary, spool, ddl):
    if not shutil.which("docker") or docker("info").returncode != 0:
        print("SKIP: Docker daemon unavailable")
        return 77
    if docker("image", "inspect", IMAGE).returncode != 0:
        try:
            pulled = docker("pull", IMAGE, timeout=65)
        except subprocess.TimeoutExpired:
            print("SKIP: ClickHouse image pull timed out")
            return 77
        if pulled.returncode != 0:
            print(f"SKIP: ClickHouse image unavailable: {pulled.stderr.strip()}")
            return 77

    held, port = reserved_port()
    held.close()

    name = f"probe-t25-clickhouse-{uuid.uuid4().hex[:12]}"
    try:
        started = docker("run", "-d", "--name", name, "-p", f"127.0.0.1:{port}:8123",
                         "-e", "CLICKHOUSE_SKIP_USER_SETUP=1", IMAGE)
        if started.returncode != 0:
            if ("does not match the specified platform" in started.stderr or
                    "no matching manifest" in started.stderr):
                print(f"SKIP: ClickHouse image architecture unavailable: {started.stderr.strip()}")
                return 77
            raise RuntimeError(started.stderr)
        wait_for_server(name)
        create = docker("exec", "-i", name, "clickhouse-client", "--multiquery",
                        input=pathlib.Path(ddl).read_text())
        if create.returncode != 0:
            raise RuntimeError(create.stderr)
        docker("stop", "-t", "5", name, check=True)
        driver(binary, port, spool, "produce", 4, 0)
        docker("start", name, check=True)
        wait_for_server(name)
        driver(binary, port, spool, "replay", 0, 4)
        query = ("SELECT session_id, device_id, toUnixTimestamp64Nano(ts), up_bytes, "
                 "toString(src_ip), toString(dst_ip), src_mac, vlan_id "
                 "FROM probe_xdr_session ORDER BY session_id")
        result = docker("exec", name, "clickhouse-client", "--query", query, check=True)
        assert result.stdout.splitlines() == [
            f"{i:016x}\ttest\t1700000000123456789\t67\t::ffff:192.0.2.1\t2001:db8::1"
            "\t00:01:02:03:04:05\t[7,4094]" for i in range(1, 4)
        ], result.stdout
        result = docker("exec", name, "clickhouse-client", "--query",
                        "SELECT session_id, record_type FROM probe_xdr_alert", check=True)
        assert result.stdout == "0000000000000004\talert\n", result.stdout
    except (AssertionError, RuntimeError, subprocess.SubprocessError):
        logs = docker("logs", "--tail", "30", name)
        print(logs.stdout + logs.stderr, file=sys.stderr)
        raise
    finally:
        docker("rm", "-f", "-v", name)
    print("ClickHouse Docker: disconnected batch recovered and RowBinary read back without loss")
    return 0


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as directory:
        if len(sys.argv) == 2:
            sys.exit(local_mock(sys.argv[1], directory))
        sys.exit(real_server(sys.argv[1], directory, sys.argv[2]))
