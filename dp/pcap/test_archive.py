#!/usr/bin/env python3
"""验证归档进程的 RowBinary、容量覆盖、离线重试和迁移恢复。"""

import contextlib
import http.server
import ipaddress
import json
import os
import shutil
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import urllib.parse
from pathlib import Path

ROW = struct.Struct("<QQQII16s16sHHBBBBHHI")
HEADER = struct.Struct("<8sIIIH2xQQI20x")
REASON = ("", "first_n", "alert", "ioc", "session", "rule", "pre_trigger")
STORE = "t26-test"


class ClickHouse(http.server.ThreadingHTTPServer):
    def __init__(self):
        super().__init__(("127.0.0.1", 0), Handler)
        self.requests = []
        self.responses = []
        self.credentials = None


class Handler(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        params = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query)
        assert params["wait_end_of_query"] == ["1"]
        assert params["lightweight_deletes_sync"] == ["1"]
        if self.server.credentials is not None:
            assert self.headers["X-ClickHouse-User"] == self.server.credentials[0]
            assert self.headers["X-ClickHouse-Key"] == self.server.credentials[1]
        payload = self.rfile.read(int(self.headers["Content-Length"]))
        self.server.requests.append((params["query"][0], payload))
        status, error = self.server.responses.pop(0) if self.server.responses else (200, b"")
        self.send_response(status)
        self.send_header("Content-Length", str(len(error)))
        self.end_headers()
        self.wfile.write(error)

    def log_message(self, *_):
        pass


@contextlib.contextmanager
def mock_clickhouse(context=None):
    with ClickHouse() as server:
        scheme = "http"
        if context is not None:
            server.socket = context.wrap_socket(server.socket, server_side=True)
            server.credentials = ("archive-test", "local-test")
            scheme = "https"
        loop = threading.Thread(target=server.serve_forever, daemon=True)
        loop.start()
        try:
            yield server, f"{scheme}://127.0.0.1:{server.server_port}/?database=test"
        finally:
            server.shutdown()
            loop.join()


def command(tool, url, hot, *opts):
    return [tool, "--once", "--hot", str(hot), "--store", STORE, "--clickhouse", url, *opts]


def run(tool, url, hot, *opts, success=True, env=None):
    result = subprocess.run(command(tool, url, hot, *opts), capture_output=True, text=True,
                            timeout=90, check=False, env=env)
    assert result.returncode == (0 if success else 1), result.stderr


def decode(body):
    rows = []
    cursor = 0
    while cursor < len(body):
        strings = []
        for _ in range(2):
            length = body[cursor]
            cursor += 1
            strings.append(body[cursor:cursor + length].decode())
            cursor += length
        assert strings[0] == STORE
        rows.append((strings[1], ROW.unpack_from(body, cursor)))
        cursor += ROW.size
    assert cursor == len(body)
    return rows


def addr(packed, ip_version):
    if ip_version == 0:
        return ""
    value = ipaddress.IPv6Address(packed)
    return str(value.ipv4_mapped if ip_version == 4 else value)


def writer_roundtrip(tool, writer, fixture, expected_file, work, server, url):
    subprocess.run([sys.executable, fixture, str(work)], check=True)
    hot = work / "writer"
    hot.mkdir()
    subprocess.run([writer, str(work / "part1.pcap"), str(work / "part1.policy"),
                    str(hot), "rtc"], check=True, stdout=subprocess.DEVNULL, timeout=90)
    assert list(hot.glob("*.pcapng"))
    run(tool, url, hot)
    got = []
    for query, body in server.requests:
        assert query.startswith("INSERT INTO pcap_index ") and query.endswith("FORMAT RowBinary")
        for shard, row in decode(body):
            (ts, session, offset, block_len, orig, src, dst, sport, dport, version,
             proto, _, reason, _, _, caplen) = row
            with (hot / f"{shard}.pcapng").open("rb") as file:
                file.seek(offset)
                kind, size, _, high, low, captured, original = struct.unpack("<7I", file.read(28))
            assert (kind, size, (high << 32) + low, captured, original) == (
                6, block_len, ts, caplen, orig)
            got.append(dict(ts_ns=ts, reason=REASON[reason], session=session, proto=proto,
                            src=addr(src, version), sport=sport, dst=addr(dst, version),
                            dport=dport, len=orig, caplen=caplen))
    want = [json.loads(line) for line in Path(expected_file).read_text().splitlines()]
    assert got == want, (got, want)
    before = len(server.requests)
    run(tool, url, hot)
    assert len(server.requests) == before
    server.requests.clear()


def make_shard(directory, seq, reason, count=1, *, legacy=False):
    opened = 1700000000000000000 + seq
    shard = directory / f"probe-0-{opened:020d}-{seq:06d}"
    shb = struct.pack("<IIIHHqI", 0x0A0D0D0A, 28, 0x1A2B3C4D, 1, 0, -1, 28)
    idb = struct.pack("<IIHHII", 1, 20, 1, 0, 65535, 20)
    epb = struct.pack("<7I4sI", 6, 36, 0, opened >> 32, opened & 0xFFFFFFFF, 4, 4, b"abcd", 36)
    shard.with_suffix(".pcapng").write_bytes(shb + idb + epb * count)
    rows = [ROW.pack(opened, 100 + seq, 48 + i * 36, 36, 4, b"\xc0\x00\x02\x01",
                     b"\xc0\x00\x02\x02", 36000, 443, 4, 6, 1, reason, 5, 2, 4)
            for i in range(count)]
    hints = 0 if legacy else (1 << 31) | (1 << reason)
    shard.with_suffix(".idx").write_bytes(HEADER.pack(b"PRBPIDX1", 1, 80, seq, 0, opened,
                                                     count, hints) + b"".join(rows))
    return shard


def retry_and_validate(tool, work, server, url):
    hot = work / "retry"
    hot.mkdir()
    large = make_shard(hot, 1, 2, 8193)
    bad = make_shard(hot, 2, 2, 2)
    idx = bad.with_suffix(".idx")
    idx.write_bytes(idx.read_bytes()[:-1])
    active = make_shard(hot, 3, 2)
    active.with_suffix(".pcapng").rename(active.with_suffix(".pcapng.part"))

    # ClickHouse 已接受首批，第二批返回错误（含延后错误响应）。
    server.responses.extend([(200, b""), (200, b"Code: delayed error")])
    run(tool, url, hot, success=False)
    assert not large.with_suffix(".indexed").exists()
    assert [len(decode(body)) for _, body in server.requests] == [8192, 1]

    run(tool, url, hot, success=False)  # 坏索引仍失败，但有效分片重试完成。
    assert server.requests[:2] == server.requests[2:]
    assert large.with_suffix(".indexed").exists()
    assert not bad.with_suffix(".indexed").exists()
    assert active.with_suffix(".pcapng.part").exists()
    server.requests.clear()


def retention_and_recovery(tool, work, server, url):
    hot, warm = work / "hot", work / "warm"
    hot.mkdir()
    warm.mkdir()
    marker = warm / ".pcap-warm"
    opts = ("--warm", str(warm), "--warm-bytes", "240")
    regular = make_shard(hot, 1, 1)
    archive = make_shard(hot, 2, 2, legacy=True)
    run(tool, url, hot, *opts, success=False)
    assert archive.with_suffix(".indexed").exists()
    assert not list(warm.glob("*pcapng"))

    marker.write_text(f"{STORE}\n")
    server.requests.clear()
    run(tool, url, hot, *opts, "--warm-after-seconds", "500000000")
    assert archive.with_suffix(".pcapng").exists()
    assert not list(warm.glob("*pcapng"))

    archived = warm / archive.name
    expected = archive.with_suffix(".pcapng").read_bytes()
    run(tool, url, hot, *opts)
    assert not archive.with_suffix(".pcapng").exists()
    assert archived.with_suffix(".pcapng").read_bytes() == expected
    assert archived.with_suffix(".indexed").exists()
    assert not server.requests  # 路径改变，索引键和引用保持稳定。

    # 温区淘汰旧分片，模拟 ClickHouse 断开。墓碑保留而磁盘已经回收。
    newer = make_shard(hot, 3, 3)
    server.responses.append((503, b"unavailable"))
    run(tool, url, hot, *opts, success=False)
    deletion = server.requests.pop()
    assert deletion[0] == f"DELETE FROM pcap_index WHERE store_id = '{STORE}' AND shard = '{archive.name}'"
    assert deletion[1] == b""
    assert not archived.with_suffix(".pcapng").exists() and archived.with_suffix(".evict").exists()
    run(tool, url, hot, *opts)
    assert server.requests[0] == deletion
    assert not archived.with_suffix(".evict").exists()
    assert len(decode(server.requests[1][1])) == 1
    assert (warm / newer.name).with_suffix(".pcapng").is_file()

    # 模拟复制后、删除热副本前崩溃。失去挂载时，保留唯一待恢复标记及热副本。
    moving = make_shard(hot, 4, 6)
    moving.with_suffix(".moving").touch()
    for suffix in (".pcapng", ".idx"):
        shutil.copy2(moving.with_suffix(suffix), (warm / moving.name).with_suffix(suffix))
    marker.unlink()
    run(tool, url, hot, *opts, "--hot-bytes", "230", success=False)
    assert moving.with_suffix(".pcapng").exists()
    assert not regular.with_suffix(".pcapng").exists()
    assert server.requests[-1][0].startswith("INSERT")
    marker.write_text(f"{STORE}\n")
    run(tool, url, hot, *opts, "--hot-bytes", "200")
    assert not moving.with_suffix(".moving").exists()
    assert not moving.with_suffix(".idx").exists()
    assert (warm / moving.name).with_suffix(".indexed").exists()
    assert len(list(warm.glob("*.pcapng"))) == 1

    older = make_shard(hot, 5, 1)
    newest = make_shard(hot, 6, 1)
    run(tool, url, hot, *opts, "--hot-bytes", "230")
    assert not older.with_suffix(".pcapng").exists()
    assert newest.with_suffix(".pcapng").exists()


def resume_partial_copy(tool, work, url):
    hot, warm = work / "resume-hot", work / "resume-warm"
    hot.mkdir()
    warm.mkdir()
    (warm / ".pcap-warm").write_text(f"{STORE}\n")
    shard = make_shard(hot, 1, 2)
    shard.with_suffix(".moving").touch()
    relocated = warm / shard.name
    index = relocated.with_suffix(".idx")
    partial = relocated.with_suffix(".pcapng.copy")
    shutil.copy2(shard.with_suffix(".idx"), index)
    expected = shard.with_suffix(".pcapng").read_bytes()
    partial.write_bytes(expected[:-1])
    previous_inode = index.stat().st_ino

    run(tool, url, hot, "--warm", str(warm), "--warm-bytes", "228")
    assert index.stat().st_ino == previous_inode
    assert not partial.exists() and not shard.with_suffix(".moving").exists()
    assert relocated.with_suffix(".pcapng").read_bytes() == expected
    assert not shard.with_suffix(".pcapng").exists()


def preserve_newer_warm_shards(tool, work, server, url):
    hot, warm = work / "ordering-hot", work / "ordering-warm"
    hot.mkdir()
    warm.mkdir()
    (warm / ".pcap-warm").write_text(f"{STORE}\n")
    oldest = make_shard(hot, 1, 2)
    incoming = make_shard(hot, 2, 1, count=2)
    newest = make_shard(hot, 3, 2)
    warm_flags = ("--warm", str(warm), "--warm-bytes", "456")
    run(tool, url, hot, *warm_flags)
    expected = {oldest.with_suffix(".pcapng").name, newest.with_suffix(".pcapng").name}
    assert {path.name for path in warm.glob("*.pcapng")} == expected

    server.requests.clear()
    run(tool, url, hot, *warm_flags, "--warm-reasons", "all")
    assert {path.name for path in warm.glob("*.pcapng")} == expected
    assert incoming.with_suffix(".pcapng").exists()
    assert not server.requests


def tls_identity(tool, work):
    key, cert = work / "test.key", work / "test.pem"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                    "-subj", "/CN=pcap-test",
                    "-addext", "subjectAltName=DNS:localhost",
                    "-days", "1", "-keyout", key, "-out", cert],
                   check=True, capture_output=True, timeout=30)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert, key)
    hot = work / "tls"
    hot.mkdir()
    shard = make_shard(hot, 1, 2)
    with mock_clickhouse(context) as (server, url):
        user, password = server.credentials
        env = dict(os.environ, SSL_CERT_FILE=str(cert), PCAP_CH_USER=user, PCAP_CH_PASSWORD=password)
        run(tool, url, hot, success=False, env=env)
        assert not server.requests and not shard.with_suffix(".indexed").exists()
        run(tool, url.replace("127.0.0.1", "localhost"), hot, env=env)
        assert len(server.requests) == 1 and shard.with_suffix(".indexed").exists()


def reject_remote_http(tool, work):
    hot = work / "transport"
    hot.mkdir()
    run(tool, "http://192.0.2.1:8123/", hot, success=False)


def main():
    tool, writer, fixture, expected = sys.argv[1:]
    with mock_clickhouse() as (server, url), tempfile.TemporaryDirectory() as temp:
        work = Path(temp)
        writer_roundtrip(tool, writer, fixture, expected, work, server, url)
        retry_and_validate(tool, work, server, url)
        retention_and_recovery(tool, work, server, url)
        resume_partial_copy(tool, work, url)
        preserve_newer_warm_shards(tool, work, server, url)
        reject_remote_http(tool, work)
        tls_identity(tool, work)


if __name__ == "__main__":
    main()
