"""用本地 HTTP 模拟服务核对沙箱请求及判定。"""

import hashlib
import http.server
import subprocess
import sys
import threading


class Sandbox(http.server.BaseHTTPRequestHandler):
    seen = []
    expected = {b"T44_TEST_MARKER": b"suspicious", b"sandbox only": b"malicious"}

    def do_POST(self):
        length = int(self.headers["Content-Length"])
        body = self.rfile.read(length)
        valid = (self.path == "/scan?v=1" and body in self.expected
                 and self.headers["X-File-SHA256"] == hashlib.sha256(body).hexdigest()
                 and self.headers["Content-Type"] == "application/octet-stream")
        if not valid:
            self.send_error(400)
            return
        self.seen.append(body)
        payload = b'{"verdict":"' + self.expected[body] + b'"}'
        self.send_response(200)
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, *args):
        pass


def main(binary, scanner):
    with http.server.HTTPServer(("127.0.0.1", 0), Sandbox) as server:
        worker = threading.Thread(target=server.serve_forever)
        worker.start()
        try:
            url = f"http://127.0.0.1:{server.server_port}/scan?v=1"
            subprocess.run([binary, scanner, url], check=True, timeout=30)
            assert Sandbox.seen == [b"T44_TEST_MARKER", b"sandbox only"], Sandbox.seen
        finally:
            server.shutdown()
            worker.join()


if __name__ == "__main__":
    main(*sys.argv[1:])
