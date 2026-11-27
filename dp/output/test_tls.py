"""用回环 TLS 服务验证报文 framing 与证书身份校验。"""

import json
from pathlib import Path
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile


TIMEOUT_SECONDS = 30


def run_case(binary, address, valid):
    with tempfile.TemporaryDirectory() as directory, socket.socket() as listener:
        key = Path(directory, "key.pem")
        cert = Path(directory, "ca.pem")
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                        "-subj", "/CN=syslog-test", "-addext", f"subjectAltName=IP:{address}",
                        "-days", "1", "-keyout", key, "-out", cert],
                       check=True, capture_output=True, timeout=TIMEOUT_SECONDS)
        server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        server.load_cert_chain(cert, key)
        listener.bind(("127.0.0.1", 0))
        listener.settimeout(TIMEOUT_SECONDS)
        listener.listen()
        port = listener.getsockname()[1]
        with subprocess.Popen([binary, "127.0.0.1", str(port), cert]) as client:
            raw, _ = listener.accept()
            with raw:
                raw.settimeout(TIMEOUT_SECONDS)
                try:
                    with server.wrap_socket(raw, server_side=True) as stream:
                        with stream.makefile("rb") as file:
                            digits = bytearray()
                            for _ in range(5):
                                byte = file.read(1)
                                if byte == b" ":
                                    break
                                if not byte.isdigit():
                                    raise AssertionError(f"Invalid syslog prefix: {digits!r}{byte!r}")
                                digits.extend(byte)
                            else:
                                raise AssertionError("Oversized syslog prefix")
                            count = int(digits)
                            message = file.read(count)
                except ssl.SSLError:
                    if valid:
                        raise
                else:
                    assert valid
                    header = b"<134>1 2023-11-14T22:13:20.123456Z test probe - - - "
                    assert count == len(message) and message.startswith(header), message
                    assert json.loads(message[len(header):])["up_bytes"] == 67
            assert client.wait(timeout=TIMEOUT_SECONDS) == (0 if valid else 1)


def main(binary):
    if shutil.which("openssl") is None:
        print("SKIP: openssl command unavailable")
        return 77
    run_case(binary, "127.0.0.1", True)
    run_case(binary, "127.0.0.2", False)
    print("Syslog TLS: verified octet count, payload and certificate identity rejection")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
