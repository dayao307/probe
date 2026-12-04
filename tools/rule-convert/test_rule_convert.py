# author : devin_ai

import base64
import json
import subprocess
import sys
import tempfile
from pathlib import Path


def run(binary, *args, data=b""):
    return subprocess.run([binary, *args], input=data, capture_output=True, check=False)


def main(binary):
    header = b"alert tcp any any -> any any ("
    lines = (
        b"  # alert disabled \\" + b"\r\n\n\t"
        + header
        + b'msg:"a\\' + b"\r\n"
        + b'b"; sid:10; metadata:tier T1; \\' + b"\r\n"
        + b"  dsize:2; other;)\r\n"
        + header + b"sid:11; \\" + b"\n"
        + b"  offset:bad;)\n"
        + header + b"sid:12; classtype:network-scan;)"
    )
    converted = run(binary, "-", data=lines)
    assert converted.returncode == 1, converted.stderr
    first, second = map(json.loads, converted.stdout.splitlines())
    assert first == {
        "file": "-",
        "line": 3,
        "sid": 10,
        "rev": 0,
        "tier": "T3",
        "unsupported": [
            {"keyword": "dsize", "line": 5},
            {"keyword": "other", "line": 5},
        ],
        "rule_b64": base64.b64encode(
            header + b'msg:"ab"; sid:10; metadata:tier T1;   dsize:2; other;)'
        ).decode(),
    }
    assert (second["line"], second["sid"], second["tier"]) == (8, 12, "T2")
    assert second["unsupported"] == []
    assert b"-:5: unsupported keyword: dsize (sid 10, T3)" in converted.stderr
    assert b"-:7: error: content modifier without content" in converted.stderr

    with tempfile.TemporaryDirectory() as path:
        extra = Path(path) / 'a"b.rules'
        extra.write_bytes(header + b"sid:42;rev:3;)\n")
        report = run(binary, "--report", str(extra), "-", data=lines)
        assert report.returncode == 1
        assert json.loads(report.stdout) == {
            "total": 4,
            "parsed": 3,
            "supported": 2,
            "unsupported": 1,
            "invalid": 1,
            "support_pct": 50.0,
        }
        result = run(binary, str(extra))
        assert result.returncode == 0
        assert json.loads(result.stdout)["file"] == str(extra)
        assert json.loads(result.stdout)["rev"] == 3
        assert run(binary, str(extra) + ".missing").returncode == 2

    # Cross an fread chunk boundary inside CRLF and recover from oversized records.
    bounded = (
        b"#" + b" " * 8190 + b"\r\n"
        + b" " * 20000 + header + b"sid:1;)\r\n"
        + b"x" * 20000 + b"\\\r\n"
        + header + b"sid:2;)\n"
        + header + b"sid:3;)\n"
        + b"\\" + b"\r\n"
    )
    result = run(binary, "-", data=bounded)
    assert result.returncode == 1
    assert [json.loads(line)["sid"] for line in result.stdout.splitlines()] == [1, 3]
    assert b"-:3: error: rule too long" in result.stderr
    assert b"-:6: error: dangling line continuation" in result.stderr

    parity = header + b'sid:4; msg:"x' + b"\\" * 2 + b'\\";)\n'
    result = run(binary, "-", data=parity + header + b"sid:5;)\n")
    assert result.returncode == 1
    assert b"-:1: error: unterminated quoted value" in result.stderr
    assert json.loads(result.stdout)["sid"] == 5

    exact = header + b"sid:6;)" + b" " * (16384 - len(header) - 7)
    result = run(binary, "-", data=exact + b"\\\r\n\r\n")
    assert result.returncode == 0
    assert base64.b64decode(json.loads(result.stdout)["rule_b64"]) == exact
    empty = run(binary, "--report", "-", data=b"\t# comment\n  ")
    assert empty.returncode == 0
    assert json.loads(empty.stdout)["total"] == 0
    assert run(binary, "--help").returncode == 0
    assert run(binary, "--wrong").returncode == 2
    assert run(binary).returncode == 2


if __name__ == "__main__":
    main(sys.argv[1])
