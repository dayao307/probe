"""在两种调度模式下逐字段比对本协议的全部 PCAP。"""

import json
from pathlib import Path
import subprocess
import sys


def main():
    binary, directory, expected = sys.argv[1:]
    samples = sorted(Path(directory).glob("*.pcap"))
    fixtures = json.loads(Path(expected).read_text())
    assertions = 0
    assert {path.name for path in samples} == fixtures.keys()
    for sample in samples:
        modes = []
        for mode in ("rtc", "pipeline3"):
            text = subprocess.check_output([binary, str(sample), mode], text=True)
            actual = [json.loads(line) for line in text.splitlines()]
            assert all(row.pop("schema_version") == "1.0.0" and
                       row.pop("session_id") == "0000000000000001" for row in actual)
            expected_rows = fixtures[sample.name]
            assert len(actual) == len(expected_rows), (sample.name, actual, expected_rows)
            for received, wanted in zip(actual, expected_rows):
                assert received == wanted, (sample.name, mode, received, wanted)
                assertions += len(wanted) + 2
            modes.append(actual)
        assert modes[0] == modes[1], sample.name
    print(f"TLS PCAP: {len(samples)} 个样本 × 2 种调度，{assertions}/{assertions} 字段一致")


if __name__ == "__main__":
    main()
