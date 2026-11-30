"""在两种调度模式下逐字段比对本协议的全部 PCAP。"""

import json
from pathlib import Path
import subprocess
import sys


def main():
    binary, directory, expected, *flags = sys.argv[1:]
    samples = sorted(Path(directory).glob("*.pcap"))
    fixtures = json.loads(Path(expected).read_text())
    assertions = 0
    assert {path.name for path in samples} == fixtures.keys()
    modes = ("rtc", "pipeline3")
    text = subprocess.check_output([binary, *flags, *map(str, samples)], text=True)
    groups = [json.loads(line) for line in text.splitlines()]
    assert len(groups) == len(samples) * len(modes), len(groups)
    replays = iter(groups)
    for sample in samples:
        mode_rows = []
        for mode in modes:
            actual = next(replays)
            assert isinstance(actual, list), (sample.name, mode, actual)
            assert all(row.pop("schema_version") == "1.0.0" and
                       row.pop("session_id") == "0000000000000001" for row in actual)
            expected_rows = fixtures[sample.name]
            assert len(actual) == len(expected_rows), (sample.name, actual, expected_rows)
            for received, wanted in zip(actual, expected_rows):
                assert received == wanted, (sample.name, mode, received, wanted)
                assertions += len(wanted) + 2
            mode_rows.append(actual)
        assert mode_rows[0] == mode_rows[1], sample.name
    protocol = "QUIC" if "--quic" in flags else "TLS"
    print(f"{protocol} PCAP: {len(samples)} 个样本 × 2 种调度，{assertions}/{assertions} 字段一致")


if __name__ == "__main__":
    main()
