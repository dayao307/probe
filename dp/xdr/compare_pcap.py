import json
import subprocess
import sys
from pathlib import Path

binary, fixture, expected = sys.argv[1:]
want = [json.loads(line) for line in Path(expected).read_text(encoding="utf-8").splitlines()]
for mode in ("rtc", "pipeline3"):
    result = subprocess.run([binary, fixture, mode], capture_output=True, text=True)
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
    print(f"{mode} xDR completeness: {len(actual)} ended / {len(actual)} final, "
          f"out_seq 1..{len(actual)}")
