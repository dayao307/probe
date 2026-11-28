import hashlib
import json
import subprocess
import sys
import tempfile
from pathlib import Path

binary, fixture, expected = sys.argv[1:]
want = [json.loads(line) for line in Path(expected).read_text(encoding="utf-8").splitlines()]
for mode in ("rtc", "pipeline3"):
    with tempfile.TemporaryDirectory(prefix=f"xdr-pcap-{mode}-") as out_dir:
        result = subprocess.run([binary, fixture, mode, out_dir], capture_output=True, text=True)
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
        print(f"{mode} xDR completeness: {len(actual)} ended / {len(actual)} final, "
              f"out_seq 1..{len(actual)}, .ok SHA-256 verified")
