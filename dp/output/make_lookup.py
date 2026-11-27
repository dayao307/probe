"""从冻结的 XDR 枚举生成稀疏的 TLV ID → 描述符下标。"""

from pathlib import Path
import re
import sys


def make_lookup(header):
    for record, body in re.findall(r"enum dp_xdr_(\w+)_field_id \{(.*?)\};", header, re.S):
        names = re.findall(r"^\s*(DP_XDR_\w+_FIELD_\w+)\s*=\s*0x[0-9A-Fa-f]+,", body, re.M)
        names = [name for name in names if not name.endswith("_FIELD_BASE")]
        count = f"DP_XDR_{record.upper()}_FIELD_COUNT"
        yield f"_Static_assert({count} == {len(names)} && {count} < UINT8_MAX, \"XDR layout\");"
        yield f"static const uint8_t {record}_lookup[] = {{"
        for i, name in enumerate(names, 1):
            yield f"    [{name}] = {i},"
        yield "};"


header = Path(sys.argv[1]).read_text(encoding="utf-8")
Path(sys.argv[2]).write_text("\n".join(make_lookup(header)) + "\n", encoding="utf-8")
