#!/usr/bin/env python3
"""Decode G5LT binary TLV logs to JSON Lines."""

import json
import struct
import sys
from pathlib import Path

BASE = 0xE000
FIELDS = {
    BASE + 0: ("interface", "u8"),
    BASE + 1: ("message_type", "u8"),
    BASE + 2: ("procedure", "u8"),
    BASE + 3: ("roaming", "u8"),
    BASE + 4: ("http_status", "u16"),
    BASE + 5: ("method", "str"),
    BASE + 6: ("path", "str"),
    BASE + 7: ("supi", "str"),
    BASE + 8: ("gpsi", "str"),
    BASE + 9: ("pei", "str"),
    BASE + 10: ("home_plmn", "str"),
    BASE + 11: ("serving_plmn", "str"),
    BASE + 12: ("guami", "str"),
    BASE + 13: ("dnn", "str"),
    BASE + 14: ("snssai_sst", "str"),
    BASE + 15: ("snssai_sd", "str"),
    BASE + 16: ("pdu_session_id", "u16"),
    BASE + 17: ("sm_context_ref", "str"),
    BASE + 18: ("ue_location", "str"),
    BASE + 19: ("cause", "str"),
    BASE + 20: ("request_type", "str"),
    BASE + 21: ("rat_type", "str"),
    BASE + 22: ("access_type", "str"),
    BASE + 23: ("serving_nf_id", "str"),
    BASE + 24: ("smf_uri", "str"),
    BASE + 25: ("user_key", "str"),
    BASE + 26: ("user_node_id", "u64"),
    BASE + 27: ("roaming_basis", "str"),
    BASE + 28: ("n1_sm_msg_len", "u32"),
    BASE + 29: ("n2_sm_info_len", "u32"),
    BASE + 30: ("ue_ip", "str"),
    BASE + 31: ("ue_ipv6_prefix", "str"),
}


def value(kind: str, raw: bytes):
    if kind == "str":
        return raw.decode("utf-8", "replace")
    if kind == "u8":
        return raw[0]
    if kind == "u16":
        return struct.unpack("<H", raw)[0]
    if kind == "u32":
        return struct.unpack("<I", raw)[0]
    if kind == "u64":
        return struct.unpack("<Q", raw)[0]
    return raw.hex()


def decode(data: bytes):
    pos = 0
    while pos + 16 <= len(data):
        magic, version, payload_len, ts_ns = struct.unpack_from("<IHHQ", data, pos)
        if magic != 0x544C3547:
            raise ValueError(f"bad magic at offset {pos}: 0x{magic:08x}")
        pos += 16
        end = pos + payload_len
        if end > len(data):
            raise ValueError(f"truncated record at offset {pos}")
        item = {"ts_ns": ts_ns, "schema_version": version}
        cursor = pos
        while cursor + 4 <= end:
            field_id, length = struct.unpack_from("<HH", data, cursor)
            cursor += 4
            raw = data[cursor : cursor + length]
            if len(raw) != length:
                raise ValueError("truncated TLV value")
            cursor += length
            name, kind = FIELDS.get(field_id, (f"field_{field_id:#x}", "hex"))
            item[name] = value(kind, raw)
        if cursor != end:
            raise ValueError("trailing partial TLV header")
        yield item
        pos = end
    if pos != len(data):
        raise ValueError(f"trailing {len(data) - pos} byte(s)")


def main() -> int:
    if len(sys.argv) != 2:
        print(f"Usage: {Path(sys.argv[0]).name} <signaling.tlv>", file=sys.stderr)
        return 2
    try:
        for item in decode(Path(sys.argv[1]).read_bytes()):
            print(json.dumps(item, ensure_ascii=False, sort_keys=True))
    except (OSError, ValueError) as exc:
        print(f"decode failed: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
