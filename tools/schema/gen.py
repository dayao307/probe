#!/usr/bin/env python3
"""Generate committed XDR schemas and language bindings from fields.yaml."""

import argparse
import json
import re
import sys
from pathlib import Path

try:
    import yaml
except ImportError as error:
    raise SystemExit(
        "缺少 PyYAML；Ubuntu 安装 python3-yaml，openEuler 安装 python3-pyyaml"
    ) from error


ROOT = Path(__file__).resolve().parents[2]
SOURCE = ROOT / "schema" / "fields.yaml"
C_FIELD_TYPE_ORDER = (
    "bool",
    "bytes",
    "enum",
    "f64",
    "i64",
    "ip",
    "list_string",
    "mac",
    "string",
    "ts_ns",
    "u8",
    "u16",
    "u32",
    "u64",
    "list_u16",
)
ALLOWED_TYPES = set(C_FIELD_TYPE_ORDER)
LENGTH_TYPES = {"string", "bytes", "list_string", "list_u16"}
TRUNCATION_RECORDS = {
    "http",
    "dns",
    "tls",
    "quic",
    "mail",
    "ftp",
    "smb",
    "remote",
    "db",
    "auth",
    "dhcp",
    "basic",
}
NAME_PATTERN = re.compile(r"^[a-z][a-z0-9]*(?:_[a-z0-9]+)*$")
VERSION_PATTERN = re.compile(r"^\d+\.\d+\.\d+$")
GO_INITIALISMS = {
    "alpn": "ALPN",
    "app": "App",
    "arp": "ARP",
    "auth": "Auth",
    "cve": "CVE",
    "db": "DB",
    "dhcp": "DHCP",
    "dns": "DNS",
    "ftp": "FTP",
    "hassh": "HASSH",
    "http": "HTTP",
    "icmp": "ICMP",
    "id": "ID",
    "ioc": "IOC",
    "ip": "IP",
    "ja3": "JA3",
    "ja3s": "JA3S",
    "ja4": "JA4",
    "l7": "L7",
    "mac": "MAC",
    "md5": "MD5",
    "mitre": "MITRE",
    "ntp": "NTP",
    "oids": "OIDs",
    "pdu": "PDU",
    "quic": "QUIC",
    "rtt": "RTT",
    "sha1": "SHA1",
    "sha256": "SHA256",
    "smb": "SMB",
    "sni": "SNI",
    "snmp": "SNMP",
    "spn": "SPN",
    "sql": "SQL",
    "tcp": "TCP",
    "tls": "TLS",
    "uri": "URI",
    "xff": "XFF",
}


def all_fields(data):
    yield from data["common"]
    for record in data["records"].values():
        yield from record["fields"]


def record_fields(data, record):
    fields = []
    for field in [*data["common"], *data["records"][record]["fields"]]:
        fields.append(field)
        if field.get("truncatable") is True:
            fields.append(
                {
                    "name": f"{field['name']}_truncated",
                    "type": "bool",
                    "default_output": field["default_output"],
                    "sensitive": False,
                    "since": field["since"],
                    "desc": f"{field['name']}是否被截断",
                    "pb_id": field.get("truncated_pb_id"),
                }
            )
    return fields


def validate_schema(data):
    errors = []
    if not isinstance(data, dict):
        return ["schema root must be a mapping"]
    if not VERSION_PATTERN.fullmatch(str(data.get("schema_version", ""))):
        errors.append("schema_version must be a semantic version")
    common = data.get("common")
    records = data.get("records")
    if not isinstance(common, list) or not isinstance(records, dict) or not records:
        return errors + ["common must be a list and records must be a non-empty mapping"]

    common_names = set()
    all_pb_ids = set()
    for scope, fields in [("common", common)]:
        seen = set()
        for index, field in enumerate(fields):
            errors.extend(validate_field(field, f"{scope}[{index}]"))
            if not isinstance(field, dict):
                continue
            name = field.get("name")
            if isinstance(name, str):
                if name in seen:
                    errors.append(f"{scope}: duplicate field name {name}")
                seen.add(name)
                common_names.add(name)
            if field.get("truncatable") is True:
                errors.append(f"{scope}.{name}: common fields cannot be truncatable")
            for id_key in ("pb_id", "truncated_pb_id"):
                field_id = field.get(id_key)
                if field_id is not None:
                    if field_id in all_pb_ids:
                        errors.append(f"{scope}.{name}: duplicate {id_key} {field_id}")
                    all_pb_ids.add(field_id)

    for record_name, record in records.items():
        if not isinstance(record_name, str) or not NAME_PATTERN.fullmatch(record_name):
            errors.append(f"record name must be snake_case: {record_name!r}")
            continue
        if not isinstance(record, dict):
            errors.append(f"records.{record_name} must be a mapping")
            continue
        if not isinstance(record.get("desc"), str) or not record["desc"].strip():
            errors.append(f"records.{record_name}.desc is required")
        if not isinstance(record.get("emit_rule"), str) or not record["emit_rule"].strip():
            errors.append(f"records.{record_name}.emit_rule is required")
        fields = record.get("fields")
        if not isinstance(fields, list):
            errors.append(f"records.{record_name}.fields must be a list")
            continue
        seen = set()
        derived_names = set()
        for index, field in enumerate(fields):
            errors.extend(validate_field(field, f"records.{record_name}.fields[{index}]"))
            if not isinstance(field, dict):
                continue
            name = field.get("name")
            if isinstance(name, str):
                if name in derived_names:
                    errors.append(
                        f"records.{record_name}: {name} collides with a derived field"
                    )
                if name in seen:
                    errors.append(f"records.{record_name}: duplicate field name {name}")
                if name in common_names:
                    errors.append(
                        f"records.{record_name}.{name} duplicates a common field"
                    )
                seen.add(name)
            if field.get("truncatable") is True:
                if record_name not in TRUNCATION_RECORDS:
                    errors.append(
                        f"records.{record_name}.{name}: truncation markers are not allowed"
                    )
                derived_name = f"{name}_truncated"
                if (
                    derived_name in common_names
                    or derived_name in seen
                    or derived_name in derived_names
                ):
                    errors.append(
                        f"records.{record_name}: derived field {derived_name} collides"
                    )
                derived_names.add(derived_name)
            for id_key in ("pb_id", "truncated_pb_id"):
                field_id = field.get(id_key)
                if field_id is not None:
                    if field_id in all_pb_ids:
                        errors.append(
                            f"records.{record_name}.{name}: duplicate {id_key} {field_id}"
                        )
                    all_pb_ids.add(field_id)
        expanded_count = len(common) + len(fields) + sum(
            isinstance(field, dict) and field.get("truncatable") is True
            for field in [*common, *fields]
        )
        if expanded_count > 255:
            errors.append(f"records.{record_name}: C field ID range exceeds 255 entries")
    return errors


def validate_field(field, location):
    errors = []
    if not isinstance(field, dict):
        return [f"{location} must be a mapping"]
    required = {"name", "type", "default_output", "sensitive", "since", "desc"}
    missing = required.difference(field)
    if missing:
        errors.append(f"{location}: missing attributes {', '.join(sorted(missing))}")
    name = field.get("name")
    if not isinstance(name, str) or not NAME_PATTERN.fullmatch(name):
        errors.append(f"{location}.name must be snake_case")
    field_type = field.get("type")
    if field_type not in ALLOWED_TYPES:
        errors.append(f"{location}.type is not supported: {field_type!r}")
    if field_type in LENGTH_TYPES:
        max_len = field.get("max_len")
        if not isinstance(max_len, int) or isinstance(max_len, bool) or max_len <= 0:
            errors.append(f"{location}.max_len must be a positive integer")
        elif max_len > 65535:
            errors.append(f"{location}.max_len exceeds the C descriptor limit")
    elif "max_len" in field:
        max_len = field["max_len"]
        if not isinstance(max_len, int) or isinstance(max_len, bool) or not 0 <= max_len <= 65535:
            errors.append(f"{location}.max_len must fit uint16")
    if type(field.get("default_output")) is not bool:
        errors.append(f"{location}.default_output must be boolean")
    if type(field.get("sensitive")) is not bool:
        errors.append(f"{location}.sensitive must be boolean")
    if "truncatable" in field and type(field["truncatable"]) is not bool:
        errors.append(f"{location}.truncatable must be boolean")
    if field.get("truncatable") is True and field_type not in {"string", "list_string"}:
        errors.append(f"{location}: only string and list_string fields may be truncatable")
    if "truncated_pb_id" in field and field.get("truncatable") is not True:
        errors.append(f"{location}.truncated_pb_id requires truncatable: true")
    if field.get("truncatable") is True and field.get("truncated_pb_id") is None:
        errors.append(f"{location}.truncated_pb_id is required for truncatable fields")
    if not VERSION_PATTERN.fullmatch(str(field.get("since", ""))):
        errors.append(f"{location}.since must be a semantic version")
    if not isinstance(field.get("desc"), str) or not field["desc"].strip():
        errors.append(f"{location}.desc is required")
    if field_type == "enum":
        values = field.get("values")
        if not isinstance(values, list) or not values:
            errors.append(f"{location}.values is required for enum")
        elif (
            any(not isinstance(value, str) or not value for value in values)
            or len(values) != len(set(values))
        ):
            errors.append(f"{location}.values must contain unique non-empty strings")
        else:
            for value in values:
                if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", value):
                    errors.append(
                        f"{location}.values contains a value unsupported by Avro/protobuf: {value!r}"
                    )
    elif "values" in field:
        errors.append(f"{location}.values is allowed only for enum")
    for id_key in ("pb_id", "truncated_pb_id"):
        field_id = field.get(id_key)
        if field_id is not None:
            if (
                not isinstance(field_id, int)
                or isinstance(field_id, bool)
                or field_id <= 0
                or field_id > 536870911
                or 19000 <= field_id <= 19999
            ):
                errors.append(f"{location}.{id_key} is not a valid protobuf field number")
            elif field_id > 0xFF00:
                errors.append(
                    f"{location}.{id_key} cannot be mapped to a uint16 C TLV field ID"
                )
    return errors


def assign_pb_ids(data):
    next_id = max(
        (
            field[id_key]
            for field in all_fields(data)
            for id_key in ("pb_id", "truncated_pb_id")
            if id_key in field
        ),
        default=0,
    ) + 1
    for field in all_fields(data):
        if field.get("pb_id") is None:
            field["pb_id"] = next_id
            next_id += 1
        if field.get("truncatable") is True and field.get("truncated_pb_id") is None:
            field["truncated_pb_id"] = next_id
            next_id += 1


def pascal(name):
    return "".join(
        GO_INITIALISMS.get(part, part[:1].upper() + part[1:])
        for part in name.split("_")
    )


def record_type_name(record):
    return pascal(record) + "Record"


def avro_enum_name(record, field, common):
    scope = "Common" if common else pascal(record)
    return f"{scope}{pascal(field['name'])}"


def proto_enum_name(record, field, common):
    scope = "Common" if common else pascal(record)
    return f"Xdr{scope}{pascal(field['name'])}"


def proto_enum_value_name(enum_name, value):
    prefix = re.sub(r"[^A-Za-z0-9_]", "_", enum_name).upper()
    suffix = re.sub(r"[^A-Za-z0-9_]", "_", value).upper()
    return f"{prefix}_{suffix}"


def c_field_name(record, field):
    return f"DP_XDR_{record.upper()}_FIELD_{field['name'].upper()}"


def c_type(field_type):
    return f"DP_XDR_TYPE_{field_type.upper()}"


def c_field_id(field):
    return 0x00FF + field["pb_id"]


def render_c_header(data):
    lines = [
        "/* 自动生成，勿手改。来源：schema/fields.yaml。 */",
        "#ifndef PROBE_XDR_FIELDS_H",
        "#define PROBE_XDR_FIELDS_H",
        "",
        "#include <stddef.h>",
        "#include <stdint.h>",
        "",
        f'#define DP_XDR_SCHEMA_VERSION "{data["schema_version"]}"',
        "",
        "enum dp_xdr_field_type {",
    ]
    for index, field_type in enumerate(C_FIELD_TYPE_ORDER, 1):
        lines.append(f"    {c_type(field_type)} = {index},")
    lines.extend(
        [
            "};",
            "",
            "enum dp_xdr_field_flags {",
            "    DP_XDR_FIELD_DEFAULT_OUTPUT = 1U << 0,",
            "    DP_XDR_FIELD_SENSITIVE = 1U << 1,",
            "};",
            "",
            "struct dp_xdr_field_desc {",
            "    const char *name;",
            "    uint8_t type;",
            "    uint16_t max_len;",
            "    uint8_t flags;",
            "};",
            "",
        ]
    )
    for record in data["records"]:
        fields = record_fields(data, record)
        lines.append(f"enum dp_xdr_{record}_field_id {{")
        lines.append(f"    DP_XDR_{record.upper()}_FIELD_BASE = 0x0100,")
        for field in fields:
            lines.append(
                f"    {c_field_name(record, field)} = 0x{c_field_id(field):04X},"
            )
        lines.append(
            f"    DP_XDR_{record.upper()}_FIELD_COUNT = "
            f"{len(fields)},"
        )
        lines.append("};")
        lines.append(
            f"extern const struct dp_xdr_field_desc dp_xdr_{record}_fields[];"
        )
        lines.append(f"extern const size_t dp_xdr_{record}_field_count;")
        lines.append("")
    lines.extend(["#endif", ""])
    return "\n".join(lines)


def render_c_source(data):
    lines = [
        "/* 自动生成，勿手改。来源：schema/fields.yaml。 */",
        '#include "gen/xdr_fields.h"',
        "",
    ]
    for record in data["records"]:
        fields = record_fields(data, record)
        lines.append(f"const struct dp_xdr_field_desc dp_xdr_{record}_fields[] = {{")
        for field in fields:
            flags = []
            if field["default_output"]:
                flags.append("DP_XDR_FIELD_DEFAULT_OUTPUT")
            if field["sensitive"]:
                flags.append("DP_XDR_FIELD_SENSITIVE")
            flag_expr = " | ".join(flags) if flags else "0U"
            max_len = field.get("max_len", 0)
            initializer = (
                f'    {{"{field["name"]}", {c_type(field["type"])}, '
                f"{max_len}U, {flag_expr}}},"
            )
            if len(initializer) <= 100:
                lines.append(initializer)
            else:
                lines.extend(
                    [
                        f'    {{"{field["name"]}", {c_type(field["type"])}, '
                        f"{max_len}U,",
                        f"     {flag_expr}}},",
                    ]
                )
        lines.append("};")
        count_declaration = (
            f"const size_t dp_xdr_{record}_field_count = "
            f"sizeof(dp_xdr_{record}_fields) / sizeof(dp_xdr_{record}_fields[0]);"
        )
        if len(count_declaration) <= 100:
            lines.append(count_declaration)
        else:
            lines.extend(
                [
                    f"const size_t dp_xdr_{record}_field_count =",
                    f"    sizeof(dp_xdr_{record}_fields) / sizeof(dp_xdr_{record}_fields[0]);",
                ]
            )
        lines.append("")
    return "\n".join(lines)


def clickhouse_type(field):
    field_type = field["type"]
    scalar_types = {
        "u8": "UInt8",
        "u16": "UInt16",
        "u32": "UInt32",
        "u64": "UInt64",
        "i64": "Int64",
        "f64": "Float64",
        "bool": "Bool",
        "string": "String",
        "bytes": "String",
        "ip": "IPv6",
        "mac": "String",
        "ts_ns": "DateTime64(9, 'UTC')",
        "enum": "LowCardinality(String)",
        "list_string": "Array(String)",
        "list_u16": "Array(UInt16)",
    }
    return scalar_types[field_type]


def render_clickhouse(data):
    statements = [
        "-- 自动生成，勿手改。来源：schema/fields.yaml。",
        "-- 保留期默认 7 天，可按部署策略调整；启用时添加 TTL <时间字段> + INTERVAL 7 DAY。",
        "",
    ]
    for record in data["records"]:
        fields = record_fields(data, record)
        lines = [f"CREATE TABLE IF NOT EXISTS probe_xdr_{record}", "("]
        for index, field in enumerate(fields):
            comma = "," if index < len(fields) - 1 else ""
            lines.append(
                f"    `{field['name']}` {clickhouse_type(field)}{comma}"
            )
        partition_field = "start_ts" if record == "session" else "ts"
        if record == "session":
            order_by = "(start_ts, src_ip, dst_ip)"
        else:
            order_by = "(ts, session_id)"
        lines.extend(
            [
                ")",
                "ENGINE = MergeTree",
                f"PARTITION BY toYYYYMMDD({partition_field})",
                f"ORDER BY {order_by};",
                "",
            ]
        )
        statements.extend(lines)
    return "\n".join(statements)


def avro_type(record, field, common):
    field_type = field["type"]
    scalar_types = {
        "u8": "int",
        "u16": "int",
        "u32": "long",
        "u64": "long",
        "i64": "long",
        "f64": "double",
        "bool": "boolean",
        "string": "string",
        "bytes": "bytes",
        "ip": "string",
        "mac": "string",
        "ts_ns": {"type": "long", "logicalType": "timestamp-nanos"},
        "list_string": {"type": "array", "items": "string"},
        "list_u16": {"type": "array", "items": "int"},
    }
    if field_type == "enum":
        return {
            "type": "enum",
            "name": avro_enum_name(record, field, common),
            "symbols": field["values"],
        }
    return scalar_types[field_type]


def render_avro(data, record):
    fields = []
    for field in record_fields(data, record):
        common = field in data["common"]
        fields.append(
            {
                "name": field["name"],
                "doc": field["desc"],
                "type": ["null", avro_type(record, field, common)],
                "default": None,
            }
        )
    schema = {
        "type": "record",
        "name": record_type_name(record),
        "namespace": "probe.xdr",
        "doc": data["records"][record]["desc"],
        "fields": fields,
    }
    return json.dumps(schema, ensure_ascii=False, indent=2) + "\n"


def proto_type(record, field, common):
    field_type = field["type"]
    scalar_types = {
        "u8": "uint32",
        "u16": "uint32",
        "u32": "uint32",
        "u64": "uint64",
        "i64": "int64",
        "f64": "double",
        "bool": "bool",
        "string": "string",
        "bytes": "bytes",
        "ip": "string",
        "mac": "string",
        "ts_ns": "int64",
        "list_string": "repeated string",
        "list_u16": "repeated uint32",
    }
    if field_type == "enum":
        return proto_enum_name(record, field, common)
    return scalar_types[field_type]


def render_proto(data):
    enum_fields = {}
    for field in data["common"]:
        if field["type"] == "enum":
            enum_fields[proto_enum_name("", field, True)] = field
    for record in data["records"]:
        for field in data["records"][record]["fields"]:
            if field["type"] == "enum":
                enum_fields[proto_enum_name(record, field, False)] = field
    lines = [
        "// 自动生成，勿手改。来源：schema/fields.yaml。",
        'syntax = "proto3";',
        "",
        "package probe.xdr;",
        "",
    ]
    for enum_name, field in enum_fields.items():
        prefix = re.sub(r"[^A-Za-z0-9_]", "_", enum_name).upper()
        lines.extend([f"enum {enum_name} {{", f"  {prefix}_UNSPECIFIED = 0;"])
        for index, value in enumerate(field["values"], 1):
            lines.append(f"  {proto_enum_value_name(enum_name, value)} = {index};")
        lines.extend(["}", ""])
    for record in data["records"]:
        lines.append(f"message {record_type_name(record)} {{")
        for field in record_fields(data, record):
            common = field in data["common"]
            field_type = proto_type(record, field, common)
            if not field_type.startswith("repeated "):
                field_type = f"optional {field_type}"
            lines.append(f"  {field_type} {field['name']} = {field['pb_id']};")
        lines.extend(["}", ""])
    return "\n".join(lines)


def go_type(field):
    return {
        "u8": "uint8",
        "u16": "uint16",
        "u32": "uint32",
        "u64": "uint64",
        "i64": "int64",
        "f64": "float64",
        "bool": "bool",
        "string": "string",
        "bytes": "[]byte",
        "ip": "string",
        "mac": "string",
        "ts_ns": "int64",
        "enum": "string",
        "list_string": "[]string",
        "list_u16": "[]uint16",
    }[field["type"]]


def render_go(data):
    lines = [
        "// Code generated by tools/schema/gen.py; DO NOT EDIT.",
        "",
        "package xdr",
        "",
    ]
    for record in data["records"]:
        name = record_type_name(record)
        lines.extend(
            [
                f"// {name} is the generated {record} XDR record.",
                f"type {name} struct {{",
            ]
        )
        for field in record_fields(data, record):
            lines.append(
                f'\t{pascal(field["name"])} {go_type(field)} '
                f'`json:"{field["name"]}"`'
            )
        lines.extend(["}", ""])
    return "\n".join(lines)


def render_csv(data, record):
    columns = [
        field["name"]
        for field in record_fields(data, record)
        if field["default_output"]
    ]
    return ",".join(columns) + "\n"


def render_dictionary(data):
    lines = [
        "# T12 数据字典",
        "",
        f'格式版本：`{data["schema_version"]}`。',
        "",
        "## 版本兼容规则",
        "",
        "同一主版本内只新增字段，不改名、不改类型、不删除；新增字段追加到 YAML 对应字段列表末尾并分配新的 `pb_id`，不得复用已使用的编号。删除字段须先走 deprecated 流程并经评审，不直接从已发布版本移除。",
        "",
        "C 事件 TLV 字段 ID 由 `pb_id + 255` 映射，编号从 256 开始以避开 `dp_event_type` 的现有值 1–5。",
        "",
        "字符串和字节串的 `max_len` 单位为字节；list 类型的 `max_len` 单位为元素个数。",
        "",
        "A.4 协议字段标记为 `truncatable` 时，会紧随原字段生成 `<字段名>_truncated` 布尔字段。",
        "",
        "公共字段按 YAML 中的顺序出现在每类话单字段表的前部。",
        "",
        "## 记录类型字段",
    ]
    for record, definition in data["records"].items():
        lines.extend(
            [
                "",
                f"## {record}",
                "",
                f'生成规则：{definition["emit_rule"]}',
                "",
                "| 字段 | 类型 | 最大长度 | 默认输出 | 敏感 | since | 说明 |",
                "|---|---|---:|---|---|---|---|",
            ]
        )
        for field in record_fields(data, record):
            lines.append(dictionary_row(field))
    lines.extend(
        [
            "",
            "## 类型编码说明",
            "",
            "`ip` 在 ClickHouse 中使用 IPv6 表示；`ts_ns` 为 UTC 纳秒时间戳。对象字段及对象数组按当前允许的类型集合以 JSON 文本表示，详见字段说明。",
            "",
        ]
    )
    return "\n".join(lines)


def dictionary_row(field):
    max_len = str(field["max_len"]) if "max_len" in field else "—"
    values = "；允许值：" + "、".join(field["values"]) if "values" in field else ""
    desc = field["desc"].replace("|", "\\|")
    return (
        f'| `{field["name"]}` | `{field["type"]}` | {max_len} | '
        f'{"是" if field["default_output"] else "否"} | '
        f'{"是" if field["sensitive"] else "否"} | `{field["since"]}` | '
        f"{desc}{values} |"
    )


def render_outputs(data):
    outputs = {
        "dp/include/gen/xdr_fields.h": render_c_header(data),
        "dp/core/gen/xdr_fields.c": render_c_source(data),
        "schema/gen/clickhouse.sql": render_clickhouse(data),
        "schema/gen/xdr.proto": render_proto(data),
        "ctl/internal/xdr/types_gen.go": render_go(data),
        "docs/interfaces/T12-数据字典.md": render_dictionary(data),
    }
    for record in data["records"]:
        outputs[f"schema/gen/csv/{record}.columns"] = render_csv(data, record)
        outputs[f"schema/gen/avro/{record}.avsc"] = render_avro(data, record)
    return outputs


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--check",
        action="store_true",
        help="verify generated files without changing them",
    )
    args = parser.parse_args()
    data = yaml.safe_load(SOURCE.read_text(encoding="utf-8"))
    missing_pb_ids = [field for field in all_fields(data) if field.get("pb_id") is None]
    if args.check and missing_pb_ids:
        print(
            f"FAIL: {len(missing_pb_ids)} fields lack pb_id; run gen.py to assign IDs",
            file=sys.stderr,
        )
        return 1
    if not args.check:
        assign_pb_ids(data)
    errors = validate_schema(data)
    if errors:
        for error in errors:
            print(f"FAIL: {error}", file=sys.stderr)
        return 1
    outputs = render_outputs(data)
    if args.check:
        stale = []
        for relative_path, expected in outputs.items():
            path = ROOT / relative_path
            if not path.is_file() or path.read_text(encoding="utf-8") != expected:
                stale.append(relative_path)
        if stale:
            for path in stale:
                print(f"OUT OF DATE: {path}", file=sys.stderr)
            return 1
        print(
            f"Schema check passed: {len(data['records'])} records, "
            f"{len(outputs)} generated files."
        )
        return 0

    SOURCE.write_text(
        yaml.safe_dump(
            data,
            allow_unicode=True,
            sort_keys=False,
            width=100,
        ),
        encoding="utf-8",
    )
    for relative_path, content in outputs.items():
        path = ROOT / relative_path
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
    print(
        f"Generated {len(outputs)} files for {len(data['records'])} record types "
        f"from {SOURCE.relative_to(ROOT)}."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
