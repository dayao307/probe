#!/usr/bin/env bash
set -euo pipefail

GRUB_CONFIG="${PROBE_GRUB_CONFIG:-/etc/default/grub}"
HUGEPAGE_SYSFS="${PROBE_HUGEPAGE_SYSFS:-/sys/kernel/mm/hugepages/hugepages-1048576kB}"
PROC_CMDLINE="${PROBE_PROC_CMDLINE:-/proc/cmdline}"
MIN_TOTAL="${PROBE_HUGEPAGES_1G_MIN_TOTAL:-0}"
MIN_FREE="${PROBE_HUGEPAGES_1G_MIN_FREE:-0}"

usage() {
    printf '用法: %s [--grub-config PATH] [--min-total COUNT] [--min-free COUNT]\n' "$0" >&2
}

while [ "$#" -gt 0 ]; do
    case "$1" in
        --grub-config)
            [ "$#" -ge 2 ] || { usage; exit 2; }
            GRUB_CONFIG="$2"
            shift 2
            ;;
        --min-total)
            [ "$#" -ge 2 ] || { usage; exit 2; }
            MIN_TOTAL="$2"
            shift 2
            ;;
        --min-free)
            [ "$#" -ge 2 ] || { usage; exit 2; }
            MIN_FREE="$2"
            shift 2
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            usage
            exit 2
            ;;
    esac
done

[[ "$MIN_TOTAL" =~ ^[0-9]+$ ]] || { usage; exit 2; }
[[ "$MIN_FREE" =~ ^[0-9]+$ ]] || { usage; exit 2; }

if [ -r "$HUGEPAGE_SYSFS/nr_hugepages" ] && [ -r "$HUGEPAGE_SYSFS/free_hugepages" ]; then
    total="$(<"$HUGEPAGE_SYSFS/nr_hugepages")"
    free="$(<"$HUGEPAGE_SYSFS/free_hugepages")"
    printf '1 GiB hugepages: total=%s free=%s (minimum total=%s free=%s)\n' \
        "$total" "$free" "$MIN_TOTAL" "$MIN_FREE"
else
    printf '错误: 内核未提供 1 GiB hugepage sysfs 计数: %s\n' "$HUGEPAGE_SYSFS" >&2
    exit 1
fi

failures=0
if [ "$total" -lt "$MIN_TOTAL" ]; then
    printf 'FAIL: 1 GiB hugepage 总数 %s 小于配置下限 %s\n' "$total" "$MIN_TOTAL" >&2
    failures=$((failures + 1))
fi
if [ "$free" -gt "$total" ] || [ "$free" -lt "$MIN_FREE" ]; then
    printf 'FAIL: 1 GiB hugepage 空闲数 %s 不满足配置（total=%s, minimum=%s）\n' \
        "$free" "$total" "$MIN_FREE" >&2
    failures=$((failures + 1))
fi

if [ ! -r "$GRUB_CONFIG" ]; then
    printf '错误: 无法读取 GRUB 配置以校验隔离参数: %s\n' "$GRUB_CONFIG" >&2
    exit 1
fi

expected_parameters="$(
    python3 - "$GRUB_CONFIG" <<'PY'
import re
import shlex
import sys

tokens = []
with open(sys.argv[1], encoding="utf-8") as config:
    for line in config:
        match = re.match(r"^\s*GRUB_CMDLINE_LINUX(?:_DEFAULT)?\s*=\s*(.*?)\s*$", line)
        if match:
            try:
                for token in shlex.split(match.group(1), comments=False, posix=True):
                    tokens.extend(token.split())
            except ValueError as error:
                raise SystemExit(f"GRUB_CMDLINE_LINUX 引号无效: {error}") from error
            if any(
                token.startswith(("isolcpus=", "nohz_full=")) and "$" in token
                for token in tokens
            ):
                raise SystemExit("GRUB 配置包含变量展开；请使用字面 kernel 参数供只读校验")

for name in ("isolcpus", "nohz_full"):
    values = [token.split("=", 1)[1] for token in tokens if token.startswith(name + "=")]
    print(f"{name}={values[-1] if values else ''}")
PY
)" || exit 1

actual_parameters="$(
    python3 - "$PROC_CMDLINE" <<'PY'
import sys

with open(sys.argv[1], encoding="utf-8") as command_line:
    tokens = command_line.read().split()
for name in ("isolcpus", "nohz_full"):
    values = [token.split("=", 1)[1] for token in tokens if token.startswith(name + "=")]
    print(f"{name}={values[-1] if values else ''}")
PY
)" || exit 1

while IFS= read -r expected; do
    name="${expected%%=*}"
    expected_value="${expected#*=}"
    actual="$(printf '%s\n' "$actual_parameters" | sed -n "s/^${name}=//p")"
    printf '%s: configured=%s active=%s\n' "$name" \
        "${expected_value:-<unset>}" "${actual:-<unset>}"
    if [ "$actual" != "$expected_value" ]; then
        printf 'FAIL: %s 与 GRUB 配置不一致\n' "$name" >&2
        failures=$((failures + 1))
    fi
done <<< "$expected_parameters"

if [ "$failures" -gt 0 ]; then
    printf '检查发现 %s 个问题；本脚本只读，不会修改大页或内核启动参数。\n' "$failures" >&2
    exit 1
fi

printf '检查通过；本脚本只读，未修改大页或内核启动参数。\n'
