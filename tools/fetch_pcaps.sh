#!/usr/bin/env bash
set -euo pipefail

if [ "$#" -ne 3 ]; then
    printf '用法: %s <来源 URL> <SHA-256> <目标文件>\n' "$0" >&2
    exit 2
fi

URL="$1"
EXPECTED_SHA="$2"
OUTPUT="$3"
if [ -d "$OUTPUT" ]; then
    printf '错误: 目标路径是已存在目录: %s\n' "$OUTPUT" >&2
    exit 1
fi
mkdir -p "$(dirname "$OUTPUT")"
TEMP_OUTPUT="$(mktemp -- "${OUTPUT}.tmp.XXXXXX")"
trap 'rm -f -- "$TEMP_OUTPUT"' EXIT

curl -fL "$URL" -o "$TEMP_OUTPUT"
ACTUAL_SHA="$(sha256sum "$TEMP_OUTPUT" | awk '{print $1}')"
if [ "$ACTUAL_SHA" != "$EXPECTED_SHA" ]; then
    printf 'SHA-256 不匹配: 期望 %s，实际 %s\n' "$EXPECTED_SHA" "$ACTUAL_SHA" >&2
    exit 1
fi
chmod 0644 "$TEMP_OUTPUT"
mv -fT -- "$TEMP_OUTPUT" "$OUTPUT"
printf '下载并校验成功: %s (%s)\n' "$OUTPUT" "$ACTUAL_SHA"
