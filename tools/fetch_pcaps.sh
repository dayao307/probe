#!/usr/bin/env bash
set -euo pipefail

if [ "$#" -ne 3 ]; then
    printf '用法: %s <来源 URL> <SHA-256> <目标文件>\n' "$0" >&2
    exit 2
fi

URL="$1"
EXPECTED_SHA="$2"
OUTPUT="$3"
mkdir -p "$(dirname "$OUTPUT")"
curl -fL "$URL" -o "$OUTPUT"
ACTUAL_SHA="$(sha256sum "$OUTPUT" | awk '{print $1}')"
if [ "$ACTUAL_SHA" != "$EXPECTED_SHA" ]; then
    printf 'SHA-256 不匹配: 期望 %s，实际 %s\n' "$EXPECTED_SHA" "$ACTUAL_SHA" >&2
    exit 1
fi
printf '下载并校验成功: %s (%s)\n' "$OUTPUT" "$ACTUAL_SHA"
