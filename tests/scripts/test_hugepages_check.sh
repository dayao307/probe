#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
TEMP_DIR="$(mktemp -d)"
trap 'rm -rf -- "$TEMP_DIR"' EXIT

HUGEPAGE_DIR="$TEMP_DIR/sysfs/hugepages-1048576kB"
mkdir -p "$HUGEPAGE_DIR"
printf '0\n' > "$HUGEPAGE_DIR/nr_hugepages"
printf '0\n' > "$HUGEPAGE_DIR/free_hugepages"
printf 'quiet isolcpus=24-25 nohz_full=24-25\n' > "$TEMP_DIR/cmdline"

PROBE_HUGEPAGE_SYSFS="$HUGEPAGE_DIR" \
PROBE_PROC_CMDLINE="$TEMP_DIR/cmdline" \
    "$ROOT/tools/hugepages_check.sh" \
    --grub-config "$ROOT/tests/fixtures/grub/quoted-cmdline.conf"
