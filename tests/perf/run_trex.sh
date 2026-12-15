#!/usr/bin/env bash
set -euo pipefail

if (( $# < 4 )); then
    echo "用法: $0 输出目录 64B|128B|IMIX|1518B 每口速率 秒数 [--tx-bdf 7d:00.0|7d:00.1] [--latency-pps PPS]" >&2
    exit 2
fi

here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
out=$1
shift
mkdir -- "$out"
printf -v args ' %q' "$@"
remote=$(cat <<'SH'
set -eu
cd /home/trex_arm/trex-core-3.0.7/scripts
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
tar -xf - -C "$work"
export PYTHONPATH="$PWD/automation/trex_control_plane/interactive${PYTHONPATH:+:$PYTHONPATH}"
python3 "$work/trex_tx.py" "$@"
SH
)
printf -v command 'bash -c %q t71%s' "$remote" "$args"
tar -C "$here" -cf - trex_profile.py trex_tx.py |
    ssh -T -o BatchMode=yes root@192.168.1.70 "$command" >"$out/tx.csv" 2>"$out/trex.log"
