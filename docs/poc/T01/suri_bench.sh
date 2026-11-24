#!/bin/bash
# 用法: suri_bench.sh <pcap> <core> <out.jsonl> [wait_file]；单线程 --runmode single，默认 suricata.yaml 输出（eve 全类型 + fast + stats）
set -e
S=${SURI:-/opt/probe-deps/suricata}; PC=$1; CORE=$2; OUT=$3; WF=${4:-}; cd "$(dirname "$0")"
export LD_LIBRARY_PATH=$(ls -d /opt/probe-deps/vectorscan/lib64 /opt/probe-deps/vectorscan/lib 2>/dev/null | head -1)
while [ -n "$WF" ]; do
    if [ -f "$WF.meta" ]; then
        WAIT_FILE="$WF.meta"
    else
        WAIT_FILE="$WF"
    fi
    if grep -q _DONE "$WAIT_FILE" 2>/dev/null; then
        break
    fi
    sleep 10
done
OUT_TMP="$OUT.tmp"; META_TMP="$OUT.meta.tmp"
cleanup() { rm -f -- "$OUT_TMP" "$META_TMP"; }
trap cleanup EXIT
: > "$OUT_TMP"; : > "$META_TMP"
cat $(cat rules.list) > all.rules; : > empty.rules
python3 -c "
import struct
f=open('$PC','rb');g=open('tiny.pcap','wb');g.write(f.read(24));h=f.read(16);g.write(h+f.read(struct.unpack('<IIII',h)[2]))"
run() {
    local mode="$1" capture="$2" rules="$3" pcap="$4"
    local log_dir="log_${mode}_${capture}" start end elapsed rules_loaded rules_failed alerts

    rm -rf "$log_dir"
    mkdir -p "$log_dir"
    start="$(date +%s.%N)"
    taskset -c "$CORE" "$S/bin/suricata" \
        -c "$S/etc/suricata/suricata.yaml" -S "$rules" -r "$pcap" \
        --runmode single -k none -l "$log_dir" >/dev/null 2>&1
    end="$(date +%s.%N)"
    elapsed="$(python3 - "$start" "$end" <<'PY'
from decimal import Decimal
import sys

print(f"{Decimal(sys.argv[2]) - Decimal(sys.argv[1]):.9f}")
PY
)"
    rules_loaded="$(grep -oE '[0-9]+ rules successfully loaded' "$log_dir/suricata.log" | head -1 || true)"
    rules_failed="$(grep -oE '[0-9]+ rules failed' "$log_dir/suricata.log" | head -1 || true)"
    alerts="$(wc -l < "$log_dir/fast.log")"
    python3 - "$OUT_TMP" "$mode" "$capture" "$elapsed" "$rules_loaded" "$rules_failed" "$alerts" <<'PY'
import json
import sys

path, mode, capture, elapsed, rules_loaded, rules_failed, alerts = sys.argv[1:]
record = {
    "mode": mode,
    "pcap": capture,
    "elapsed_s": float(elapsed),
    "rules_loaded": rules_loaded,
    "rules_failed": rules_failed,
    "alerts": int(alerts),
}
with open(path, "a", encoding="utf-8") as output:
    output.write(json.dumps(record, separators=(",", ":")) + "\n")
PY
}
for m in meta full; do R=empty.rules; [ $m = full ] && R=all.rules
  run $m tiny $R tiny.pcap; run $m big $R $PC; done
"$S/bin/suricata" --build-info | grep -E 'Hyperscan|Version|Rust' > "$META_TMP"
echo SURI_BENCH_DONE >> "$META_TMP"
mv -f -- "$OUT_TMP" "$OUT"
mv -f -- "$META_TMP" "$OUT.meta"
