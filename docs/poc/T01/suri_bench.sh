#!/bin/bash
# 用法: suri_bench.sh <pcap> <core> <out.jsonl> [wait_file]；单线程 --runmode single，默认 suricata.yaml 输出（eve 全类型 + fast + stats）
set -e
S=${SURI:-/opt/probe-deps/suricata}; PC=$1; CORE=$2; OUT=$3; WF=${4:-}; cd "$(dirname "$0")"
export LD_LIBRARY_PATH=$(ls -d /opt/probe-deps/vectorscan/lib64 /opt/probe-deps/vectorscan/lib 2>/dev/null | head -1)
while [ -n "$WF" ] && ! grep -q _DONE "$WF" 2>/dev/null; do sleep 10; done
cat $(cat rules.list) > all.rules; : > empty.rules
python3 -c "
import struct
f=open('$PC','rb');g=open('tiny.pcap','wb');g.write(f.read(24));h=f.read(16);g.write(h+f.read(struct.unpack('<IIII',h)[2]))"
run(){ rm -rf log_$1_$2; mkdir -p log_$1_$2; t0=$(date +%s.%N)
  taskset -c $CORE $S/bin/suricata -c $S/etc/suricata/suricata.yaml -S $3 -r $4 --runmode single -k none -l log_$1_$2 >/dev/null 2>&1 || echo "rc=$? $1 $2" >&2
  t1=$(date +%s.%N); echo "{\"mode\":\"$1\",\"pcap\":\"$2\",\"elapsed_s\":$(echo "$t1-$t0"|bc),\"rules_loaded\":\"$(grep -oE '[0-9]+ rules successfully loaded' log_$1_$2/suricata.log | head -1)\",\"rules_failed\":\"$(grep -oE '[0-9]+ rules failed' log_$1_$2/suricata.log | head -1)\",\"alerts\":$(wc -l < log_$1_$2/fast.log)}" >> $OUT; }
for m in meta full; do R=empty.rules; [ $m = full ] && R=all.rules
  run $m tiny $R tiny.pcap; run $m big $R $PC; done
$S/bin/suricata --build-info | grep -E 'Hyperscan|Version|Rust' >> $OUT; echo SURI_BENCH_DONE >> $OUT
