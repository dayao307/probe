#!/usr/bin/env bash
# T71 第 1 轮 A/B：
#  (1) T02 testpmd 启用 UDP RSS 后重测（64B/128B/IMIX，双口 100%）
#  (2) 三模式基线重测（基线二进制 a7c2879，带 NIC 级计数）
#  (3) 唯一变量 = 批量取票（d6e0719），RTC，同流量同规则
# 相对 r2 实际运行版本仅增加失败退出与目录保护，测量步骤不变。
set -u
cd /home/probe-t71p1 || exit 1
R=results/r2
mkdir -p -- "${R%/*}" || exit 1
if ! mkdir -- "$R"; then
  printf '无法新建结果目录 %s，拒绝运行。\n' "$R" >&2
  exit 1
fi
RULES=/home/probe-t71p1/tests/detect/t13.rules
BASE=/home/probe-t71p1-base/build/native/dp/probe-dp
NEW=/home/probe-t71p1/build/native/dp/probe-dp
failures=0
log() { echo "$(date +%T) $*" | tee -a "$R/ab.log"; }
wait_ready() { for _ in $(seq 1 150); do grep -q READY "$1" 2>/dev/null && return 0; sleep 1; done; return 1; }

finish_case() {
  local n=$1 pid=$2 failed=$3 rc=0
  wait "$pid" || rc=$?
  log "done $n rc=$rc"
  if (( rc != 0 || failed != 0 )); then
    failures=$((failures + 1))
  fi
}

run_probe() { # name mode binary prof rate
  local n=$1 mode=$2 bin=$3 prof=$4 rate=$5
  local failed=0
  log "start $n"
  setsid nohup python3 tests/perf/run_probe.py "$mode" "$R/$n" --binary "$bin" --rules "$RULES" --seconds 45 >"$R/$n.runner.log" 2>&1 &
  local pid=$!
  if wait_ready "$R/$n.runner.log"; then
    sleep 3
    bash tests/perf/run_trex.sh "$R/$n-tx" "$prof" "$rate" 30 >>"$R/ab.log" 2>&1 ||
      { log "run_trex failed $n rc=$?"; failed=1; }
  else
    log "not ready $n"
    failed=1
  fi
  finish_case "$n" "$pid" "$failed"
  sleep 5
}

for prof in 64B 128B IMIX; do
  n=t02rss-$prof-dual-100
  log "start $n"
  setsid nohup python3 tests/perf/run_testpmd.py "$R/$n" --seconds 45 >"$R/$n.runner.log" 2>&1 &
  pid=$!
  sleep 15
  failed=0
  bash tests/perf/run_trex.sh "$R/$n-tx" "$prof" 100% 25 >>"$R/ab.log" 2>&1 ||
    { log "run_trex failed $n rc=$?"; failed=1; }
  finish_case "$n" "$pid" "$failed"
done

for mode in rtc pipeline2 pipeline3; do
  run_probe "base-$mode-IMIX-50g" "$mode" "$BASE" IMIX 50gbpsl1
done
for v in base new; do
  bin=$BASE; [[ $v == new ]] && bin=$NEW
  run_probe "$v-rtc-IMIX-10g" rtc "$bin" IMIX 10gbpsl1
  run_probe "$v-rtc-IMIX-50g-rep" rtc "$bin" IMIX 50gbpsl1
  run_probe "$v-rtc-64B-100pct" rtc "$bin" 64B 100%
done
if (( failures != 0 )); then
  log "失败用例数：$failures"
  exit 1
fi
log "ALL DONE"
