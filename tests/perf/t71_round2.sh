#!/usr/bin/env bash
set -euo pipefail

cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.."
out=${1:-results/r3}
phase=${2:-all}
capacity_mode=${3:-rtc}
case "$phase:$capacity_mode" in
  all:rtc|all:pipeline2|all:pipeline3|modes:rtc|capacity:rtc|capacity:pipeline2|capacity:pipeline3) ;;
  *) printf '用法: %s [结果目录] [all|modes|capacity] [rtc|pipeline2|pipeline3]\n' "$0" >&2; exit 2 ;;
esac
if (( $# > 3 )); then
  printf '参数过多\n' >&2
  exit 2
fi
mkdir -p -- "$(dirname -- "$out")"
mkdir -- "$out"

log() { printf '%s %s\n' "$(date +%T)" "$*" | tee -a "$out/round2.log"; }

wait_ready() {
  local log_path=$1 pid=$2 i
  for ((i=0; i<150; i++)); do
    if grep -q '^READY:' "$log_path"; then
      return 0
    fi
    kill -0 "$pid" 2>/dev/null || return 1
    sleep 1
  done
  return 1
}

run_case() {
  local name=$1 mode=$2 profile=$3 rate=$4 pid rx_rc=0 tx_rc=0
  shift 4
  log "开始 $name：$mode $profile $rate（每口），30 秒"
  python3 tests/perf/run_probe.py "$mode" "$out/$name" --rules tests/detect/t13.rules \
    --seconds 45 "$@" >"$out/$name.runner.log" 2>&1 &
  pid=$!
  if wait_ready "$out/$name.runner.log" "$pid"; then
    sleep 3
    bash tests/perf/run_trex.sh "$out/$name-tx" "$profile" "$rate" 30 || tx_rc=$?
  else
    log "$name 接收端未就绪，未发流"
    tx_rc=1
  fi
  wait "$pid" || rx_rc=$?
  log "结束 $name：接收退出码=$rx_rc，发送退出码=$tx_rc"
  (( rx_rc == 0 && tx_rc == 0 ))
  test -s "$out/$name/flow.json"
}

if [[ $phase != capacity ]]; then
  for mode in rtc pipeline2 pipeline3; do
    run_case "mode-$mode-IMIX-50g" "$mode" IMIX 50gbpsl1
    run_case "mode-$mode-64B-100pct" "$mode" 64B 100%
  done
fi
if [[ $phase != modes ]]; then
  run_case "flow-$capacity_mode-default" "$capacity_mode" IMIX 50gbpsl1
  for capacity in 4096 16384; do
    run_case "flow-$capacity_mode-$capacity" "$capacity_mode" IMIX 50gbpsl1 \
      -s "dataplane.flow_capacity=$capacity"
  done
fi
python3 tests/perf/analyze.py "$out"
log "全部场景完成"
