#!/usr/bin/env bash
set -euo pipefail

root="$(dirname -- "$(dirname -- "$(realpath -- "$0")")")"
program="${0##*/}"
export LD_LIBRARY_PATH="$root/lib:$root/lib/pmds"
unset LD_PRELOAD
if [[ "$program" == probe-dp || "$program" == probe-offline-replay ]]; then
    drivers=("$root"/lib/pmds/librte_*.so.*)
    [[ -f "${drivers[0]}" ]] || { printf '探针 RPM 不含 DPDK PMD\n' >&2; exit 1; }
    printf -v LD_PRELOAD '%s:' "${drivers[@]}"
    export LD_PRELOAD="${LD_PRELOAD%:}"
fi
if [[ "$program" == probe-dp && "$root" == /opt/probe && -L /var/lib/probe/program-current ]]; then
    exec /var/lib/probe/program-current "$@"
fi
if [[ "$program" == probe-offline ]]; then
    export PATH="$root/bin:$PATH"
fi
exec "$root/libexec/$program" "$@"
