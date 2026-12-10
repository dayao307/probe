#!/usr/bin/env bash
set -euo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
python3 -B "$root/tests/test_host_setup.py"
python3 -B "$root/tests/test_release.py"
python3 -B "$root/tests/test_launch.py"
python3 -B "$root/tests/test_units.py"

scripts=("$root/rpm/build-rpm.sh" "$root/rpm/build-payload.sh" "$root/rpm/launch.sh")
for script in "${scripts[@]}"; do bash -n "$script"; done
if command -v shellcheck >/dev/null; then
    shellcheck "${scripts[@]}" "$0"
    printf 'PASS: 部署脚本 ShellCheck\n'
else
    printf 'SKIP: 部署脚本 ShellCheck（缺少 shellcheck）\n'
fi

if command -v rpmspec >/dev/null; then
    rpmspec --parse "$root/rpm/probe.spec" > /dev/null
    printf 'PASS: RPM spec 展开\n'
else
    printf 'SKIP: RPM spec 展开（缺少 rpmspec）\n'
fi

if command -v systemd-analyze >/dev/null; then
    work="$(mktemp -d)"
    trap 'rm -rf -- "$work"' EXIT
    mkdir "$work/bin"
    for service in "$root"/systemd/*; do
        sed "s|/opt/probe/bin/|$work/bin/|" "$service" > "$work/${service##*/}"
    done
    for name in probe-dp probe-ctl probe-ana; do
        ln -s /bin/true "$work/bin/$name"
    done
    SYSTEMD_UNIT_PATH="$work:/usr/lib/systemd/system:/lib/systemd/system" \
        systemd-analyze verify "$work/probe-dp@0.service" "$work/probe-ctl.service" \
            "$work/probe-ana.service" "$work/probe-mgmt.slice" "$work/probe-mgmt-db.slice"
    printf 'PASS: systemd 单元与 slice 校验\n'
else
    printf 'SKIP: systemd 单元与 slice 校验（缺少 systemd-analyze）\n'
fi
