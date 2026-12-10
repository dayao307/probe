#!/usr/bin/env bash
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
if [[ $# -lt 1 || $# -gt 2 || (${2:-} != "" && ${2:-} != --smoke) ]]; then
    printf '用法：%s 输出目录 [--smoke]\n' "$0" >&2
    exit 2
fi
out="$(realpath -m -- "$1")"
case "$(uname -m)" in x86_64|aarch64) ;; *) printf '不支持此架构\n' >&2; exit 2 ;; esac
command -v rpmbuild >/dev/null || { printf '缺少 rpmbuild，请在发行构建环境安装 rpm-build\n' >&2; exit 77; }

version="$(awk '/^Version:/ { print $2 }' "$root/deploy/rpm/probe.spec")"
mkdir -p -- "$out"
top="$(mktemp -d "$out/.rpmbuild.XXXXXX")"
trap 'rm -rf -- "$top"' EXIT
mkdir "$top/SOURCES"
# 只打包 Git 管理的源码，不读取被忽略的本地配置、凭据和构建产物。
git -C "$root" archive --format=tar.gz --prefix="probe-$version/" "${PROBE_RPM_REF:-HEAD}" > "$top/SOURCES/probe-$version.tar.gz"
args=()
if [[ ${2:-} == --smoke ]]; then
    args+=(--define '_probe_smoke 1' --define 'dist .smoke')
fi
rpmbuild -bb --define "_topdir $top" --define "_rpmdir $out" "${args[@]}" "$root/deploy/rpm/probe.spec"
