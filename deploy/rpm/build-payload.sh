#!/usr/bin/env bash
set -euo pipefail
shopt -s nullglob

payload="$PWD/.rpm-payload"
die() { printf '%s\n' "$*" >&2; exit 1; }

copy_so() {
    local source="$1" dest="$2" soname
    soname="$(readelf -d "$source" | sed -n 's/.*(SONAME).*\[\([^]]*\)\].*/\1/p')"
    [[ "$soname" =~ ^lib[A-Za-z0-9_+.-]+\.so\.[0-9][A-Za-z0-9_.-]*$ ]] ||
        die "缺少有效的共享库 SONAME：$source"
    install -m 0755 "$source" "$dest/$soname"
}

copy_dep() {
    local libdir
    libdir="$(pkg-config --variable=libdir "$1")"
    [[ -n "$libdir" && -f "$libdir/$2.so" ]] || die "SDK 缺少共享库 $2（$1）"
    copy_so "$libdir/$2.so" "$payload/lib"
}

build() {
    local target="$1" smoke="$2" backend cpu_opt dpdk_libdir driver required
    local -a licenses
    [[ "$target" == "$(uname -m)" ]] || die '请使用目标架构的原生构建机'
    case "$target" in
        x86_64) backend=hyperscan; cpu_opt=-march=x86-64-v3 ;;
        aarch64) backend=vectorscan; cpu_opt=-mcpu=tsv110 ;;
        *) die "不支持的构建架构：$target" ;;
    esac
    [[ "$smoke" == 1 || -d "${PROBE_RPM_LICENSE_DIR:-}" ]] ||
        die '请设置 PROBE_RPM_LICENSE_DIR，提供对应 SDK 的再分发许可及公告'
    mkdir -p "$payload"/{bin,libexec,lib/pmds,licenses}
    if [[ -d "${PROBE_RPM_LICENSE_DIR:-}" ]]; then
        licenses=("$PROBE_RPM_LICENSE_DIR"/*)
        (( ${#licenses[@]} > 0 )) || die 'SDK 许可目录为空'
        install -m 0644 "${licenses[@]}" "$payload/licenses/"
    else
        install -m 0644 DEPENDENCIES.yaml "$payload/licenses/DEPENDENCIES.yaml"
    fi

    dpdk_libdir="$(pkg-config --variable=libdir libdpdk)"
    [[ "$(pkg-config --modversion libdpdk)" == 24.11.* ]] || die '要求使用 DPDK 24.11 LTS SDK'
    [[ "$(pkg-config --modversion libndpi)" == 6.0.0 ]] || die '要求使用 nDPI 6.0 SDK'
    export LD_LIBRARY_PATH="$dpdk_libdir:${LD_LIBRARY_PATH:-}"
    meson setup rpm-build --buildtype=release -Dc_std=gnu11 "-Dc_args=$cpu_opt" "-Dmpm_lib=$backend"
    local -a targets=(dp/probe-dp)
    if [[ "$target" == x86_64 ]]; then
        targets+=(offline/probe-offline-replay)
    fi
    ninja -C rpm-build "${targets[@]}"
    install -m 0755 rpm-build/dp/probe-dp "$payload/libexec/"
    (cd ctl && CGO_ENABLED=1 go build -mod=readonly -trimpath -o "$payload/libexec/probe-ctl" ./cmd/probe-ctl)
    (cd ctl && CGO_ENABLED=0 go build -mod=readonly -trimpath -o "$payload/libexec/probe-xdr-up" ./xdrup/cmd/probe-xdr-up)
    (cd ana && CGO_ENABLED=0 go build -mod=readonly -trimpath -o "$payload/libexec/probe-ana" ./cmd/probe-ana)

    if [[ "$target" == x86_64 ]]; then
        install -m 0755 rpm-build/offline/probe-offline-replay "$payload/libexec/"
        (cd offline && CGO_ENABLED=1 go build -mod=readonly -trimpath -o "$payload/libexec/probe-offline" .)
        copy_dep rdkafka librdkafka
        copy_dep libpcre2-8 libpcre2-8
    fi
    copy_dep libndpi libndpi
    copy_dep yyjson libyyjson
    copy_dep yara libyara
    copy_dep libpcap libpcap
    copy_dep libhs libhs

    local -a pmds=("$dpdk_libdir"/dpdk/pmds-25.*/librte_*.so)
    (( ${#pmds[@]} > 0 )) || die 'DPDK SDK 缺少共享 PMD 目录'
    for driver in "${pmds[@]}"; do
        copy_so "$driver" "$payload/lib/pmds"
    done
    for driver in "$dpdk_libdir"/librte_*.so; do
        [[ -f "$payload/lib/pmds/${driver##*/}.25" ]] || copy_so "$driver" "$payload/lib"
    done
    local -a required_pmds=(bus_pci bus_vdev mempool_ring net_pcap)
    if [[ "$smoke" != 1 ]]; then
        case "$target" in
            x86_64) required_pmds+=(net_ice net_mlx5) ;;
            aarch64) required_pmds+=(net_hns3) ;;
        esac
    fi
    for required in "${required_pmds[@]}"; do
        [[ -f "$payload/lib/pmds/librte_$required.so.25" ]] || die "DPDK SDK 缺少 PMD：$required"
    done
    python3 deploy/rpm/disable-dpdk-sdk-pmd-path.py "$payload/lib/librte_eal.so.25"
    for driver in "$payload/libexec/"*; do
        install -m 0755 deploy/rpm/launch.sh "$payload/bin/${driver##*/}"
    done
    install -m 0755 tools/probe-cli/probe-cli "$payload/bin/probe-cli"
    install -m 0755 deploy/scripts/probe-host-setup "$payload/bin/probe-host-setup"
    install -m 0755 deploy/scripts/probe-db-init "$payload/bin/probe-db-init"
    install -m 0755 deploy/scripts/probe-program-hook "$payload/bin/probe-program-hook"
    install -m 0755 deploy/scripts/probe-uninstall "$payload/bin/probe-uninstall"

    # 动态加载的 PMD 也需要解析全部传递依赖。
    for driver in "$payload/libexec/"* "$payload/lib/"*.so.* "$payload/lib/pmds/"*.so.*; do
        case "$(readelf -d "$driver")" in
            *'(NEEDED)'*)
                local linkage
                chrpath --delete "$driver"
                linkage="$(LD_LIBRARY_PATH="$payload/lib:$payload/lib/pmds" ldd "$driver")"
                [[ "$linkage" != *'not found'* ]] || die "依赖未找到：$driver"$'\n'"$linkage"
                awk -v private="$payload/lib/" '
                    $1 ~ /^lib(rte_[[:alnum:]_]+|ndpi|yyjson|yara|rdkafka|hs|pcap|pcre2-8)[.]so[.]/ &&
                    $2 == "=>" && index($3, private) != 1 {
                        print "私有依赖从 SDK 外部解析：" $0 > "/dev/stderr"; bad = 1
                    }
                    END { exit bad }
                ' <<< "$linkage"
                ;;
        esac
    done
}

install_payload() {
    local dest="$1" unitdir="$2"
    install -d "$dest/opt/probe/share/db" "$dest/etc/probe/dp" "$dest$unitdir"
    cp -a "$payload"/{bin,lib,libexec} "$dest/opt/probe/"
    install -m 0644 deploy/profiles/* "$dest/opt/probe/share/"
    install -m 0644 schema/gen/clickhouse.sql dp/pcap/pcap_index.sql ana/ip_user.sql "$dest/opt/probe/share/db/"
    install -m 0644 deploy/systemd/* "$dest$unitdir/"
}

case "${1:-}" in
    build) build "$2" "$3" ;;
    install) install_payload "$2" "$3" ;;
    *) die '未知的 RPM 构建阶段' ;;
esac
