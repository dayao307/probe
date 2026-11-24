#!/usr/bin/env bash
set -euo pipefail

STATE_FILE=/var/lib/probe/nic_orig_driver
DEFAULT_BDFS=(
    0000:7d:00.0
    0000:7d:00.1
    0000:bd:00.0
    0000:bd:00.1
)

usage() {
    printf '用法: %s bind|restore|status [--force] [BDF...]\n' "$0" >&2
}

fail() {
    printf '错误: %s\n' "$*" >&2
    exit 1
}

command_name="${1:-}"
case "$command_name" in
    bind|restore|status) shift ;;
    *) usage; exit 2 ;;
esac

force=0
bdfs=()
for argument in "$@"; do
    if [ "$argument" = "--force" ]; then
        [ "$command_name" = bind ] || fail "--force 只适用于 bind"
        force=1
    else
        bdfs+=("$argument")
    fi
done
if [ "${#bdfs[@]}" -eq 0 ]; then
    bdfs=("${DEFAULT_BDFS[@]}")
fi

for bdf in "${bdfs[@]}"; do
    [[ "$bdf" =~ ^[[:xdigit:]]{4}:[[:xdigit:]]{2}:[[:xdigit:]]{2}\.[0-7]$ ]] ||
        fail "非法 PCI BDF: $bdf"
done

device_path() {
    printf '/sys/bus/pci/devices/%s\n' "$1"
}

driver_for() {
    local path
    path="$(device_path "$1")"
    if [ -L "$path/driver" ]; then
        basename "$(readlink "$path/driver")"
    else
        printf 'unbound\n'
    fi
}

interfaces_for() {
    local path
    path="$(device_path "$1")"
    shopt -s nullglob
    local interfaces=("$path"/net/*)
    shopt -u nullglob
    local interface
    for interface in "${interfaces[@]}"; do
        printf '%s\n' "${interface##*/}"
    done
}

find_devbind() {
    if [ -n "${DPDK_DEVBIND:-}" ] && [ -x "$DPDK_DEVBIND" ]; then
        printf '%s\n' "$DPDK_DEVBIND"
        return 0
    fi
    local candidate
    local dpdk_prefix
    dpdk_prefix="$(pkg-config --variable=prefix libdpdk 2>/dev/null || printf '/usr/local')"
    for candidate in \
        "$(command -v dpdk-devbind.py 2>/dev/null || true)" \
        "$dpdk_prefix/bin/dpdk-devbind.py" \
        "$dpdk_prefix/share/dpdk/usertools/dpdk-devbind.py" \
        /usr/local/bin/dpdk-devbind.py \
        /usr/local/share/dpdk/usertools/dpdk-devbind.py \
        /usr/local/libexec/dpdk/dpdk-devbind.py \
        "$HOME/.cache/probe/dpdk-stable-24.11.3/usertools/dpdk-devbind.py"; do
        if [ -n "$candidate" ] && [ -x "$candidate" ]; then
            printf '%s\n' "$candidate"
            return 0
        fi
    done
    return 1
}

recorded_driver() {
    local bdf="$1"
    if [ -f "$STATE_FILE" ]; then
        awk -v bdf="$bdf" '$1 == bdf { driver = $2 } END { if (driver != "") print driver }' \
            "$STATE_FILE"
    fi
}

remove_record() {
    local bdf="$1"
    [ -f "$STATE_FILE" ] || return 0
    local temporary
    temporary="$(mktemp "${STATE_FILE}.XXXXXX")"
    awk -v bdf="$bdf" '$1 != bdf' "$STATE_FILE" > "$temporary"
    chmod 600 "$temporary"
    mv "$temporary" "$STATE_FILE"
}

record_driver() {
    local bdf="$1"
    local driver="$2"
    mkdir -p "$(dirname "$STATE_FILE")"
    touch "$STATE_FILE"
    chmod 600 "$STATE_FILE"
    local temporary
    temporary="$(mktemp "${STATE_FILE}.XXXXXX")"
    awk -v bdf="$bdf" '$1 != bdf' "$STATE_FILE" > "$temporary"
    printf '%s %s\n' "$bdf" "$driver" >> "$temporary"
    chmod 600 "$temporary"
    mv "$temporary" "$STATE_FILE"
}

check_bind_safety() {
    local bdf="$1"
    local interface
    local link_details
    local address_details
    while IFS= read -r interface; do
        [ -n "$interface" ] || continue
        link_details="$(ip -o link show dev "$interface")" ||
            fail "无法检查接口状态: $interface"
        address_details="$(ip -o address show dev "$interface")" ||
            fail "无法检查接口地址: $interface"
        if grep -Eq '<[^>]*UP([,>])' <<< "$link_details"; then
            if [ "$force" -ne 1 ]; then
                fail "$bdf ($interface) 当前处于 UP；拒绝绑定，确认无管理流量后使用 --force"
            fi
            printf '警告: --force 将解绑 UP 接口 %s (%s)\n' "$bdf" "$interface" >&2
        fi
        if grep -Eq '[[:space:]]inet6?[[:space:]]' <<< "$address_details"; then
            if [ "$force" -ne 1 ]; then
                fail "$bdf ($interface) 配有 IPv4/IPv6 地址；拒绝绑定，确认无管理流量后使用 --force"
            fi
            printf '警告: --force 将解绑配置了 IP 的接口 %s (%s)\n' "$bdf" "$interface" >&2
        fi
    done < <(interfaces_for "$bdf")
}

case "$command_name" in
    status)
        for bdf in "${bdfs[@]}"; do
            path="$(device_path "$bdf")"
            if [ ! -e "$path" ]; then
                printf '%s: not present\n' "$bdf"
                continue
            fi
            driver="$(driver_for "$bdf")"
            interfaces="$(interfaces_for "$bdf" | paste -sd, -)"
            [ -n "$interfaces" ] || interfaces=none
            printf '%s: driver=%s interfaces=%s\n' "$bdf" "$driver" "$interfaces"
        done
        ;;
    bind)
        [ "$(id -u)" -eq 0 ] || fail "bind 需要 root；请使用 sudo"
        command -v ip >/dev/null 2>&1 || fail "缺少 ip 命令（iproute）"
        devbind="$(find_devbind)" || fail "找不到 dpdk-devbind.py；设置 DPDK_DEVBIND 指定路径"
        for bdf in "${bdfs[@]}"; do
            [ -e "$(device_path "$bdf")" ] || fail "PCI 设备不存在: $bdf"
            current_driver="$(driver_for "$bdf")"
            if [ "$current_driver" = vfio-pci ]; then
                [ -n "$(recorded_driver "$bdf")" ] ||
                    fail "$bdf 已绑定 vfio-pci 且没有原驱动记录；请人工确认原驱动"
                continue
            fi
            check_bind_safety "$bdf"
        done
        modprobe vfio-pci
        bound=()
        for bdf in "${bdfs[@]}"; do
            current_driver="$(driver_for "$bdf")"
            if [ "$current_driver" = vfio-pci ]; then
                printf '%s 已绑定 vfio-pci\n' "$bdf"
                continue
            fi
            original_driver="$(recorded_driver "$bdf")"
            if [ -z "$original_driver" ]; then
                original_driver="$current_driver"
                [ "$original_driver" != unbound ] || original_driver=hns3
                record_driver "$bdf" "$original_driver"
            fi
            if "$devbind" -b vfio-pci "$bdf"; then
                bound+=("$bdf")
                printf '%s: %s -> vfio-pci\n' "$bdf" "$original_driver"
            else
                for rollback_bdf in "${bound[@]}"; do
                    rollback_driver="$(recorded_driver "$rollback_bdf")"
                    "$devbind" -b "${rollback_driver:-hns3}" "$rollback_bdf" || true
                done
                fail "绑定失败: $bdf"
            fi
        done
        ;;
    restore)
        [ "$(id -u)" -eq 0 ] || fail "restore 需要 root；请使用 sudo"
        devbind="$(find_devbind)" || fail "找不到 dpdk-devbind.py；设置 DPDK_DEVBIND 指定路径"
        for bdf in "${bdfs[@]}"; do
            [ -e "$(device_path "$bdf")" ] || fail "PCI 设备不存在: $bdf"
            original_driver="$(recorded_driver "$bdf")"
            [ -n "$original_driver" ] || original_driver=hns3
            if [ "$(driver_for "$bdf")" = "$original_driver" ]; then
                printf '%s 已由 %s 驱动\n' "$bdf" "$original_driver"
                remove_record "$bdf"
                continue
            fi
            "$devbind" -b "$original_driver" "$bdf"
            printf '%s: restored %s\n' "$bdf" "$original_driver"
            remove_record "$bdf"
        done
        ;;
esac
