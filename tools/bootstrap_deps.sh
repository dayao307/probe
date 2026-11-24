#!/usr/bin/env bash
set -euo pipefail

ARCH="$(uname -m)"
PROBE_DEPS_PREFIX="${PROBE_DEPS_PREFIX:-/opt/probe-deps}"
PROBE_VECTORSCAN_PREFIX="${PROBE_VECTORSCAN_PREFIX:-$PROBE_DEPS_PREFIX/vectorscan}"
export PROBE_DEPS_PREFIX PROBE_VECTORSCAN_PREFIX
PKG_CONFIG_PATH="${PKG_CONFIG_PATH:-}"
for pkgconfig_dir in \
    "/usr/local/lib/pkgconfig" \
    "/usr/local/lib64/pkgconfig" \
    "/usr/local/lib/${ARCH}-linux-gnu/pkgconfig" \
    "$PROBE_VECTORSCAN_PREFIX/lib/pkgconfig" \
    "$PROBE_VECTORSCAN_PREFIX/lib64/pkgconfig" \
    "$PROBE_DEPS_PREFIX/lib/pkgconfig" \
    "$PROBE_DEPS_PREFIX/lib64/pkgconfig" \
    "$PROBE_DEPS_PREFIX/lib/${ARCH}-linux-gnu/pkgconfig"; do
    if [ -d "$pkgconfig_dir" ]; then
        PKG_CONFIG_PATH="$pkgconfig_dir${PKG_CONFIG_PATH:+:$PKG_CONFIG_PATH}"
    fi
done
export PKG_CONFIG_PATH
LD_LIBRARY_PATH="${LD_LIBRARY_PATH:-}"
for library_dir in \
    "$PROBE_DEPS_PREFIX/lib" \
    "$PROBE_DEPS_PREFIX/lib64" \
    "$PROBE_DEPS_PREFIX/lib/${ARCH}-linux-gnu" \
    "$PROBE_VECTORSCAN_PREFIX/lib" \
    "$PROBE_VECTORSCAN_PREFIX/lib64"; do
    if [ -d "$library_dir" ]; then
        LD_LIBRARY_PATH="$library_dir${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
    fi
done
export LD_LIBRARY_PATH
case "$ARCH" in
    x86_64) GO_ARCH=amd64; GOLANGCI_ARCH=amd64 ;;
    aarch64|arm64) GO_ARCH=arm64; GOLANGCI_ARCH=arm64 ;;
    *)
        printf '不支持的处理器架构: %s\n' "$ARCH" >&2
        exit 1
        ;;
esac

as_root() {
    if [ "$(id -u)" -eq 0 ]; then
        "$@"
    else
        sudo "$@"
    fi
}

if [ "${PROBE_SKIP_PACKAGES:-0}" != "1" ]; then
    if command -v apt-get >/dev/null 2>&1; then
        as_root apt-get update
        as_root env DEBIAN_FRONTEND=noninteractive apt-get install -y \
            build-essential autoconf automake autoconf-archive libtool pkg-config \
            python3 python3-dev python3-pip python3-pyelftools python3-yaml \
            libnuma-dev libpcap-dev libelf-dev libssl-dev libbsd-dev libpciaccess-dev \
            libcmocka-dev clang clang-format clang-tidy llvm ninja-build cmake \
            libjson-c-dev zlib1g-dev liblz4-dev libzstd-dev libudev-dev \
            libhyperscan-dev curl xz-utils
    elif command -v dnf >/dev/null 2>&1; then
        as_root dnf install -y \
            gcc gcc-c++ make autoconf automake autoconf-archive libtool pkgconf-pkg-config \
            python3 python3-devel python3-pip \
            python3-pyelftools python3-pyyaml libnuma-devel libpcap-devel elfutils-libelf-devel \
            openssl-devel libbsd-devel libpciaccess-devel libcmocka-devel \
            clang clang-tools-extra llvm meson ninja-build cmake zlib-devel \
            lz4-devel libzstd-devel systemd-devel json-c-devel curl xz
        if ! pkg-config --exists libhs && dnf -q list --available vectorscan-devel >/dev/null 2>&1; then
            as_root dnf install -y vectorscan-devel
        elif ! pkg-config --exists libhs && dnf -q list --available hyperscan-devel >/dev/null 2>&1; then
            as_root dnf install -y hyperscan-devel
        elif ! pkg-config --exists libhs; then
            printf '未找到可选的 vectorscan-devel/hyperscan-devel；MPM hello 将按 auto 模式跳过。\n'
        fi
    else
        printf '未检测到 apt-get 或 dnf；请安装 C11/DPDK 构建依赖后重试。\n' >&2
        exit 1
    fi
else
    printf '已按 PROBE_SKIP_PACKAGES=1 跳过系统包管理器。\n'
fi

export PATH="$HOME/.local/bin:$PATH"
python3 -m pip install --user --upgrade 'meson>=1.3,<2'

CACHE_DIR="${XDG_CACHE_HOME:-$HOME/.cache}/probe"
mkdir -p "$CACHE_DIR"
NDPI_VERSION=6.0
NDPI_PKG_VERSION=6.0.0
NDPI_SHA256=21fc40cab5505942c0b21d9bbaf73e9adf8162ddfe782e4cd072cab855a2eda9
NDPI_ARCHIVE="$CACHE_DIR/ndpi-${NDPI_VERSION}.tar.gz"
NDPI_LOCAL_ARCHIVE="${PROBE_NDPI_ARCHIVE:-/home/ubuntu/poc/src/ndpi-6.0.tar.gz}"
if [ "$(pkg-config --modversion libndpi 2>/dev/null || true)" != "$NDPI_PKG_VERSION" ]; then
    if [ ! -f "$NDPI_ARCHIVE" ]; then
        if [ -f "$NDPI_LOCAL_ARCHIVE" ]; then
            cp "$NDPI_LOCAL_ARCHIVE" "$NDPI_ARCHIVE"
        else
            curl -fL \
                "https://github.com/ntop/nDPI/archive/refs/tags/${NDPI_VERSION}.tar.gz" \
                -o "$NDPI_ARCHIVE"
        fi
    fi
    printf '%s  %s\n' "$NDPI_SHA256" "$NDPI_ARCHIVE" | sha256sum --check -
    NDPI_SOURCE="$CACHE_DIR/nDPI-${NDPI_VERSION}"
    NDPI_BUILD="$CACHE_DIR/ndpi-${NDPI_VERSION}-build"
    if [ ! -d "$NDPI_SOURCE" ]; then
        tar -xzf "$NDPI_ARCHIVE" -C "$CACHE_DIR"
    fi
    if [ ! -x "$NDPI_SOURCE/configure" ]; then
        (cd "$NDPI_SOURCE" && ./autogen.sh)
    fi
    mkdir -p "$NDPI_BUILD"
    (
        cd "$NDPI_BUILD"
        "$NDPI_SOURCE/configure" --prefix="$PROBE_DEPS_PREFIX" \
            --with-only-libndpi --disable-static
    )
    make -C "$NDPI_BUILD" -j"$(getconf _NPROCESSORS_ONLN)"
    as_root make -C "$NDPI_BUILD" install
    as_root ldconfig
fi

for pkgconfig_dir in "$PROBE_DEPS_PREFIX/lib/pkgconfig" "$PROBE_DEPS_PREFIX/lib64/pkgconfig"; do
    if [ -d "$pkgconfig_dir" ] && [[ ":$PKG_CONFIG_PATH:" != *":$pkgconfig_dir:"* ]]; then
        PKG_CONFIG_PATH="$pkgconfig_dir${PKG_CONFIG_PATH:+:$PKG_CONFIG_PATH}"
    fi
done
export PKG_CONFIG_PATH
if [ -d "$PROBE_DEPS_PREFIX/lib" ] && [[ ":$LD_LIBRARY_PATH:" != *":$PROBE_DEPS_PREFIX/lib:"* ]]; then
    LD_LIBRARY_PATH="$PROBE_DEPS_PREFIX/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
fi
export LD_LIBRARY_PATH

GO_VERSION=1.22.12
GO_ROOT="$HOME/.local/opt/go${GO_VERSION}"
if ! command -v go >/dev/null 2>&1 || ! go version | grep -Eq 'go1\.22\.'; then
    GO_ARCHIVE="$CACHE_DIR/go${GO_VERSION}.linux-${GO_ARCH}.tar.gz"
    if [ ! -f "$GO_ARCHIVE" ]; then
        curl -fL "https://go.dev/dl/go${GO_VERSION}.linux-${GO_ARCH}.tar.gz" -o "$GO_ARCHIVE"
    fi
    mkdir -p "$GO_ROOT"
    tar -xzf "$GO_ARCHIVE" -C "$GO_ROOT" --strip-components=1
fi
export PATH="$GO_ROOT/bin:$PATH"

GOLANGCI_VERSION=1.64.8
GOLANGCI_ROOT="$HOME/.local/opt/golangci-lint-${GOLANGCI_VERSION}"
if ! command -v golangci-lint >/dev/null 2>&1 || \
    ! golangci-lint --version | grep -Fq "version ${GOLANGCI_VERSION}"; then
    GOLANGCI_ARCHIVE="$CACHE_DIR/golangci-lint-${GOLANGCI_VERSION}-linux-${GOLANGCI_ARCH}.tar.gz"
    if [ ! -f "$GOLANGCI_ARCHIVE" ]; then
        curl -fL \
            "https://github.com/golangci/golangci-lint/releases/download/v${GOLANGCI_VERSION}/golangci-lint-${GOLANGCI_VERSION}-linux-${GOLANGCI_ARCH}.tar.gz" \
            -o "$GOLANGCI_ARCHIVE"
    fi
    mkdir -p "$GOLANGCI_ROOT"
    tar -xzf "$GOLANGCI_ARCHIVE" -C "$GOLANGCI_ROOT" \
        --strip-components=1 "golangci-lint-${GOLANGCI_VERSION}-linux-${GOLANGCI_ARCH}/golangci-lint"
    mkdir -p "$HOME/.local/bin"
    ln -sf "$GOLANGCI_ROOT/golangci-lint" "$HOME/.local/bin/golangci-lint"
fi
export PATH="$HOME/.local/bin:$PATH"

if ! pkg-config --atleast-version=24.11 libdpdk 2>/dev/null; then
    DPDK_VERSION=24.11.3
    DPDK_ARCHIVE="$CACHE_DIR/dpdk-${DPDK_VERSION}.tar.xz"
    DPDK_SOURCE="$CACHE_DIR/dpdk-stable-${DPDK_VERSION}"
    DPDK_BUILD="$CACHE_DIR/dpdk-${DPDK_VERSION}-build"
    if [ ! -f "$DPDK_ARCHIVE" ]; then
        curl -fL "https://fast.dpdk.org/rel/dpdk-${DPDK_VERSION}.tar.xz" -o "$DPDK_ARCHIVE"
    fi
    if [ ! -d "$DPDK_SOURCE" ]; then
        tar -xJf "$DPDK_ARCHIVE" -C "$CACHE_DIR"
    fi
    if [ -f "$DPDK_BUILD/build.ninja" ]; then
        meson configure "$DPDK_BUILD" --prefix=/usr/local \
            -Ddisable_apps='*' \
            -Denable_drivers=net/ring,net/null,net/pcap,mempool/ring,bus/vdev,bus/pci
    else
        meson setup "$DPDK_BUILD" "$DPDK_SOURCE" --prefix=/usr/local \
            -Ddisable_apps='*' \
            -Denable_drivers=net/ring,net/null,net/pcap,mempool/ring,bus/vdev,bus/pci
    fi
    ninja -C "$DPDK_BUILD"
    MESON_USER_SITE="$(python3 -c 'import site; print(site.getusersitepackages())')"
    as_root env PATH="$PATH" PYTHONPATH="$MESON_USER_SITE" ninja -C "$DPDK_BUILD" install
    as_root ldconfig
fi

printf '\n环境依赖准备完成：\n'
printf '  DPDK: %s\n' "$(pkg-config --modversion libdpdk)"
printf '  nDPI: %s (shared library)\n' "$(pkg-config --modversion libndpi)"
printf '  Meson: %s\n' "$(meson --version)"
printf '  Go: %s\n' "$(go version)"
printf '  golangci-lint: %s\n' "$(golangci-lint --version | head -n 1)"
