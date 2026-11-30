#!/usr/bin/env bash
set -euo pipefail

source "$(dirname "${BASH_SOURCE[0]}")/download_deps.sh"

ARCH="$(uname -m)"
PROBE_DEPS_PREFIX="${PROBE_DEPS_PREFIX:-/opt/probe-deps}"
PROBE_VECTORSCAN_PREFIX="${PROBE_VECTORSCAN_PREFIX:-$PROBE_DEPS_PREFIX/vectorscan}"
PROBE_GO_DL_BASE="${PROBE_GO_DL_BASE:-https://go.dev/dl}"
PROBE_GITHUB_BASE="${PROBE_GITHUB_BASE:-https://codeload.github.com}"
PROBE_GITHUB_BASE="${PROBE_GITHUB_BASE%/}"
PROBE_GOLANGCI_DL_BASE="${PROBE_GOLANGCI_DL_BASE:-https://github.com/golangci/golangci-lint/releases/download}"
PROBE_DEPS_MIRROR="${PROBE_DEPS_MIRROR:-}"
PROBE_DEPS_MIRROR="${PROBE_DEPS_MIRROR%/}"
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
            build-essential autoconf automake autoconf-archive libtool pkg-config ragel \
            python3 python3-dev python3-pip python3-pyelftools python3-yaml \
            libnuma-dev libpcap-dev libelf-dev libssl-dev libevent-dev libbsd-dev libpciaccess-dev \
            libcmocka-dev clang clang-format clang-tidy llvm ninja-build cmake \
            libjson-c-dev libyaml-dev libjansson-dev libmagic-dev libcap-ng-dev \
            libboost-dev zlib1g-dev liblz4-dev libzstd-dev libudev-dev \
            libhyperscan-dev curl xz-utils
        if [ "$ARCH" = "x86_64" ]; then
            as_root env DEBIAN_FRONTEND=noninteractive apt-get install -y \
                gcc-aarch64-linux-gnu binutils-aarch64-linux-gnu
        fi
    elif command -v dnf >/dev/null 2>&1; then
        as_root dnf install -y \
            gcc gcc-c++ make autoconf automake autoconf-archive libtool pkgconf-pkg-config \
            boost-devel ragel libyaml-devel jansson-devel file-devel libcap-ng-devel numactl-devel \
            python3 python3-devel python3-pip \
            python3-pyelftools python3-pyyaml libnuma-devel libpcap-devel elfutils-libelf-devel \
            openssl-devel libevent-devel libbsd-devel libpciaccess-devel libcmocka-devel \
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

export PATH="$HOME/.local/bin:/usr/local/go/bin:$PATH"
python3 -m pip install --user --upgrade 'meson>=1.3,<2'

CACHE_DIR="${XDG_CACHE_HOME:-$HOME/.cache}/probe"
mkdir -p "$CACHE_DIR"
PROBE_SRC_CACHE="${PROBE_SRC_CACHE:-$CACHE_DIR}"
mkdir -p "$PROBE_SRC_CACHE"

fetch_archive() {
    local filename="$1"
    local url="$2"
    local destination="$3"
    local cached_archive="$PROBE_SRC_CACHE/$filename"

    if [ -f "$cached_archive" ]; then
        cp "$cached_archive" "$destination"
    elif [[ "$PROBE_DEPS_MIRROR" =~ ^https://github\.com/([^/]+/[^/]+)/releases/download/([^/]+)$ ]] &&
        command -v gh >/dev/null 2>&1; then
        gh release download --repo "${BASH_REMATCH[1]}" --pattern "$filename" \
            --dir "${destination%/*}" -- "${BASH_REMATCH[2]}"
    elif [ -n "$PROBE_DEPS_MIRROR" ]; then
        download_deps_mirror "$PROBE_DEPS_MIRROR/$filename" "$destination"
    else
        curl -fL "$url" -o "$destination"
    fi
}

fetch_verified_archive() (
    local filename="$1"
    local expected_sha256="$2"
    local url="$3"
    local destination="$4"
    local staging_dir
    local staged_archive

    if [ -f "$destination" ]; then
        if printf '%s  %s\n' "$expected_sha256" "$destination" | sha256sum --check -; then
            return 0
        fi
        rm -f -- "$destination"
        return 1
    fi

    staging_dir="$(mktemp -d -- "${destination%/*}/.bootstrap-download.XXXXXX")" || return 1
    trap 'rm -rf -- "$staging_dir"' EXIT
    staged_archive="$staging_dir/$filename"
    fetch_archive "$filename" "$url" "$staged_archive" || return 1
    printf '%s  %s\n' "$expected_sha256" "$staged_archive" | sha256sum --check - || return 1
    mv -fT -- "$staged_archive" "$destination"
)

NDPI_VERSION=6.0
NDPI_PKG_VERSION=6.0.0
NDPI_SHA256=21fc40cab5505942c0b21d9bbaf73e9adf8162ddfe782e4cd072cab855a2eda9
NDPI_ARCHIVE="$CACHE_DIR/ndpi-${NDPI_VERSION}.tar.gz"
if [ "$(pkg-config --modversion libndpi 2>/dev/null || true)" != "$NDPI_PKG_VERSION" ]; then
    fetch_verified_archive \
        "ndpi-${NDPI_VERSION}.tar.gz" "$NDPI_SHA256" \
        "$PROBE_GITHUB_BASE/ntop/nDPI/tar.gz/refs/tags/${NDPI_VERSION}" "$NDPI_ARCHIVE"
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

YYJSON_VERSION=0.10.0
YYJSON_SHA256=0d901cb2c45c5586e3f3a4245e58c2252d6b24bf4b402723f6179523d389b165
if [ "$(pkg-config --modversion yyjson 2>/dev/null || true)" != "$YYJSON_VERSION" ]; then
    YYJSON_ARCHIVE="$CACHE_DIR/yyjson-${YYJSON_VERSION}.tar.gz"
    fetch_verified_archive \
        "yyjson-${YYJSON_VERSION}.tar.gz" "$YYJSON_SHA256" \
        "$PROBE_GITHUB_BASE/ibireme/yyjson/tar.gz/refs/tags/${YYJSON_VERSION}" "$YYJSON_ARCHIVE"
    YYJSON_SOURCE="$CACHE_DIR/yyjson-${YYJSON_VERSION}"
    YYJSON_BUILD="$CACHE_DIR/yyjson-${YYJSON_VERSION}-build"
    if [ ! -d "$YYJSON_SOURCE" ]; then
        tar -xzf "$YYJSON_ARCHIVE" -C "$CACHE_DIR"
    fi
    cmake -S "$YYJSON_SOURCE" -B "$YYJSON_BUILD" \
        -DCMAKE_BUILD_TYPE=Release \
        -DCMAKE_INSTALL_PREFIX="$PROBE_DEPS_PREFIX" \
        -DBUILD_SHARED_LIBS=ON \
        -DYYJSON_BUILD_TESTS=OFF
    cmake --build "$YYJSON_BUILD" --parallel "$(getconf _NPROCESSORS_ONLN)"
    as_root cmake --install "$YYJSON_BUILD"
    as_root ldconfig
fi

RDKAFKA_VERSION=2.6.1
RDKAFKA_SHA256=0ddf205ad8d36af0bc72a2fec20639ea02e1d583e353163bf7f4683d949e901b
if [ "$(pkg-config --modversion rdkafka 2>/dev/null || true)" != "$RDKAFKA_VERSION" ]; then
    RDKAFKA_ARCHIVE="$CACHE_DIR/librdkafka-${RDKAFKA_VERSION}.tar.gz"
    RDKAFKA_SOURCE="$CACHE_DIR/librdkafka-${RDKAFKA_VERSION}"
    fetch_verified_archive \
        "librdkafka-${RDKAFKA_VERSION}.tar.gz" "$RDKAFKA_SHA256" \
        "$PROBE_GITHUB_BASE/confluentinc/librdkafka/tar.gz/refs/tags/v${RDKAFKA_VERSION}" "$RDKAFKA_ARCHIVE"
    if [ ! -d "$RDKAFKA_SOURCE" ]; then
        tar -xzf "$RDKAFKA_ARCHIVE" -C "$CACHE_DIR"
    fi
    (
        cd "$RDKAFKA_SOURCE"
        ./configure --prefix="$PROBE_DEPS_PREFIX" --enable-ssl --enable-zstd --enable-lz4-ext \
            --disable-gssapi --disable-curl
    )
    make -C "$RDKAFKA_SOURCE" -j"$(getconf _NPROCESSORS_ONLN)"
    as_root make -C "$RDKAFKA_SOURCE" install
    as_root ldconfig
fi

YARA_VERSION=4.5.2
YARA_SHA256=1f87056fcb10ee361936ee7b0548444f7974612ebb0e681734d8de7df055d1ec
if [ "$(pkg-config --modversion yara 2>/dev/null || true)" != "$YARA_VERSION" ]; then
    YARA_ARCHIVE="$CACHE_DIR/yara-${YARA_VERSION}.tar.gz"
    fetch_verified_archive \
        "yara-${YARA_VERSION}.tar.gz" "$YARA_SHA256" \
        "$PROBE_GITHUB_BASE/VirusTotal/yara/tar.gz/refs/tags/v${YARA_VERSION}" "$YARA_ARCHIVE"
    YARA_SOURCE="$CACHE_DIR/yara-${YARA_VERSION}"
    YARA_BUILD="$CACHE_DIR/yara-${YARA_VERSION}-build"
    if [ ! -d "$YARA_SOURCE" ]; then
        tar -xzf "$YARA_ARCHIVE" -C "$CACHE_DIR"
    fi
    if [ ! -x "$YARA_SOURCE/configure" ]; then
        (cd "$YARA_SOURCE" && ./bootstrap.sh)
    fi
    mkdir -p "$YARA_BUILD"
    (
        cd "$YARA_BUILD"
        "$YARA_SOURCE/configure" --prefix="$PROBE_DEPS_PREFIX" \
            --enable-magic --disable-cuckoo --enable-shared --disable-static
    )
    make -C "$YARA_BUILD" -j"$(getconf _NPROCESSORS_ONLN)"
    as_root make -C "$YARA_BUILD" install
    as_root ldconfig
fi

GO_VERSION=1.22.12
GO_ROOT="$HOME/.local/opt/go${GO_VERSION}"
if ! command -v go >/dev/null 2>&1 || ! go version | grep -Eq 'go1\.22\.'; then
    GO_FILENAME="go${GO_VERSION}.linux-${GO_ARCH}.tar.gz"
    GO_ARCHIVE="$CACHE_DIR/$GO_FILENAME"
    case "$GO_ARCH" in
        amd64) GO_SHA256=4fa4f869b0f7fc6bb1eb2660e74657fbf04cdd290b5aef905585c86051b34d43 ;;
        arm64) GO_SHA256=fd017e647ec28525e86ae8203236e0653242722a7436929b1f775744e26278e7 ;;
    esac
    fetch_verified_archive "$GO_FILENAME" "$GO_SHA256" "$PROBE_GO_DL_BASE/$GO_FILENAME" "$GO_ARCHIVE"
    mkdir -p "$GO_ROOT"
    tar -xzf "$GO_ARCHIVE" -C "$GO_ROOT" --strip-components=1
fi
export PATH="$GO_ROOT/bin:$PATH"

GOLANGCI_VERSION=1.64.8
GOLANGCI_ROOT="$HOME/.local/opt/golangci-lint-${GOLANGCI_VERSION}"
if ! command -v golangci-lint >/dev/null 2>&1 || \
    ! golangci-lint --version | grep -Fq "version ${GOLANGCI_VERSION}"; then
    GOLANGCI_FILENAME="golangci-lint-${GOLANGCI_VERSION}-linux-${GOLANGCI_ARCH}.tar.gz"
    GOLANGCI_ARCHIVE="$CACHE_DIR/$GOLANGCI_FILENAME"
    case "$GOLANGCI_ARCH" in
        amd64) GOLANGCI_SHA256=b6270687afb143d019f387c791cd2a6f1cb383be9b3124d241ca11bd3ce2e54e ;;
        arm64) GOLANGCI_SHA256=a6ab58ebcb1c48572622146cdaec2956f56871038a54ed1149f1386e287789a5 ;;
    esac
    fetch_verified_archive "$GOLANGCI_FILENAME" "$GOLANGCI_SHA256" \
        "$PROBE_GOLANGCI_DL_BASE/v${GOLANGCI_VERSION}/$GOLANGCI_FILENAME" "$GOLANGCI_ARCHIVE"
    mkdir -p "$GOLANGCI_ROOT"
    tar -xzf "$GOLANGCI_ARCHIVE" -C "$GOLANGCI_ROOT" \
        --strip-components=1 "golangci-lint-${GOLANGCI_VERSION}-linux-${GOLANGCI_ARCH}/golangci-lint"
    mkdir -p "$HOME/.local/bin"
    ln -sf "$GOLANGCI_ROOT/golangci-lint" "$HOME/.local/bin/golangci-lint"
fi
export PATH="$HOME/.local/bin:$PATH"

VECTORSCAN_VERSION=5.4.11
VECTORSCAN_SHA256=905f76ad1fa9e4ae0eb28232cac98afdb96c479666202c5a4c27871fb30a2711
if [ "$ARCH" = "aarch64" ] || [ "${PROBE_BUILD_VECTORSCAN:-0}" = "1" ]; then
    VECTORSCAN_PREFIX_VERSION="$(pkg-config --variable=prefix libhs 2>/dev/null || true)"
    VECTORSCAN_PKG_VERSION="$(pkg-config --modversion libhs 2>/dev/null || true)"
    if [ "$VECTORSCAN_PKG_VERSION" != "$VECTORSCAN_VERSION" ] || \
        [ "$VECTORSCAN_PREFIX_VERSION" != "$PROBE_VECTORSCAN_PREFIX" ]; then
        VECTORSCAN_ARCHIVE="$CACHE_DIR/vectorscan-${VECTORSCAN_VERSION}.tar.gz"
        fetch_verified_archive \
            "vectorscan-${VECTORSCAN_VERSION}.tar.gz" "$VECTORSCAN_SHA256" \
            "$PROBE_GITHUB_BASE/VectorCamp/vectorscan/tar.gz/refs/tags/vectorscan/${VECTORSCAN_VERSION}" \
            "$VECTORSCAN_ARCHIVE"
        VECTORSCAN_SOURCE="$CACHE_DIR/vectorscan-vectorscan-${VECTORSCAN_VERSION}"
        VECTORSCAN_BUILD="$CACHE_DIR/vectorscan-${VECTORSCAN_VERSION}-build"
        if [ ! -d "$VECTORSCAN_SOURCE" ]; then
            tar -xzf "$VECTORSCAN_ARCHIVE" -C "$CACHE_DIR"
        fi
        cmake -S "$VECTORSCAN_SOURCE" -B "$VECTORSCAN_BUILD" \
            -DCMAKE_BUILD_TYPE=Release \
            -DCMAKE_INSTALL_PREFIX="$PROBE_VECTORSCAN_PREFIX" \
            -DBUILD_SHARED_LIBS=ON \
            -DBUILD_EXAMPLES=OFF
        cmake --build "$VECTORSCAN_BUILD" --parallel "$(getconf _NPROCESSORS_ONLN)"
        as_root cmake --install "$VECTORSCAN_BUILD"
        as_root ldconfig
    else
        printf 'Vectorscan %s 已在 %s 安装，跳过构建。\n' \
            "$VECTORSCAN_VERSION" "$PROBE_VECTORSCAN_PREFIX"
    fi
fi

for pkgconfig_dir in \
    "$PROBE_DEPS_PREFIX/lib/pkgconfig" \
    "$PROBE_DEPS_PREFIX/lib64/pkgconfig" \
    "$PROBE_DEPS_PREFIX/lib/$(uname -m)-linux-gnu/pkgconfig" \
    "$PROBE_VECTORSCAN_PREFIX/lib/pkgconfig" \
    "$PROBE_VECTORSCAN_PREFIX/lib64/pkgconfig"; do
    if [ -d "$pkgconfig_dir" ] && [[ ":$PKG_CONFIG_PATH:" != *":$pkgconfig_dir:"* ]]; then
        PKG_CONFIG_PATH="$pkgconfig_dir${PKG_CONFIG_PATH:+:$PKG_CONFIG_PATH}"
    fi
done
export PKG_CONFIG_PATH
for library_dir in \
    "$PROBE_DEPS_PREFIX/lib" \
    "$PROBE_DEPS_PREFIX/lib64" \
    "$PROBE_DEPS_PREFIX/lib/$(uname -m)-linux-gnu" \
    "$PROBE_VECTORSCAN_PREFIX/lib" \
    "$PROBE_VECTORSCAN_PREFIX/lib64"; do
    if [ -d "$library_dir" ] && [[ ":$LD_LIBRARY_PATH:" != *":$library_dir:"* ]]; then
        LD_LIBRARY_PATH="$library_dir${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
    fi
done
export LD_LIBRARY_PATH

if ! pkg-config --atleast-version=24.11 libdpdk 2>/dev/null; then
    DPDK_VERSION=24.11.3
    DPDK_SHA256=d5ae4cfaef05d6aa491af643d61b83d840e53ced96f9c9f60fda986313ed84b2
    DPDK_FILENAME="dpdk-${DPDK_VERSION}.tar.xz"
    DPDK_ARCHIVE="$CACHE_DIR/$DPDK_FILENAME"
    DPDK_SOURCE="$CACHE_DIR/dpdk-stable-${DPDK_VERSION}"
    DPDK_BUILD="$CACHE_DIR/dpdk-${DPDK_VERSION}-build"
    fetch_verified_archive "$DPDK_FILENAME" "$DPDK_SHA256" \
        "https://fast.dpdk.org/rel/$DPDK_FILENAME" "$DPDK_ARCHIVE"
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
printf '  yyjson: %s (shared library)\n' "$(pkg-config --modversion yyjson)"
printf '  librdkafka: %s (shared library)\n' "$(pkg-config --modversion rdkafka)"
printf '  libyara: %s (shared library)\n' "$(pkg-config --modversion yara)"
if pkg-config --exists libhs; then
    printf '  MPM: %s (%s)\n' "$(pkg-config --modversion libhs)" \
        "$(pkg-config --variable=prefix libhs)"
fi
printf '  Meson: %s\n' "$(meson --version)"
printf '  Go: %s\n' "$(go version)"
printf '  golangci-lint: %s\n' "$(golangci-lint --version | head -n 1)"
