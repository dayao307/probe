#!/usr/bin/env bash
set -uo pipefail

export UBSAN_OPTIONS="${UBSAN_OPTIONS:+$UBSAN_OPTIONS:}halt_on_error=1:print_stacktrace=1"
export ASAN_OPTIONS="${ASAN_OPTIONS:+$ASAN_OPTIONS:}halt_on_error=1:abort_on_error=1"

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
export PATH="$HOME/.local/bin:$HOME/.local/opt/go1.22.12/bin:/usr/local/go/bin:$PATH"
PROBE_DEPS_PREFIX="${PROBE_DEPS_PREFIX:-/opt/probe-deps}"
PROBE_VECTORSCAN_PREFIX="${PROBE_VECTORSCAN_PREFIX:-$PROBE_DEPS_PREFIX/vectorscan}"
export PROBE_DEPS_PREFIX PROBE_VECTORSCAN_PREFIX
export PKG_CONFIG_PATH="${PKG_CONFIG_PATH:-}"
for pkgconfig_dir in \
    "/usr/local/lib/pkgconfig" \
    "/usr/local/lib64/pkgconfig" \
    "/usr/local/lib/$(uname -m)-linux-gnu/pkgconfig" \
    "$PROBE_VECTORSCAN_PREFIX/lib/pkgconfig" \
    "$PROBE_VECTORSCAN_PREFIX/lib64/pkgconfig" \
    "$PROBE_DEPS_PREFIX/lib/pkgconfig" \
    "$PROBE_DEPS_PREFIX/lib64/pkgconfig" \
    "$PROBE_DEPS_PREFIX/lib/$(uname -m)-linux-gnu/pkgconfig"; do
    if [ -d "$pkgconfig_dir" ]; then
        PKG_CONFIG_PATH="$pkgconfig_dir${PKG_CONFIG_PATH:+:$PKG_CONFIG_PATH}"
    fi
done
export PKG_CONFIG_PATH
LD_LIBRARY_PATH="${LD_LIBRARY_PATH:-}"
DPDK_LIBRARY_DIR="$(pkg-config --variable=libdir libdpdk 2>/dev/null || true)"
for library_dir in \
    "$DPDK_LIBRARY_DIR" \
    "$PROBE_DEPS_PREFIX/lib" \
    "$PROBE_DEPS_PREFIX/lib64" \
    "$PROBE_DEPS_PREFIX/lib/$(uname -m)-linux-gnu" \
    "$PROBE_VECTORSCAN_PREFIX/lib" \
    "$PROBE_VECTORSCAN_PREFIX/lib64"; do
    if [ -d "$library_dir" ]; then
        LD_LIBRARY_PATH="$library_dir${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
    fi
done
export LD_LIBRARY_PATH
TIMESTAMP="$(date +%Y%m%d-%H%M%S)"
LOG_DIR="$ROOT/build/logs"
mkdir -p "$LOG_DIR"
LOG_PATH="$LOG_DIR/ci-local-${TIMESTAMP}.log"
exec > >(tee -a "$LOG_PATH") 2>&1
MESON_PKG_CONFIG_PATH="$PROBE_DEPS_PREFIX/lib/pkgconfig,$PROBE_DEPS_PREFIX/lib64/pkgconfig,$PROBE_DEPS_PREFIX/lib/$(uname -m)-linux-gnu/pkgconfig,$PROBE_VECTORSCAN_PREFIX/lib/pkgconfig,$PROBE_VECTORSCAN_PREFIX/lib64/pkgconfig,/usr/local/lib/pkgconfig,/usr/local/lib64/pkgconfig,/usr/local/lib/$(uname -m)-linux-gnu/pkgconfig"

PASSED=()
FAILED=()
SKIPPED=()

run_gate() {
    local name="$1"
    shift
    printf '\n==== %s ====\n' "$name"
    if "$@"; then
        PASSED+=("$name")
        printf 'PASS: %s\n' "$name"
    else
        FAILED+=("$name")
        printf 'FAIL: %s\n' "$name"
    fi
}

meson_setup() {
    local build_dir="$1"
    shift
    local pkg_config_option="-Dpkg_config_path=$MESON_PKG_CONFIG_PATH"
    if [ -f "$build_dir/meson-private/coredata.dat" ]; then
        meson configure "$build_dir" "$pkg_config_option" || return 1
        meson setup --reconfigure "$build_dir" "$@" || return 1
    else
        meson setup "$build_dir" "$pkg_config_option" "$@" || return 1
    fi
}

skip_gate() {
    local name="$1"
    local reason="$2"
    SKIPPED+=("$name: $reason")
    printf 'SKIP: %s — %s\n' "$name" "$reason"
}

cross_configure_check() {
    local build_dir="build/cross-aarch64"
    if ! command -v aarch64-linux-gnu-gcc >/dev/null 2>&1; then
        printf '缺少交叉编译器 aarch64-linux-gnu-gcc；安装方式: sudo apt-get update && sudo apt-get install -y gcc-aarch64-linux-gnu binutils-aarch64-linux-gnu\n' >&2
        return 1
    fi
    if [ -f "$build_dir/meson-private/coredata.dat" ]; then
        meson setup --reconfigure "$build_dir" \
            --cross-file cross/aarch64-linux-gnu.ini \
            -Dcross_configure_only=true
    else
        meson setup "$build_dir" \
            --cross-file cross/aarch64-linux-gnu.ini \
            -Dcross_configure_only=true
    fi
}

check_tools() {
    local missing=()
    local tool
    for tool in gcc clang clang-format clang-tidy meson ninja pkg-config python3 go golangci-lint; do
        if ! command -v "$tool" >/dev/null 2>&1; then
            missing+=("$tool")
        fi
    done
    if [ "${#missing[@]}" -gt 0 ]; then
        printf '缺少关键工具: %s\n' "${missing[*]}" >&2
        printf 'Ubuntu: 运行 tools/bootstrap_deps.sh；openEuler: 按 README 的 dnf 清单安装后再运行。\n' >&2
        return 1
    fi
    if ! go version | grep -Eq 'go1\.22\.'; then
        printf 'Go 版本错误: 要求 Go 1.22；当前为 %s\n' "$(go version)" >&2
        return 1
    fi
    if ! pkg-config --atleast-version=24.11 libdpdk; then
        printf '缺少关键依赖: libdpdk >= 24.11；运行 tools/bootstrap_deps.sh 安装 DPDK 24.11.3。\n' >&2
        return 1
    fi
    if [ "$(pkg-config --modversion libndpi 2>/dev/null || true)" != "6.0.0" ]; then
        printf '缺少关键依赖: libndpi 6.0.0；运行 tools/setup_env.sh 安装 nDPI 6.0。\n' >&2
        return 1
    fi
    if [ "$(pkg-config --modversion yyjson 2>/dev/null || true)" != "0.10.0" ]; then
        printf '缺少关键依赖: yyjson 0.10.0；运行 tools/setup_env.sh 安装。\n' >&2
        return 1
    fi
    if [ "$(pkg-config --modversion yara 2>/dev/null || true)" != "4.5.2" ]; then
        printf '缺少关键依赖: libyara 4.5.2；运行 tools/setup_env.sh 安装。\n' >&2
        return 1
    fi
    if ! pkg-config --exists libpcap || ! pkg-config --exists cmocka; then
        printf '缺少关键依赖: libpcap 或 cmocka；请按 README 的系统包清单安装。\n' >&2
        return 1
    fi
    if ! pkg-config --exists 'rdkafka >= 2.6.1' 'openssl >= 3.0'; then
        printf '缺少关键依赖: librdkafka >= 2.6.1 或 OpenSSL >= 3.0；运行 tools/bootstrap_deps.sh。\n' >&2
        return 1
    fi
    if ! pkg-config --exists 'libevent >= 2.1.12' 'libevent_openssl >= 2.1.12'; then
        printf '缺少关键依赖: libevent >= 2.1.12（含 OpenSSL 组件）；运行 tools/bootstrap_deps.sh。\n' >&2
        return 1
    fi
    printf 'DPDK %s; nDPI %s; Meson %s; Ninja %s; Go %s\n' \
        "$(pkg-config --modversion libdpdk)" "$(pkg-config --modversion libndpi)" \
        "$(meson --version)" "$(ninja --version)" "$(go version)"
}

native_build_and_tests() {
    meson_setup build/native -Dmpm_lib=auto || return 1
    meson compile -C build/native || return 1
    meson test -C build/native --print-errorlogs
}

go_checks() (
    cd "$ROOT/ctl" || exit 1
    # ctl/rulecomp 经 #include 编译 dp/ 下 C 源，Go 构建缓存不跟踪这些文件；
    # 以其内容摘要作为 CGO_CPPFLAGS，源码变化即强制重编。
    local c_src_hash
    c_src_hash="$(find "$ROOT/dp/detect" "$ROOT/dp/include" -type f \( -name '*.c' -o -name '*.h' \) \
        -print0 | sort -z | xargs -0 cat | sha256sum | cut -c1-16)"
    export CGO_CPPFLAGS="${CGO_CPPFLAGS:-} -DPROBE_C_SRC_HASH=0x$c_src_hash"
    go test -cover ./... || return 1
    go build ./... || return 1
    golangci-lint run --config "$ROOT/.golangci.yml" --timeout=3m ./... || return 1
    cd "$ROOT/offline" || return 1
    go test -cover ./... || return 1
    go build -o "$ROOT/build/native/offline/probe-offline" . || return 1
    golangci-lint run --config "$ROOT/.golangci.yml" --timeout=3m ./...
)

format_check() {
    local -a sources=()
    mapfile -d '' sources < <(find dp tests offline -path offline/ml/.venv -prune -o \
        -type f \( -name '*.c' -o -name '*.h' \) -print0)
    if [ "${#sources[@]}" -eq 0 ]; then
        printf '没有 C 源文件\n' >&2
        return 1
    fi
    clang-format --dry-run --Werror "${sources[@]}"
}

tidy_check() {
    local -a dp_sources=()
    local -a unit_sources=()
    local -a cflags=()
    local -a packages=(libdpdk libpcap cmocka libndpi yyjson yara)
    local -a mpm_define=()
    local -a includes=()
    if [ ! -f build/native/compile_commands.json ]; then
        printf '缺少 build/native/compile_commands.json；请先完成原生构建\n' >&2
        return 1
    fi
    mapfile -d '' dp_sources < <(
        python3 - "$ROOT/build/native/compile_commands.json" "$ROOT/dp" "$ROOT/offline/native" <<'PY'
import json
import sys
from pathlib import Path

database_path = Path(sys.argv[1])
source_roots = {Path(root).resolve() for root in sys.argv[2:]}
entries = json.loads(database_path.read_text(encoding="utf-8"))
sources = set()
for entry in entries:
    source = Path(entry["file"])
    if not source.is_absolute():
        source = Path(entry["directory"]) / source
    source = source.resolve()
    if source.suffix == ".c" and source_roots.intersection(source.parents):
        sources.add(source)

for source in sorted(sources):
    sys.stdout.write(f"{source}\0")
PY
    )
    mapfile -d '' unit_sources < <(find tests/unit -type f -name '*.c' -print0)
    if [ "${#dp_sources[@]}" -eq 0 ] && [ "${#unit_sources[@]}" -eq 0 ]; then
        printf '没有静态检查目标\n' >&2
        return 1
    fi
    if pkg-config --exists libhs; then
        packages+=(libhs)
        mpm_define=(-DMPM_HAVE_LIBHS=1)
    fi
    read -r -a cflags <<<"$(pkg-config --cflags "${packages[@]}")"
    if [ "${#dp_sources[@]}" -gt 0 ]; then
        clang-tidy --warnings-as-errors='*' -p build/native "${dp_sources[@]}" || return 1
    fi
    if [ -d dp/include ]; then
        includes+=("-Idp/include")
    fi
    for dir in dp/core dp/io; do
        if [ -d "${dir}" ]; then
            includes+=("-I${dir}")
        fi
    done
    if [ "${#unit_sources[@]}" -gt 0 ]; then
        clang-tidy --warnings-as-errors='*' "${unit_sources[@]}" -- -std=c11 \
            -D_DEFAULT_SOURCE "${mpm_define[@]}" "${includes[@]}" -Wall -Wextra "${cflags[@]}"
    fi
}

header_check() {
    CC=gcc python3 tools/check_headers.py
}

cross_configure_check() {
    local build_dir="build/cross-aarch64"
    if ! command -v aarch64-linux-gnu-gcc >/dev/null 2>&1; then
        printf '缺少交叉编译器 aarch64-linux-gnu-gcc；安装命令: sudo apt-get update && sudo apt-get install -y gcc-aarch64-linux-gnu binutils-aarch64-linux-gnu\n' >&2
        return 1
    fi
    if [ -f "$build_dir/meson-private/coredata.dat" ]; then
        meson setup --reconfigure "$build_dir" \
            --cross-file cross/aarch64-linux-gnu.ini \
            -Dcross_configure_only=true
    else
        meson setup "$build_dir" \
            --cross-file cross/aarch64-linux-gnu.ini \
            -Dcross_configure_only=true
    fi
}

ndpi_link_check() {
    local binary="build/native/dp/probe-ndpi-hello"
    if ! ldd "$binary" | grep -q 'libndpi\.so'; then
        printf 'nDPI 必须以动态库方式链接: %s\n' "$binary" >&2
        return 1
    fi
    "$binary" || return 1
    local app="build/native/dp/app/app-ndpi-pcap"
    if ! ldd "$app" | grep -q 'libndpi\.so'; then
        printf 'nDPI 必须以动态库方式链接: %s\n' "$app" >&2
        return 1
    fi
}

dataplane_deps_link_check() {
    local binary="build/native/dp/probe-deps-hello"
    if ! ldd "$binary" | grep -q 'libyyjson\.so'; then
        printf 'yyjson 必须以动态库方式链接: %s\n' "$binary" >&2
        return 1
    fi
    if ! ldd "$binary" | grep -q 'libyara\.so'; then
        printf 'libyara 必须以动态库方式链接: %s\n' "$binary" >&2
        return 1
    fi
    "$binary"
}

schema_check() {
    python3 tools/schema/gen.py --check || return 1
    python3 - <<'PY' || return 1
import json
from pathlib import Path

schemas = sorted(Path("schema/gen/avro").glob("*.avsc"))
if not schemas:
    raise SystemExit("缺少 Avro schema 文件")
for path in schemas:
    with path.open(encoding="utf-8") as stream:
        json.load(stream)
print(f"Avro JSON 检查通过：{len(schemas)} 个文件")
PY
    if command -v protoc >/dev/null 2>&1; then
        mkdir -p build/schema
        protoc --proto_path=schema/gen \
            --descriptor_set_out=build/schema/xdr.pb schema/gen/xdr.proto || return 1
    else
        skip_gate "Protobuf 编译" "未安装 protoc"
    fi
    if command -v clickhouse-local >/dev/null 2>&1; then
        clickhouse-local --multiquery \
            --queries-file=schema/gen/clickhouse.sql || return 1
    else
        skip_gate "ClickHouse DDL 执行" "未安装 clickhouse-local"
    fi
}

regression_check() {
    python3 tests/regress/run.py \
        --binary build/native/dp/probe-pcap-dump \
        --pcap-dir tests/pcap
}

netpcap_check() {
    python3 tests/netpcap/run.py --binary build/native/dp/probe-dp --pcap-dir tests/pcap
}

rtc_bench_check() {
    build/native/tests/bench/bench-rtc 3.0
}

pipeline_bench_check() {
    build/native/tests/bench/bench-pipeline 20
}

sanitizer_check() {
    meson_setup build/asan -Db_sanitize=address,undefined || return 1
    meson compile -C build/asan || return 1
    meson test -C build/asan --print-errorlogs || return 1
    python3 tests/regress/run.py --binary build/asan/dp/probe-pcap-dump || return 1
    python3 tests/netpcap/run.py --binary build/asan/dp/probe-dp --pcap-dir tests/pcap --limit 20
}

fuzzer_check() {
    local fuzz_status=0

    CC=clang meson_setup build/fuzz -Dfuzzing=true || return 1
    meson compile -C build/fuzz || return 1
    local corpus_dir="build/fuzz/corpus-ci-$(date +%s)"
    mkdir -p "$corpus_dir"
    cp tests/fuzz/corpus/* "$corpus_dir/" || return 1
    ASAN_OPTIONS="${ASAN_OPTIONS:+$ASAN_OPTIONS:}verbosity=1:log_path=$ROOT/build/logs/asan-libfuzzer" \
        build/fuzz/tests/fuzz/fuzz-packet -runs=1000 "$corpus_dir" || fuzz_status=1
    local event_corpus_dir="build/fuzz/corpus-event-ci-$(date +%s)"
    mkdir -p "$event_corpus_dir"
    cp tests/fuzz/corpus/* "$event_corpus_dir/" || return 1
    ASAN_OPTIONS="${ASAN_OPTIONS:+$ASAN_OPTIONS:}verbosity=1:log_path=$ROOT/build/logs/asan-event-libfuzzer" \
        build/fuzz/tests/fuzz/fuzz-event -runs=1000 "$event_corpus_dir" || fuzz_status=1
    local conf_corpus_dir="build/fuzz/corpus-conf-ci-$(date +%s)"
    mkdir -p "$conf_corpus_dir"
    cp tests/fuzz/corpus-conf/* "$conf_corpus_dir/" || return 1
    ASAN_OPTIONS="${ASAN_OPTIONS:+$ASAN_OPTIONS:}verbosity=1:log_path=$ROOT/build/logs/asan-conf-libfuzzer" \
        build/fuzz/tests/fuzz/fuzz-conf -runs=1000 "$conf_corpus_dir" || fuzz_status=1
    local mgmt_corpus_dir="build/fuzz/corpus-mgmt-ci-$(date +%s)"
    mkdir -p "$mgmt_corpus_dir"
    cp tests/fuzz/corpus-mgmt/* "$mgmt_corpus_dir/" || return 1
    ASAN_OPTIONS="${ASAN_OPTIONS:+$ASAN_OPTIONS:}verbosity=1:log_path=$ROOT/build/logs/asan-mgmt-libfuzzer" \
        build/fuzz/tests/fuzz/fuzz-mgmt -runs=1000 "$mgmt_corpus_dir" || fuzz_status=1
    local decode_corpus_dir="build/fuzz/corpus-decode-ci-$(date +%s)"
    python3 tests/pcap/decode/make_fixture.py --fuzz-corpus "$decode_corpus_dir" || return 1
    ASAN_OPTIONS="${ASAN_OPTIONS:+$ASAN_OPTIONS:}verbosity=1:log_path=$ROOT/build/logs/asan-decode-libfuzzer" \
        build/fuzz/tests/fuzz/fuzz-decode -runs=1000 "$decode_corpus_dir" || fuzz_status=1
    local reasm_corpus_dir="build/fuzz/corpus-reasm-ci-$(date +%s)"
    python3 tests/pcap/decode/make_part2.py --fuzz-corpus "$decode_corpus_dir" \
        --reasm-corpus "$reasm_corpus_dir" || return 1
    ASAN_OPTIONS="${ASAN_OPTIONS:+$ASAN_OPTIONS:}verbosity=1:log_path=$ROOT/build/logs/asan-decode-libfuzzer" \
        build/fuzz/tests/fuzz/fuzz-decode -runs=1000 "$decode_corpus_dir" || fuzz_status=1
    ASAN_OPTIONS="${ASAN_OPTIONS:+$ASAN_OPTIONS:}verbosity=1:log_path=$ROOT/build/logs/asan-reasm-libfuzzer" \
        build/fuzz/tests/fuzz/fuzz-decode-reasm -runs=1000 "$reasm_corpus_dir" || fuzz_status=1
    local filter_corpus_dir="build/fuzz/corpus-filter-ci-$(date +%s)"
    mkdir -p "$filter_corpus_dir"
    cp dp/filter/part1.rules "$filter_corpus_dir/" || return 1
    ASAN_OPTIONS="${ASAN_OPTIONS:+$ASAN_OPTIONS:}verbosity=1:log_path=$ROOT/build/logs/asan-filter-libfuzzer" \
        build/fuzz/tests/fuzz/fuzz-filter -runs=1000 "$filter_corpus_dir" || fuzz_status=1
    local tcp_reasm_corpus_dir="build/fuzz/corpus-tcp-reasm-ci-$(date +%s)"
    python3 tests/pcap/reasm/make_fixture.py --fuzz-corpus "$tcp_reasm_corpus_dir" || return 1
    build/fuzz/tests/fuzz/fuzz-tcp-reasm -runs=1000 "$tcp_reasm_corpus_dir" || fuzz_status=1
    local output_corpus_dir="build/fuzz/corpus-output-ci-$(date +%s)"
    python3 dp/output/fuzz_seed.py "$output_corpus_dir" || return 1
    ASAN_OPTIONS="${ASAN_OPTIONS:+$ASAN_OPTIONS:}verbosity=1:log_path=$ROOT/build/logs/asan-output-libfuzzer" \
        build/fuzz/dp/output/fuzz-output -runs=1000 "$output_corpus_dir" || fuzz_status=1
    local pcap_store_corpus_dir="build/fuzz/corpus-pcap-store-ci-$(date +%s)"
    python3 dp/pcap/fuzz_seed.py "$pcap_store_corpus_dir" || return 1
    ASAN_OPTIONS="${ASAN_OPTIONS:+$ASAN_OPTIONS:}verbosity=1:log_path=$ROOT/build/logs/asan-pcap-store-libfuzzer" \
        build/fuzz/dp/pcap/fuzz-pcap-store -runs=1000 "$pcap_store_corpus_dir" || fuzz_status=1
    local xdr_corpus_dir="build/fuzz/corpus-xdr-ci-$(date +%s)"
    mkdir -p "$xdr_corpus_dir" || return 1
    cp dp/xdr/fuzz-http.seed "$xdr_corpus_dir/" || return 1
    build/fuzz/dp/xdr/fuzz-xdr -runs=1000 "$xdr_corpus_dir" || fuzz_status=1
    local dns_corpus_dir="build/fuzz/corpus-dns-ci-$(date +%s)"
    python3 tests/pcap/gen/generate_dns.py --fuzz-corpus "$dns_corpus_dir" || return 1
    build/fuzz/dp/proto/dns/fuzz-dns -runs=1000 "$dns_corpus_dir" || fuzz_status=1
    local quic_corpus_dir="build/fuzz/corpus-quic-ci-$(date +%s)"
    python3 tests/pcap/gen/quic_fixture.py --fuzz-corpus "$quic_corpus_dir" || return 1
    build/fuzz/dp/proto/tls/fuzz-quic -runs=1000 "$quic_corpus_dir" || fuzz_status=1
    local http_corpus_dir="build/fuzz/corpus-http-ci-$(date +%s)"
    python3 dp/proto/http/fuzz_seed.py "$http_corpus_dir" || return 1
    ASAN_OPTIONS="${ASAN_OPTIONS:+$ASAN_OPTIONS:}verbosity=1:log_path=$ROOT/build/logs/asan-http-libfuzzer" \
        build/fuzz/dp/proto/http/fuzz-http -runs=1000 "$http_corpus_dir" || fuzz_status=1
    local http_uri_corpus_dir="build/fuzz/corpus-http-uri-ci-$(date +%s)"
    python3 dp/proto/http/fuzz_seed.py "$http_uri_corpus_dir" --uri || return 1
    ASAN_OPTIONS="${ASAN_OPTIONS:+$ASAN_OPTIONS:}verbosity=1:log_path=$ROOT/build/logs/asan-http-uri-libfuzzer" \
        build/fuzz/dp/proto/http/fuzz-http-uri -runs=1000 "$http_uri_corpus_dir" || fuzz_status=1
    local http2_corpus_dir="build/fuzz/corpus-http2-ci-$(date +%s)"
    python3 tests/pcap/gen/generate_http2.py --fuzz-corpus "$http2_corpus_dir" || return 1
    build/fuzz/dp/proto/http2/fuzz-http2 -runs=1000 "$http2_corpus_dir" || fuzz_status=1
    local rule_corpus_dir="build/fuzz/corpus-rule-ci-$(date +%s)"
    mkdir -p "$rule_corpus_dir" || return 1
    cp dp/detect/rule_seed_*.rules "$rule_corpus_dir/" || return 1
    build/fuzz/dp/detect/fuzz-rule -runs=1000 "$rule_corpus_dir" || fuzz_status=1
    local mpm_corpus_dir="build/fuzz/corpus-mpm-ci-$(date +%s)"
    mkdir -p "$mpm_corpus_dir" || return 1
    printf 'PMPM\x01\x00\x01\x00\x01\x00\x01\x00' > "$mpm_corpus_dir/hdr.bin"
    printf '\x05\x01alert tcp any any -> any any (content:"attack"; sid:1;)\n' > "$mpm_corpus_dir/rule.txt"
    build/fuzz/dp/detect/fuzz-mpm -runs=1000 "$mpm_corpus_dir" || fuzz_status=1
    local mail_corpus_dir="build/fuzz/corpus-mail-ci-$(date +%s)"
    python3 tests/pcap/gen/generate_mail.py --fuzz-corpus "$mail_corpus_dir" || return 1
    ASAN_OPTIONS="${ASAN_OPTIONS:+$ASAN_OPTIONS:}verbosity=1:log_path=$ROOT/build/logs/asan-mail-libfuzzer" \
        build/fuzz/dp/proto/smtp/fuzz-mail -runs=1000 "$mail_corpus_dir" || fuzz_status=1
    local ftp_corpus_dir="build/fuzz/corpus-ftp-ci-$(date +%s)"
    python3 tests/pcap/gen/generate_ftp.py --fuzz-corpus "$ftp_corpus_dir" || return 1
    build/fuzz/dp/proto/ftp/fuzz-ftp -runs=1000 "$ftp_corpus_dir" || fuzz_status=1
    local remote_corpus_dir="build/fuzz/corpus-remote-ci-$(date +%s)"
    python3 tests/pcap/gen/generate_remote.py --fuzz-corpus "$remote_corpus_dir" || return 1
    local proto
    for proto in ssh telnet rdp vnc; do
        "build/fuzz/dp/proto/remote/fuzz-$proto" -runs=1000 "$remote_corpus_dir/$proto" || fuzz_status=1
    done
    local db_corpus_dir="build/fuzz/corpus-db-ci-$(date +%s)"
    python3 tests/pcap/gen/generate_db.py --fuzz-corpus "$db_corpus_dir" || return 1
    for proto in mysql pgsql tds tns redis mongodb; do
        "build/fuzz/dp/proto/db/fuzz-$proto" -runs=1000 "$db_corpus_dir/$proto" || fuzz_status=1
    done
    local app_ndpi_corpus_dir="build/fuzz/corpus-app-ndpi-ci-$(date +%s)"
    python3 tests/pcap/gen/generate_app.py --fuzz-corpus "$app_ndpi_corpus_dir" || return 1
    build/fuzz/dp/app/fuzz-app-ndpi -runs=1000 "$app_ndpi_corpus_dir" || fuzz_status=1
    local app_sig_corpus_dir="build/fuzz/corpus-app-sig-ci-$(date +%s)"
    python3 tests/pcap/gen/generate_app.py --sig-fuzz-corpus "$app_sig_corpus_dir" || return 1
    build/fuzz/dp/app/fuzz-app-sig -runs=1000 "$app_sig_corpus_dir" || fuzz_status=1
    return "$fuzz_status"
}

# 以报告自身退出码判定：0 通过，77 表示本构建未编译 libhs 后端，记为跳过
mpm_compile_report_gate() {
    local name="MPM 3 万条规则编译耗时与内存报告（≤ 30 s、峰值 RSS ≤ 1024 MiB）"
    local rc=0
    printf '\n==== %s ====\n' "$name"
    build/native/dp/detect/mpm-compile-report --count 30000 --max-seconds 30 --max-rss-mb 1024 || rc=$?
    if [ "$rc" -eq 0 ]; then
        PASSED+=("$name")
        printf 'PASS: %s\n' "$name"
    elif [ "$rc" -eq 77 ]; then
        skip_gate "$name" "本构建未启用 libhs 后端，无法编译规则"
    else
        FAILED+=("$name")
        printf 'FAIL: %s\n' "$name"
    fi
}

optional_mpm_check() {
    if [ -x build/native/dp/probe-mpm-hello ]; then
        build/native/dp/probe-mpm-hello
    else
        skip_gate "libhs hello 链接" "libhs 未安装且 -Dmpm_lib=auto 允许纯骨架构建"
        return 2
    fi
}

printf '本地质量门禁开始：%s\n' "$(date -Is)"
printf '日志文件：%s\n' "$LOG_PATH"
run_gate "依赖与工具探测" check_tools

if [ "${#FAILED[@]}" -eq 0 ]; then
    run_gate "第三方依赖许可证清单" python3 tools/check_dependencies.py
    run_gate "XDR schema 生成与格式检查" schema_check
    run_gate "C 原生构建与 cmocka 单测" native_build_and_tests
    run_gate "GRUB hugepage quoted parameters" tests/scripts/test_hugepages_check.sh
    run_gate "T54 部署脚本与 systemd 校验" bash deploy/tests/check.sh
    run_gate "nDPI 6.0 动态链接" ndpi_link_check
    run_gate "yyjson/libyara 示例动态链接" dataplane_deps_link_check
    run_gate "Go 测试、构建与 golangci-lint" go_checks
    run_gate "T53 离线模型训练单测与覆盖率" bash offline/ml/check.sh
    run_gate "clang-format" format_check
    run_gate "clang-tidy" tidy_check
    run_gate "dp/include 头文件独立编译" header_check
    if [ "$(uname -m)" = "aarch64" ]; then
        skip_gate "aarch64 Meson configure" "原生 ARM 构建覆盖"
    elif command -v aarch64-linux-gnu-gcc >/dev/null 2>&1; then
        run_gate "aarch64 Meson configure" cross_configure_check
    elif [ "${PROBE_REQUIRE_CROSS:-0}" = "1" ]; then
        run_gate "aarch64 Meson configure" cross_configure_check
    else
        skip_gate "aarch64 Meson configure" \
            "缺少 aarch64-linux-gnu-gcc；安装方式: sudo apt-get update && sudo apt-get install -y gcc-aarch64-linux-gnu binutils-aarch64-linux-gnu；设置 PROBE_REQUIRE_CROSS=1 可将其设为必需项"
    fi
    run_gate "PCAP JSONL 回归" regression_check
    run_gate "话单完整性/out_seq" meson test -C build/native xdr-pcap-completeness --print-errorlogs
    run_gate "net_pcap 收包→计数→退出与三模式一致性（rtc/pipeline2/pipeline3）" netpcap_check
    run_gate "RTC 调度开销微基准（< 3%）" rtc_bench_check
    run_gate "pipeline 级间调度开销微基准（每跳 < 20 ns/包）" pipeline_bench_check
    run_gate "TCP 重组按序与乱序微基准" \
        build/native/dp/flow/bench-reasm tests/pcap/reasm/part1.pcap
    run_gate "DNS 解析微基准" build/native/dp/proto/dns/bench-dns
    run_gate "HTTP/2 解析微基准" build/native/dp/proto/http2/bench-http2
    run_gate "邮件协议解析微基准" build/native/dp/proto/smtp/bench-mail
    run_gate "FTP/TFTP 协议解析微基准" build/native/dp/proto/ftp/bench-ftp
    run_gate "SMB2/3 协议解析微基准" build/native/dp/proto/smb/bench-smb
    run_gate "远程访问协议解析微基准" \
        build/native/dp/proto/remote/bench-remote tests/pcap/protocols
    run_gate "单输出线程微基准（≥ 5 万条/秒）" \
        build/native/dp/output/bench-output tests/pcap/decode/part1.pcap
    run_gate "单输出线程话单文件写入微基准（≥ 10 万条/秒）" \
        build/native/dp/xdr/bench-xdr-file 100000
    run_gate "PCAP 策略存储热路径与写盘微基准（< 1000 ns/包）" \
        build/native/dp/pcap/bench-pcap-store
    run_gate "应用识别与已识别快速路径微基准" \
        build/native/dp/app/app-ndpi-pcap bench tests/pcap/protocols/http-1x/t30-port-8443.pcap
    run_gate "自研特征库与 RCU 热路径微基准" \
        build/native/dp/app/app-ndpi-pcap sig-bench tests/pcap/protocols/http-1x/t30-sig-custom.pcap
    run_gate "MPM 热路径块扫描微基准" build/native/dp/detect/bench-mpm
    mpm_compile_report_gate
    if [ -f tests/pcap/MANIFEST.yaml ]; then
        run_gate "PCAP 样本许可证与大小检查" python3 tools/check_licenses.py tests/pcap/MANIFEST.yaml
    else
        skip_gate "PCAP 样本许可证与大小检查" "T13 清单尚未合入"
    fi
    run_gate "ASan/UBSan 单测与 PCAP 回归" sanitizer_check
    run_gate "libFuzzer 冒烟（1000 次）" fuzzer_check
    if [ -x build/native/dp/probe-mpm-hello ]; then
        run_gate "可用的 MPM 后端链接" optional_mpm_check
    else
        optional_mpm_check
    fi
else
    skip_gate "构建与测试" "关键依赖探测失败；请先安装依赖，不能把关键依赖缺失当成通过"
fi

if [ "$(uname -m)" = "aarch64" ]; then
    printf 'ARM 原生门禁架构: %s\n' "$(uname -m)"
else
    skip_gate "ARM 原生运行" "当前架构为 $(uname -m)；在带 kunpeng 标签的 aarch64 runner 上原生运行本脚本"
fi
skip_gate "热路径性能基准" "性能基准尚未由 T71 实现"
skip_gate "Suricata 夜间对照" "本任务无检测引擎；该项属于夜间 CI 而非每次 PR 门禁"

printf '\n==== 本地 CI 汇总 ====\n'
printf '通过: %s\n' "${#PASSED[@]}"
for item in "${PASSED[@]}"; do printf '  PASS %s\n' "$item"; done
printf '跳过: %s\n' "${#SKIPPED[@]}"
for item in "${SKIPPED[@]}"; do printf '  SKIP %s\n' "$item"; done
printf '失败: %s\n' "${#FAILED[@]}"
for item in "${FAILED[@]}"; do printf '  FAIL %s\n' "$item"; done
printf '日志文件：%s\n' "$LOG_PATH"

[ "${#FAILED[@]}" -eq 0 ]
