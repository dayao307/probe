#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
source "$ROOT/tools/download_deps.sh"

curl() {
    local expected_header="$EXPECT_HEADER"
    local actual_header
    local -a expected=(--disable --fail --location --output archive)
    if [ -n "$EXPECT_CA" ]; then
        expected+=(--cacert "$EXPECT_CA")
    fi
    if [ -n "$expected_header" ]; then
        expected+=(--max-redirs 0 --header @-)
        IFS= read -r actual_header
        [ "$actual_header" = "$expected_header" ] || return 1
    fi
    expected+=(-- "$EXPECT_URL")
    [ "$#" -eq "${#expected[@]}" ] || return 1
    local i
    for i in "${expected[@]}"; do
        [ "$1" = "$i" ] || return 1
        shift
    done
}

unset PROBE_DEPS_TOKEN PROBE_DEPS_TOKEN_HEADER PROBE_CA_FILE
CI_SERVER_URL=https://gitlab.example
CI_SERVER_TLS_CA_FILE="runner ca.pem"
CI_JOB_TOKEN=ci-test-token
EXPECT_URL="$CI_SERVER_URL/packages/dep"
EXPECT_CA="$CI_SERVER_TLS_CA_FILE"
EXPECT_HEADER="JOB-TOKEN: $CI_JOB_TOKEN"
download_deps_mirror "$EXPECT_URL" archive

PROBE_CA_FILE=custom-ca.pem
PROBE_DEPS_TOKEN=private-test-token
EXPECT_CA="$PROBE_CA_FILE"
EXPECT_HEADER="PRIVATE-TOKEN: $PROBE_DEPS_TOKEN"
download_deps_mirror "$EXPECT_URL" archive

PROBE_DEPS_TOKEN_HEADER=JOB-TOKEN
EXPECT_HEADER="JOB-TOKEN: $PROBE_DEPS_TOKEN"
download_deps_mirror "$EXPECT_URL" archive

EXPECT_URL=http://gitlab.example/packages/dep
if download_deps_mirror "$EXPECT_URL" archive; then
    printf '不应通过 HTTP 传输令牌。\n' >&2
    exit 1
fi

unset PROBE_CA_FILE PROBE_DEPS_TOKEN CI_SERVER_TLS_CA_FILE
EXPECT_URL=https://gitlab.example.other/packages/dep
EXPECT_CA=""
EXPECT_HEADER=""
download_deps_mirror "$EXPECT_URL" archive

printf '依赖镜像认证和 CA 测试通过\n'
