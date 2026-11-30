#!/usr/bin/env bash

download_deps_mirror() {
    local url="$1"
    local destination="$2"
    local ca_file="${PROBE_CA_FILE:-${CI_SERVER_TLS_CA_FILE:-}}"
    local token="${PROBE_DEPS_TOKEN:-}"
    local token_header="${PROBE_DEPS_TOKEN_HEADER:-PRIVATE-TOKEN}"
    local ci_server_url="${CI_SERVER_URL:-}"
    local -a curl_args=(--disable --fail --location --output "$destination")

    if [ -z "$token" ] && [ -n "$ci_server_url" ] && [[ "$url" == "${ci_server_url%/}/"* ]]; then
        token="${CI_JOB_TOKEN:-}"
        token_header="JOB-TOKEN"
    fi
    if [ -n "$ca_file" ]; then
        curl_args+=(--cacert "$ca_file")
    fi
    if [ -z "$token" ]; then
        curl "${curl_args[@]}" -- "$url"
        return
    fi
    if [[ "$url" != https://* || "$token" == *[$'\r\n']* ]]; then
        printf '依赖镜像认证要求 HTTPS，且令牌不得含换行。\n' >&2
        return 1
    fi
    case "$token_header" in
        JOB-TOKEN|PRIVATE-TOKEN) ;;
        *)
            printf 'PROBE_DEPS_TOKEN_HEADER 仅支持 JOB-TOKEN 或 PRIVATE-TOKEN。\n' >&2
            return 1
            ;;
    esac
    printf '%s: %s\n' "$token_header" "$token" |
        curl "${curl_args[@]}" --max-redirs 0 --header @- -- "$url"
}
