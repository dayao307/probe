#!/usr/bin/env bash
set +x
set -euo pipefail

mkdir -p build/logs
shopt -s nullglob
arm_log=
for arm_log in build/logs/ci-local-*.log; do :; done

counts() {
    if [ -f "$1" ]; then
        awk '
            /(^|[[:space:]])通过: [0-9]+[[:space:]]*$/ { pass=$NF }
            /(^|[[:space:]])跳过: [0-9]+[[:space:]]*$/ { skip=$NF }
            /(^|[[:space:]])失败: [0-9]+[[:space:]]*$/ { fail=$NF }
            END {
                if (pass != "" && skip != "" && fail != "")
                    printf "%d | %d | %d", pass, skip, fail
                else
                    printf "— | — | —"
            }
        ' "$1"
    else
        printf '— | — | —'
    fi
}

summary=build/logs/ci-summary.md
{
    printf '## 探针 CI 汇总\n\n'
    printf '| 平台 | 通过 | 跳过 | 失败 |\n| --- | ---: | ---: | ---: |\n'
    printf '| x86_64 | %s |\n' "$(counts build/logs/github-x86.log)"
    printf '| 鲲鹏 ARM64 | %s |\n' "$(counts "$arm_log")"
    printf '\n“—”表示未获得完整门禁汇总，请查看对应 job 的日志。\n'
    if [ -s build/logs/github-x86.url ]; then
        printf '\nGitHub x86 run: %s\n' "$(<build/logs/github-x86.url)"
    fi
} | tee "$summary"

if [ "${CI_PIPELINE_SOURCE:-}" != merge_request_event ]; then
    exit 0
fi
if [ -z "${GITLAB_NOTE_TOKEN:-}" ]; then
    printf '未设置 GITLAB_NOTE_TOKEN，跳过 MR 评论。\n'
    exit 0
fi
if [[ ! "${CI_MERGE_REQUEST_PROJECT_ID:-}" =~ ^[0-9]+$ || ! "${CI_MERGE_REQUEST_IID:-}" =~ ^[0-9]+$ ||
      "$GITLAB_NOTE_TOKEN" == *[[:space:]]* ]]; then
    printf '无效的 MR 项目 ID、IID 或 GitLab 令牌。\n' >&2
    exit 1
fi

ca="${PROBE_CA_FILE:-${CI_SERVER_TLS_CA_FILE:-}}"
ca_args=()
if [ -n "$ca" ]; then
    ca_args=(--cacert "$ca")
fi
printf 'PRIVATE-TOKEN: %s\n' "$GITLAB_NOTE_TOKEN" |
    curl --disable --silent --show-error --fail --max-time 60 "${ca_args[@]}" \
    --header @- --data-urlencode "body@$summary" --output /dev/null \
    "https://192.168.1.70/api/v4/projects/$CI_MERGE_REQUEST_PROJECT_ID/merge_requests/$CI_MERGE_REQUEST_IID/notes"
printf '已发布 MR 汇总评论。\n'
