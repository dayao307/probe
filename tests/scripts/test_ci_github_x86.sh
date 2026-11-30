#!/usr/bin/env bash
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
temp="$(mktemp -d)"
trap 'rm -rf "$temp"' EXIT
cd "$temp"

export CI_COMMIT_SHA=0123456789012345678901234567890123456789 CI_PIPELINE_ID=123
export GITHUB_CI_TOKEN=mock-github-secret GITLAB_NOTE_TOKEN=mock-gitlab-secret
export GITHUB_CI_TIMEOUT_SECONDS=1 GITHUB_CI_POLL_SECONDS=1
export CI_MERGE_REQUEST_PROJECT_ID=23 CI_MERGE_REQUEST_IID=4 CI_SERVER_TLS_CA_FILE="$temp/trusted ca.pem"
export fake_basic
fake_basic="$(printf 'x-access-token:%s' "$GITHUB_CI_TOKEN" | base64 -w0)"

git() {
    local refspec="${@: -1}"
    [[ "$*" != *"$GITHUB_CI_TOKEN"* && "$*" != *"$fake_basic"* ]] || return 91
    [[ "$GIT_CONFIG_KEY_0" == http.https://github.com/.extraheader &&
       "$GIT_CONFIG_VALUE_0" == "Authorization: Basic $fake_basic" ]] || return 92
    printf '%s\n' "$refspec" >> git-calls
}

curl() {
    local header url="${@: -1}"
    [[ "$*" != *"$GITHUB_CI_TOKEN"* && "$*" != *"$GITLAB_NOTE_TOKEN"* &&
       " $* " == *' --header @- '* ]] || return 93
    IFS= read -r header
    if [[ "$url" == https://192.168.1.70/* ]]; then
        [[ "$header" == "PRIVATE-TOKEN: $GITLAB_NOTE_TOKEN" &&
           " $* " == *" --cacert $CI_SERVER_TLS_CA_FILE "* &&
           " $* " == *' --data-urlencode body@build/logs/ci-summary.md '* &&
           "$url" == 'https://192.168.1.70/api/v4/projects/23/merge_requests/4/notes' ]] || return 94
        printf 'posted\n' > note-call
        return
    fi
    [[ "$header" == "Authorization: Bearer $GITHUB_CI_TOKEN" ]] || return 95
    case "$url" in
        */actions/workflows/ci.yml/runs)
            [[ " $* " == *' event=workflow_dispatch '* && " $* " == *" head_sha=$CI_COMMIT_SHA "* &&
               " $* " == *' branch=gitlab-ci/123 '* ]] || return 96
            if [ -f dispatched ]; then
                printf '{"workflow_runs":[{"id":200}]}\n'
            else
                printf '{"workflow_runs":[{"id":199}]}\n'
            fi
            ;;
        */actions/workflows/ci.yml/dispatches)
            [[ " $* " == *' --request POST '* && " $* " == *' {"ref":"gitlab-ci/123"} '* ]] || return 97
            touch dispatched
            ;;
        */actions/runs/200)
            if [ "$MODE" = timeout ]; then
                printf '{"status":"in_progress","conclusion":null}\n'
            else
                printf '{"status":"completed","conclusion":"%s"}\n' "$MODE"
            fi
            ;;
        */actions/runs/200/jobs\?per_page=100)
            printf '{"jobs":[{"name":"x86_64","id":300}]}\n'
            ;;
        */actions/jobs/300/logs)
            [[ " $* " == *' --location --output build/logs/github-x86.log '* ]] || return 98
            printf '2026-11-30T00:00:00Z 通过: 29\r\n2026-11-30T00:00:01Z 跳过: 5\r\n2026-11-30T00:00:02Z 失败: 0\r\n' > build/logs/github-x86.log
            ;;
        *) return 99 ;;
    esac
}
export -f git curl

for mode in success failure timeout; do
    mkdir "$mode"
    (
        cd "$mode"
        status=0
        MODE="$mode" bash -x "$root/tools/ci_github_x86.sh" > bridge.log 2>&1 || status=$?
        case "$mode" in
            success) [ "$status" -eq 0 ] ;;
            failure|timeout) [ "$status" -eq 1 ] ;;
        esac
        if grep -q -F -e "$GITHUB_CI_TOKEN" -e "$fake_basic" bridge.log; then
            printf 'GitHub 令牌泄露到日志。\n' >&2
            exit 1
        fi
        [ "$(<git-calls)" = "$CI_COMMIT_SHA:refs/heads/gitlab-ci/123"$'\n'":refs/heads/gitlab-ci/123" ]
        [ "$(<build/logs/github-x86.url)" = https://github.com/dayao307/probe/actions/runs/200 ]
        if [ "$mode" = timeout ]; then
            grep -q '超时' bridge.log
        else
            [ -s build/logs/github-x86.log ]
        fi
        printf 'GitHub %s: exit %s, 临时分支已删除\n' "$mode" "$status"
    )
done

cd success
printf '通过: 30\n跳过: 4\n失败: 1\n' > build/logs/ci-local-20261130-120000.log
CI_PIPELINE_SOURCE=merge_request_event bash -x "$root/tools/ci_summary.sh" > summary.log 2>&1
grep -q -F '| x86_64 | 29 | 5 | 0 |' build/logs/ci-summary.md
grep -q -F '| 鲲鹏 ARM64 | 30 | 4 | 1 |' build/logs/ci-summary.md
[ "$(<note-call)" = posted ]
if grep -q -F "$GITLAB_NOTE_TOKEN" summary.log; then
    printf 'GitLab 令牌泄露到日志。\n' >&2
    exit 1
fi
rm note-call build/logs/ci-local-20261130-120000.log
GITLAB_NOTE_TOKEN= CI_PIPELINE_SOURCE=merge_request_event bash "$root/tools/ci_summary.sh" > summary.log
[ ! -e note-call ]
grep -q -F '| 鲲鹏 ARM64 | — | — | — |' build/logs/ci-summary.md
printf '汇总：通过、跳过、失败、可信 CA 发评及无令牌跳过发评已校验\n'
