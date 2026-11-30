#!/usr/bin/env bash
set +x
set -euo pipefail

: "${GITHUB_CI_TOKEN:?缺少 GITHUB_CI_TOKEN，请设置 GitLab 掩码 CI/CD 变量。}"
: "${CI_COMMIT_SHA:?缺少 GitLab CI_COMMIT_SHA}"
: "${CI_PIPELINE_ID:?缺少 GitLab CI_PIPELINE_ID}"

repo=dayao307/probe
remote="https://github.com/$repo.git"
api="https://api.github.com/repos/$repo"
workflow="$api/actions/workflows/ci.yml"
branch="gitlab-ci/$CI_PIPELINE_ID"
ref="refs/heads/$branch"
timeout="${GITHUB_CI_TIMEOUT_SECONDS:-5400}"
interval="${GITHUB_CI_POLL_SECONDS:-15}"
if [[ ! "$CI_COMMIT_SHA" =~ ^[0-9a-f]{40}$ || ! "$CI_PIPELINE_ID" =~ ^[0-9]+$ ||
      ! "$timeout" =~ ^[1-9][0-9]*$ || ! "$interval" =~ ^[1-9][0-9]*$ ||
      "$GITHUB_CI_TOKEN" == *[[:space:]]* ]]; then
    printf '无效的提交 SHA、流水线 ID、轮询配置或 GitHub 令牌。\n' >&2
    exit 1
fi

mkdir -p build/logs
auth="$(printf 'x-access-token:%s' "$GITHUB_CI_TOKEN" | base64 -w0)"
unset GIT_TRACE GIT_TRACE_PACKET GIT_TRACE_CURL GIT_CURL_VERBOSE

push_ref() {
    GIT_TERMINAL_PROMPT=0 GIT_CONFIG_COUNT=1 \
        GIT_CONFIG_KEY_0=http.https://github.com/.extraheader \
        GIT_CONFIG_VALUE_0="Authorization: Basic $auth" \
        git -c credential.helper= -c http.lowSpeedTime=30 -c http.lowSpeedLimit=1 \
        push "$remote" "$1"
}

github_api() {
    printf 'Authorization: Bearer %s\n' "$GITHUB_CI_TOKEN" |
        curl --disable --silent --show-error --fail --connect-timeout 15 --max-time 120 \
        --proto '=https' --proto-redir '=https' --header @- \
        --header 'Accept: application/vnd.github+json' "$@"
}

prune() {
    local status=$?
    trap - EXIT
    if ! push_ref ":$ref"; then
        printf '未能删除 GitHub 临时分支 %s，请检查后清理。\n' "$branch" >&2
        if [ "$status" -eq 0 ]; then
            status=1
        fi
    fi
    exit "$status"
}

latest_run() {
    github_api --get --data-urlencode "branch=$branch" \
        --data-urlencode "head_sha=$CI_COMMIT_SHA" --data-urlencode 'event=workflow_dispatch' \
        --data-urlencode 'per_page=1' "$workflow/runs" |
        python3 -c 'import json,sys; runs=json.load(sys.stdin)["workflow_runs"]; print(runs[0]["id"] if runs else "")'
}

poll_wait() {
    local remaining=$((deadline - SECONDS))
    if [ "$remaining" -le 0 ]; then
        printf '等待 GitHub x86 门禁超时（%s 秒）。\n' "$timeout" >&2
        exit 1
    fi
    sleep "$((remaining < interval ? remaining : interval))"
}

trap prune EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM
push_ref "$CI_COMMIT_SHA:$ref"
previous_run="$(latest_run)"
github_api --request POST --header 'Content-Type: application/json' \
    --data "{\"ref\":\"$branch\"}" --output /dev/null "$workflow/dispatches"

deadline=$((SECONDS + timeout))
while :; do
    run_id="$(latest_run)"
    if [[ "$run_id" =~ ^[0-9]+$ && "$run_id" != "$previous_run" ]]; then
        break
    fi
    poll_wait
done

run_url="https://github.com/$repo/actions/runs/$run_id"
printf '%s\n' "$run_url" > build/logs/github-x86.url
printf 'GitHub x86 run: %s\n' "$run_url"

while :; do
    result="$(github_api "$api/actions/runs/$run_id" |
        python3 -c 'import json,sys; run=json.load(sys.stdin); print(run.get("conclusion") or "unknown" if run["status"]=="completed" else "pending")')"
    if [ "$result" != pending ]; then
        break
    fi
    poll_wait
done

printf 'GitHub x86 conclusion: %s\n' "$result"
job_id="$(github_api "$api/actions/runs/$run_id/jobs?per_page=100" |
    python3 -c 'import json,sys; print(next((j["id"] for j in json.load(sys.stdin)["jobs"] if j["name"]=="x86_64"), ""))')"
if [[ ! "$job_id" =~ ^[0-9]+$ ]]; then
    printf 'GitHub run 没有 x86_64 job 日志。\n' >&2
    exit 1
fi
github_api --location --output build/logs/github-x86.log "$api/actions/jobs/$job_id/logs"
[ "$result" = success ]
