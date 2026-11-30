# GitLab 迁移记录

- 目标：以 `devin_zengbiao` 管理私有项目 [devin_zengbiao/probe](https://192.168.1.70/devin_zengbiao/probe)。GitLab 为主仓库和 CI，默认分支仍为 `main`。
- 原始基线：GitHub `dayao307/probe`，`main` 提交 `e513d66`；依赖来源为 GitHub Release `deps-2026.11`。
- 依赖新地址：`https://192.168.1.70/api/v4/projects/devin_zengbiao%2Fprobe/packages/generic/probe-deps/2026.11`。

## 改动明细

行号以本次迁移版本为准。

| 文件:行 | 迁移前 | 迁移后 |
|---|---|---|
| `.gitlab-ci.yml:1–6` | 没有显式流水线触发规则 | MR、默认分支 push、手动（Run pipeline）、标签均可触发；普通分支 push 不单独运行 |
| `.gitlab-ci.yml:8–39`、`tools/ci_github_x86.sh` | 内网无 x86 Runner，x86 job 曾暂设为手动且不阻塞 | 70 上的 `x86_64` job 自动转发给 GitHub Actions；实际 x86 在 Ubuntu 22.04 上以 `PROBE_REQUIRE_CROSS=1` 运行。远端运行失败或超时会使 GitLab x86 job 失败 |
| `.gitlab-ci.yml:41–77` | 鲲鹏有标签，无作业条件，与 x86 同样执行环境安装 | 保留 `kunpeng` 标签；仅当 `KUNPENG_RUNNER=true` 执行，排除 fork MR。鲲鹏只做环境预检，写入 `build/logs/precheck.log`，失败即停止 |
| `.gitlab-ci.yml:79–95`、`tools/ci_summary.sh` | 没有两端汇总 | 收集两个 job 的日志，生成 `build/logs/ci-summary.md`，配置令牌时自动评论 MR |
| `.github/workflows/ci.yml:25–29` | 手动触发可能同时运行 GitHub 鲲鹏 job | `gitlab-ci/*` 上的 `workflow_dispatch` 只跑 GitHub x86，其余事件的鲲鹏规则不变 |
| `tools/bootstrap_deps.sh:4,107–122` | 通用镜像只执行不带认证和 CA 参数的 curl | 通用镜像调用 `download_deps_mirror`；本地缓存与旧 GitHub Release 分支不变；下载后的固定 SHA-256 校验不变（`:126–148`） |
| `tools/download_deps.sh:3–36` | 无认证下载工具 | 同实例默认发 `JOB-TOKEN`；显式令牌默认发 `PRIVATE-TOKEN`；可配置 CA。带令牌的下载要求 HTTPS 且不跟随跳转 |
| `tools/ci_local.sh:432`、`tests/scripts/test_download_deps.sh:1–59` | 无镜像认证测试 | 在现有本地门禁中核对实际传给 curl 的认证头、CA、跳转控制和 URL 范围，不访问内网 |
| `README.md:3–9,70–122` | 无内网 clone 指引；从私有 GitHub Release 用 `gh` 安装 | 使用内网 clone 和 GitLab 包库下载并校验依赖；Linux 安装路径不变 |
| `docs/PROGRESS.md:66` | 无迁移条目 | 增加迁移记录和内网验收待办 |

### 保留的连接点

- GitLab 是主流水线，`.github/workflows/ci.yml` 是 x86 执行端。保留 GitHub 私有仓库与 Actions；使用转发期间不要禁用 Actions。
- `tools/bootstrap_deps.sh:9–12,115–119` 的公共 GitHub/codeload 下载基址和旧 GitHub Release 兼容路径保留。现有缓存优先；未配置镜像才直接访问公共上游；已配置镜像时失败不静默回退。apt/dnf、PyPI、Go 校验服务和容器镜像仍需网络或各自的内网镜像。
- `ctl/go.mod:1`、`ctl/xdrup/cmd/probe-xdr-up/main.go:12` 的 Go 模块路径是模块身份；模块内构建不需要从旧仓库下载自身。改变远程地址不要求修改模块身份。
- `docs/PROGRESS.md` 的历史 PR 链接、`docs/AI开发提示词.md` 的历史记录、`DEPENDENCIES.yaml` 的上游溯源 URL，以及 `tests/pcap/MANIFEST.yaml` / `tests/pcap/gen/generate_samples.py:16` 的样本来源均不改写。它们是原始凭据，不是现行的 clone 或下载入口。

## 70 实际部署记录

- 仓库只推送了 heads 和 tags，未使用 `git push --mirror`；迁移 MR 为 [!1](https://192.168.1.70/devin_zengbiao/probe/-/merge_requests/1)。
- [MR 流水线 9](https://192.168.1.70/devin_zengbiao/probe/-/pipelines/9) 只生成了 `x86_64` job。根因是鲲鹏的 fork 排除规则引用了 GitLab 未定义的目标项目 ID 变量，导致同项目 MR 的来源项目 ID 与空值比较时也触发 `when: never`。改用 `CI_MERGE_REQUEST_PROJECT_ID` 与 `CI_MERGE_REQUEST_SOURCE_PROJECT_ID` 比较：同项目 MR 在开关启用时允许跑鲲鹏，fork MR 仍排除。
- 鲲鹏 Runner 为 `kunpeng-70-shell`（openEuler 24.03，aarch64），executor 为 `shell`，以 `gitlab-runner` 用户运行；标签为 `kunpeng`、`aarch64`、`openeuler`，不接收 untagged 作业。CA 文件为 `/etc/gitlab-runner/certs/192.168.1.70.crt`。
- GitLab Runner **19.6.1** 通过清华镜像安装；仓库配置在 `/etc/yum.repos.d/gitlab-runner-tuna.repo`，`enabled=0`，RPM 依赖的 helper-images 随 dnf 安装。
- Runner 环境：`XDRUP_SKIP_DOCKER=1`，`GOPROXY` 使用 `goproxy.cn`，`PKG_CONFIG_PATH=/usr/local/lib64/pkgconfig:/opt/probe-deps/lib64/pkgconfig:/opt/probe-deps/lib/pkgconfig:/opt/probe-deps/vectorscan/lib64/pkgconfig`。第四个目录存放 Vectorscan 的 `libhs.pc`。
- Go 预装在 `/usr/local/go`，golangci-lint **1.64.8** 已安装到 `/usr/local/bin`，Meson 为 **1.3.1**。项目变量 `KUNPENG_RUNNER=true`。鲲鹏 CI 复用这些预装依赖，不运行 `setup_env.sh`。
- 包库 `probe-deps/2026.11` 已上传 **13 个文件和 `SHA256SUMS`**。目前明确待补传 `golangci-lint-1.64.8-linux-amd64.tar.gz` 和 `probe-deps-x86_64-ubuntu22.04.tar.gz`；x86 Runner 尚未配置。
- 现有 x86_64 Ubuntu 22.04 VM 直连 `https://192.168.1.70/` 超时。曾临时使用手动 x86 job 和 VM 本地门禁（29 通过、5 跳过、0 失败；日志 `build/logs/ci-local-20261130-103104.log`）。**该临时方案已由自动 GitHub x86 转发替代**；不必等待内网 x86 Runner 注册。

## 自动转发 x86 与汇总

1. 在私有 GitHub 仓库 `dayao307/probe` 启用 Actions，默认分支的 `.github/workflows/ci.yml` 须保留 `workflow_dispatch`。70 的 Runner 需能访问 `github.com`、`api.github.com` 和 GitHub 日志下载的 HTTPS 重定向域名。
2. GitLab CI/CD 变量 `GITHUB_CI_TOKEN` 设置为 **Masked/Hidden**，限定到该 GitHub 仓库。细粒度令牌需 Contents 写入（含推送/删除临时分支）、Workflows 写入（允许同步修改 workflow 文件的提交）及 Actions 写入（触发和读取 run/job 日志）。令牌不放入 URL、Git 配置文件或日志；不要为有令牌的 job 开启调试跟踪。仅为可信提交者开放此项目的直接分支与流水线执行权限；fork MR 不运行转发、汇总或鲲鹏。
3. x86 job 自动把当前 `CI_COMMIT_SHA` 推到 `gitlab-ci/$CI_PIPELINE_ID`，通过 REST API 触发 x86 再按 SHA、分支和事件轮询。默认等待 90 分钟（`GITHUB_CI_TIMEOUT_SECONDS`），轮询间隔默认 15 秒（`GITHUB_CI_POLL_SECONDS`）；GitLab x86 job 默认 100 分钟，项目和 Runner 的超时限制需允许这个时长。保存 `build/logs/github-x86.log` 和 run URL；完成、失败、超时或可捕获的中断时尝试删除临时分支。强制杀进程或断网导致无法删除时，由维护者核对并清理该流水线对应的分支。临时分支删除不等同于删除 GitHub Actions 的运行记录或已推送对象。
4. 汇总在两个 job 完成后生成并打印 `build/logs/ci-summary.md`，失败时也尝试汇总，缺失结果标记为“—”。MR 流水线可配置可选的 **Masked/Hidden** `GITLAB_NOTE_TOKEN`（项目访问令牌或其他获授权的 API 令牌，须有发评论权限），使用 GitLab Notes API 和 `CI_SERVER_TLS_CA_FILE`（或 File 类型的 `PROBE_CA_FILE`）校验 TLS；未配置令牌只跳过评论，不影响汇总。

## 迁库与 Runner 配置

1. 在能访问 `192.168.1.70` 的机器上操作。由 `devin_zengbiao` 创建私有空项目 `probe`，启用 Package Registry。将签发 GitLab HTTPS 证书的 CA PEM 配置到迁移机和 Runner；若直接用 IP，证书 SAN 必须包含 `192.168.1.70`。禁止通过关闭证书校验解决连通问题。
2. 用完整源仓库同步，仅推 `refs/heads/*` 和 `refs/tags/*`，另推迁移分支供 MR 评审。不要用 `git push --mirror` 带入 GitHub 的 `refs/pull/*`。在切换完成前不修改旧仓库；验收后各工作副本用 `git remote set-url origin https://192.168.1.70/devin_zengbiao/probe.git` 切换。普通 Git push 不迁移 PR 元数据；保留旧仓库归档，或在 GitLab 重建未关闭的 #19。
3. 在项目 **Settings → CI/CD → Runners** 分别建专用 Ubuntu 22.04 x86_64 和鲲鹏 openEuler aarch64 Runner，配置对应的 `x86_64`、`kunpeng` 标签并关闭 untagged。每台主机预装系统包及测试依赖，按 GitLab 给出的命令注册（在可信的专用主机上用 shell executor）：

   ```sh
   gitlab-runner register --url https://192.168.1.70 \
     --tls-ca-file /etc/gitlab-runner/certs/192.168.1.70.crt --executor shell
   ```

   在交互提示中填各自项目 Runner 的认证令牌，不入库。x86 Runner 需安装 `aarch64-linux-gnu-gcc`；基准测试需低争用 CPU，可用 `PROBE_BENCH_LCORE` 为 RTC/pipeline 指定可用逻辑核。Shell Runner 可直接访问宿主，尤其有 Docker 或 sudo 权限时，不能在父项目手动运行不可信 fork 的流水线。
4. **Settings → CI/CD → Variables**：鲲鹏就绪后设 `KUNPENG_RUNNER=true`，需覆盖同项目非保护分支 MR 时，此开关不能仅限保护分支。Runner 提供 `CI_SERVER_TLS_CA_FILE` 时下载会使用它；若需覆盖，配置 `PROBE_CA_FILE` 为 **File** 类型，值为可信 PEM。包库与 `CI_SERVER_URL` 使用同一个 origin 时自动使用 `CI_JOB_TOKEN`，无需存 PAT。若管理员确需指定令牌，用 masked/hidden `PROBE_DEPS_TOKEN`，默认头为 `PRIVATE-TOKEN`，也可用 `PROBE_DEPS_TOKEN_HEADER=JOB-TOKEN`；不要开启有令牌 job 的 `CI_DEBUG_TRACE`。
5. 首次验收：确认 GitLab CI Lint、鲲鹏环境预检日志和门禁结果、GitHub x86 run URL、临时分支清理与汇总制品。分别触发同项目 MR、默认分支 push、手动、标签；验证 fork MR 不运行持有令牌的 job 或鲲鹏。检查 `失败: 0` 和预期跳过项，再将通过流水线设为 `main` 合并条件。

## 上传依赖包

在能访问 GitLab 的机器使用已下载的 17 个 Release 资产（`SHA256SUMS` 加 16 个文件）。上传前检查项目包库权限和实例单文件限制，最大的鲲鹏归档约 619 MiB。用 `devin_zengbiao` 的授权令牌（具有 GitLab API 写包权限），在 Bash 中从资产目录执行；`PROBE_CA_FILE` 为本机可信的 CA 文件：

```bash
(
  set -euo pipefail
  sha256sum --strict -c SHA256SUMS
  base='https://192.168.1.70/api/v4/projects/devin_zengbiao%2Fprobe/packages/generic/probe-deps/2026.11'
  read -rsp '具有包写入权限的 GitLab 令牌: ' token; printf '\n'
  upload() {
    printf 'PRIVATE-TOKEN: %s\n' "$token" |
      curl --disable --fail --cacert "$PROBE_CA_FILE" --header @- \
        --upload-file "$1" -- "$base/$1"
  }
  while read -r checksum filename; do
    upload "$filename"
  done < SHA256SUMS
  upload SHA256SUMS
)
```

上传后按 [README](../README.md#从内网-gitlab-下载依赖) 从另一目录下载并验证。认证下载不跟随 HTTP 重定向，以免泄露令牌；包库须直接返回文件，或先由管理员将校验过的归档置于 Runner 可读的 `PROBE_SRC_CACHE`。

## 回滚

若需只回滚自动转发，revert 本次 CI 转发提交，恢复内网鲲鹏加手动 x86 的方案；撤销转发及评论的令牌，并检查是否遗留 `gitlab-ci/*` 临时分支。

1. 如果只影响鲲鹏，先取消 `KUNPENG_RUNNER`；如果只影响镜像，先使用校验过的本地缓存，或确认允许出网后将项目 `PROBE_DEPS_MIRROR` 覆盖为空恢复上游默认。
2. 如需完整撤销，在 GitLab 对迁移提交执行 `git revert` 后按 MR 流程合并，不改写历史。必要时暂时暂停 GitLab Runner、撤销项目迁移变量和令牌，恢复旧仓库 remote 和 GitHub Actions；若 GitLab 已有新提交，先同步这些提交再切回。
3. 保留 GitLab 上的包、日志与 Git 历史供排查，不因回滚直接删除数据。
