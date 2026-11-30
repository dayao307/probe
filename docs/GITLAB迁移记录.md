# GitLab 迁移记录

- 目标：以 `devin_zengbiao` 管理私有项目 [devin_zengbiao/probe](https://192.168.1.70/devin_zengbiao/probe)。GitLab 为主仓库和 CI，默认分支仍为 `main`。
- 原始基线：GitHub `dayao307/probe`，`main` 提交 `e513d66`；依赖来源为 GitHub Release `deps-2026.11`。
- 依赖新地址：`https://192.168.1.70/api/v4/projects/devin_zengbiao%2Fprobe/packages/generic/probe-deps/2026.11`。

## 改动明细

行号以本次迁移版本为准。

| 文件:行 | 迁移前 | 迁移后 |
|---|---|---|
| `.gitlab-ci.yml:1–6` | 没有显式流水线触发规则 | MR、默认分支 push、手动（Run pipeline）、标签均可触发；普通分支 push 不单独运行 |
| `.gitlab-ci.yml:11–36` | 无日志制品、Go 代理、内网依赖地址和交叉检查强制开关 | 总是尝试上传 `build/logs/`（含依赖安装失败日志），使用 `https://goproxy.cn,direct` 与 GitLab 包库；x86_64 设置 `PROBE_REQUIRE_CROSS=1`，暂改为手动且不阻塞流水线 |
| `.gitlab-ci.yml:38–74` | 鲲鹏有标签，无作业条件，与 x86 同样执行环境安装 | 保留 `kunpeng` 标签；仅当 `KUNPENG_RUNNER=true` 执行，排除 fork MR。鲲鹏改为只预检 Go 1.22.x、golangci-lint 1.64.8 和六项 pkg-config 依赖，写入 `build/logs/precheck.log`，失败即停止；x86 手动运行时仍按原流程安装依赖 |
| `tools/bootstrap_deps.sh:4,107–122` | 通用镜像只执行不带认证和 CA 参数的 curl | 通用镜像调用 `download_deps_mirror`；本地缓存与旧 GitHub Release 分支不变；下载后的固定 SHA-256 校验不变（`:126–148`） |
| `tools/download_deps.sh:3–36` | 无认证下载工具 | 同实例默认发 `JOB-TOKEN`；显式令牌默认发 `PRIVATE-TOKEN`；可配置 CA。带令牌的下载要求 HTTPS 且不跟随跳转 |
| `tools/ci_local.sh:432`、`tests/scripts/test_download_deps.sh:1–59` | 无镜像认证测试 | 在现有本地门禁中核对实际传给 curl 的认证头、CA、跳转控制和 URL 范围，不访问内网 |
| `README.md:3–9,70–122` | 无内网 clone 指引；从私有 GitHub Release 用 `gh` 安装 | 使用内网 clone 和 GitLab 包库下载并校验依赖；Linux 安装路径不变 |
| `docs/PROGRESS.md:66` | 无迁移条目 | 增加迁移记录和内网验收待办 |

### 保留的连接点

- `.github/workflows/ci.yml` 保留以便回滚；迁移后以 GitLab CI 为准，可在旧仓库设置中禁用 Actions，不需要删除 workflow。
- `tools/bootstrap_deps.sh:9–12,115–119` 的公共 GitHub/codeload 下载基址和旧 GitHub Release 兼容路径保留。现有缓存优先；未配置镜像才直接访问公共上游；已配置镜像时失败不静默回退。apt/dnf、PyPI、Go 校验服务和容器镜像仍需网络或各自的内网镜像。
- `ctl/go.mod:1`、`ctl/xdrup/cmd/probe-xdr-up/main.go:12` 的 Go 模块路径是模块身份；模块内构建不需要从旧仓库下载自身。改变远程地址不要求修改模块身份。
- `docs/PROGRESS.md` 的历史 PR 链接、`docs/AI开发提示词.md` 的历史记录、`DEPENDENCIES.yaml` 的上游溯源 URL，以及 `tests/pcap/MANIFEST.yaml` / `tests/pcap/gen/generate_samples.py:16` 的样本来源均不改写。它们是原始凭据，不是现行的 clone 或下载入口。

## 70 实际部署记录

- 仓库只推送了 heads 和 tags，未使用 `git push --mirror`；迁移 MR 为 [!1](https://192.168.1.70/devin_zengbiao/probe/-/merge_requests/1)。
- [MR 流水线 9](https://192.168.1.70/devin_zengbiao/probe/-/pipelines/9) 只生成了 `x86_64` job。根因是鲲鹏的 fork 排除规则引用了 GitLab 未定义的目标项目 ID 变量，导致同项目 MR 的来源项目 ID 与空值比较时也触发 `when: never`。修正 `.gitlab-ci.yml:45`，用 `CI_MERGE_REQUEST_PROJECT_ID` 与 `CI_MERGE_REQUEST_SOURCE_PROJECT_ID` 比较：同项目 MR 在开关启用时允许跑鲲鹏，fork MR 仍排除。
- 鲲鹏 Runner 为 `kunpeng-70-shell`（openEuler 24.03，aarch64），executor 为 `shell`，以 `gitlab-runner` 用户运行；标签为 `kunpeng`、`aarch64`、`openeuler`，不接收 untagged 作业。CA 文件为 `/etc/gitlab-runner/certs/192.168.1.70.crt`。
- GitLab Runner **19.6.1** 通过清华镜像安装；仓库配置在 `/etc/yum.repos.d/gitlab-runner-tuna.repo`，`enabled=0`，RPM 依赖的 helper-images 随 dnf 安装。
- Runner 环境：`XDRUP_SKIP_DOCKER=1`，`GOPROXY` 使用 `goproxy.cn`，`PKG_CONFIG_PATH=/usr/local/lib64/pkgconfig:/opt/probe-deps/lib64/pkgconfig:/opt/probe-deps/lib/pkgconfig:/opt/probe-deps/vectorscan/lib64/pkgconfig`。第四个目录存放 Vectorscan 的 `libhs.pc`。
- Go 预装在 `/usr/local/go`，golangci-lint **1.64.8** 已安装到 `/usr/local/bin`，Meson 为 **1.3.1**。项目变量 `KUNPENG_RUNNER=true`。鲲鹏 CI 复用这些预装依赖，不运行 `setup_env.sh`。
- 包库 `probe-deps/2026.11` 已上传 **13 个文件和 `SHA256SUMS`**。目前明确待补传 `golangci-lint-1.64.8-linux-amd64.tar.gz` 和 `probe-deps-x86_64-ubuntu22.04.tar.gz`；x86 Runner 尚未配置。
- 现有 x86_64 Ubuntu 22.04 VM 直连 `https://192.168.1.70/` 超时，暂不能用作 GitLab Runner。GitLab 的 `x86_64` job 暂改为手动且不阻塞；暂以 VM 上 `tools/ci_local.sh` 的本地结果作为 x86 门禁依据（29 通过、5 跳过、0 失败；日志 `build/logs/ci-local-20261130-075859.log`）。待内网 x86_64 Ubuntu 22.04 机器到位，注册带 `x86_64` 标签的 Runner，验收后移除临时手动规则，恢复自动运行。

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
5. 首次验收：确认 GitLab CI Lint、鲲鹏环境预检日志和门禁结果；x86 Runner 就绪后，验证它能通过证书、权限及 SHA-256 校验安装依赖。分别触发同项目 MR、默认分支 push、手动、标签；验证 fork MR 不运行鲲鹏。检查 `build/logs/` 制品、`失败: 0` 和预期的跳过项，再将通过流水线设为 `main` 合并条件。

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

1. 如果只影响鲲鹏，先取消 `KUNPENG_RUNNER`；如果只影响镜像，先使用校验过的本地缓存，或确认允许出网后将项目 `PROBE_DEPS_MIRROR` 覆盖为空恢复上游默认。
2. 如需完整撤销，在 GitLab 对迁移提交执行 `git revert` 后按 MR 流程合并，不改写历史。必要时暂时暂停 GitLab Runner、撤销项目迁移变量和令牌，恢复旧仓库 remote 和 GitHub Actions；若 GitLab 已有新提交，先同步这些提交再切回。
3. 保留 GitLab 上的包、日志与 Git 历史供排查，不因回滚直接删除数据。
