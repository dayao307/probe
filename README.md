# 网络安全探针

主仓库和 CI：[内网 GitLab · devin_zengbiao/probe](https://192.168.1.70/devin_zengbiao/probe)。使用 `devin_zengbiao` 或获授权的账号；先信任 GitLab CA，再克隆：

```sh
git -c http.sslCAInfo="$PROBE_CA_FILE" clone https://192.168.1.70/devin_zengbiao/probe.git
```

Runner、依赖包和回滚步骤见 [GitLab 迁移记录](docs/GITLAB迁移记录.md)。

## 设计说明

仓库按《实现方案》第 9.1 节建立数据面、控制面、分析、离线处理、规则、部署和工具目录。数据面骨架使用 C11、Meson、DPDK 24.11 LTS 与 libpcap；控制面保留 Go 1.22 最小模块，供 T12 后续生成 Go 类型。PCAP 回归工具把输入样本交给 `probe-pcap-dump`，按 JSON Lines 逐字段比较期望结果。

`tests/unit/meson.build` 注册一个 Meson 单测入口；该入口在执行时自动枚举、编译并运行 `tests/unit/*.c` 中的 cmocka 测试，因此新增单测文件无需修改 Meson 构建文件。正则匹配通过 `-Dmpm_lib=auto|hyperscan|vectorscan` 选择，Hyperscan 与 Vectorscan 都以 `libhs` pkg-config 名称探测。`cross/aarch64-linux-gnu.ini` 提供交叉编译配置；CI 的 ARM 门禁在鲲鹏 runner 上原生执行。

## 设计决策

- 将 DPDK 基线定为 24.11 LTS，构建依赖要求 `libdpdk >= 24.11`；此项覆盖早期设计文档中的 23.11 版本文字，文档原文保持不变。
- 当前优先数据面。按最新范围，`web/` 与 `web/backend/` 只保留“搁置”说明，不建立前端或后端工程，也不运行 ESLint 门禁。
- `probe-pcap-dump` 是 T10/T13 的最小桩程序，只解析 Ethernet、IPv4/IPv6 和 TCP/UDP/ICMP，双向五元组归一后输出包数；它不是正式协议解析器或会话引擎。
- `mpm_lib=auto` 在没有 `libhs` 时允许构建其他骨架目标；显式指定 Hyperscan 或 Vectorscan 时，必须提供对应的 `libhs` 开发包。
- 样本生成器使用 Python 标准库写入本项目自有的合成报文；未使用 GPL 许可证的 Scapy，以满足依赖许可约束。期望 JSONL 是桩程序生成的模板，待 T12 与解析器任务补全。

## 已知限制

- 阶段调度、完整话单模型、真实协议解析器、性能基准均尚未实现；对应门禁由 `tools/ci_local.sh` 按无目标情形输出 `SKIP` 和原因。
- 本 VM 是 x86_64；ARM 原生门禁需在 `kunpeng` runner 上执行，不能用本机结果替代。
- 回归桩只理解未分片的基础报文头，不对载荷进行检测，不代表探针产品的检测能力。
- >10 MB 的外部样本不入库；如后续批准此类样本，使用 `tools/fetch_pcaps.sh` 按 SHA-256 校验下载。

## 需求编号对照

| 需求/任务 | 本阶段覆盖 |
|---|---|
| T10 | 仓库骨架、Meson/Go 构建、cmocka 自动发现、libFuzzer 模板、PCAP JSONL 回归、交叉编译配置、本地 CI |
| T13 | P0 协议/攻击样本目录、来源与许可清单、期望输出模板、畸形输入种子 |
| DP-SEC-02 | fuzz harness 与畸形种子目录；当前仅验证桩入口的健壮性 |
| DP-IDS-02、DP-ANO-01~03 | 清单覆盖优先级文档所列 P0 攻击类别；合成样本仅用于回归框架输入 |

## 进度记录

- 已完成：main 文档基线；T10 工程骨架、构建/测试脚本和 CI；T11 数据面公共接口；T12 数据面 schema 与数据字典；T13 合成 PCAP 样本、清单和期望输出基线；阶段 0 T01/T02 结果归档；T20 第 1 部分（EAL/NUMA 实例、端口配置、lcore 角色、net_pcap、RTC 调度）。
- 未完成：T20 第 2~4 部分（pipeline 调度、RCU 配置切换与管理线程、过载降级与 probe-cli）、正式解析器与检测引擎、Web 端（暂缓）。
- 下一步：按 `docs/PROGRESS.md` 串行顺序继续 T20 第 2 部分；会话衔接见 `docs/HANDOFF.md`。

## T13 样本覆盖

`tests/pcap/MANIFEST.yaml` 覆盖 18 类 P0 协议（每类 5 个，共 90 个）、12 类 P0 攻击（每类至少 3 个，其中扫描和 DoS/DDoS 各 6 个，共 42 个）及 1 个回归 smoke 支持样本；`tests/fuzz/corpus/` 含 4 个畸形输入种子。样本和基线由本项目脚本离线生成。当前基线来自 PCAP 桩程序，仅验证五元组和包数，待 T12 schema 与后续解析器任务补充应用层字段。

## 第三方组件

| 名称 | 版本/范围 | 许可证 | 用途 |
|---|---|---|---|
| DPDK | 24.11 LTS（VM 使用 24.11.3） | BSD-3-Clause | 数据面构建依赖 |
| nDPI | 6.0 | LGPLv3 | 应用识别；只构建核心库并动态链接 |
| Hyperscan / Vectorscan | Vectorscan 5.4.11 或系统提供的 `libhs` | BSD-3-Clause | 可选 MPM hello 链接验证 |
| yyjson | 0.10.0 | MIT | JSON 解析与数据面链接验证 |
| libyara | 4.5.2 | BSD-3-Clause | 文件特征匹配与数据面链接验证 |
| libpcap | 系统提供版本 | BSD-3-Clause | 离线 PCAP 读取 |
| cmocka | 系统提供版本 | Apache-2.0 | C 单元测试 |
| Meson / Ninja | Meson 1.x / 系统 Ninja | Apache-2.0 | 构建 |
| Go | 1.22.x | BSD-3-Clause | 控制面最小模块 |
| golangci-lint | 1.64.8 | GPLv3 | 独立的 Go 静态检查工具，不链接产品 |
| LLVM/Clang 工具 | 系统提供版本 | Apache-2.0 WITH LLVM-exception | 格式化、静态检查与 libFuzzer |
| PyYAML | 系统提供版本 | MIT | 校验 PCAP 样本 YAML 清单 |

第三方依赖的版本、来源和许可证记录于 `DEPENDENCIES.yaml`。nDPI 6.0 核心库按 LGPLv3 要求仅动态链接，安装到 `/opt/probe-deps`；yyjson 与 libyara 也安装为共享库。Vectorscan 5.4.11 在 aarch64 上默认构建，或在其它架构设置 `PROBE_BUILD_VECTORSCAN=1` 构建，前缀为 `/opt/probe-deps/vectorscan`。

### 从内网 GitLab 下载依赖

[GitLab 包库](https://192.168.1.70/devin_zengbiao/probe/-/packages)中的 `probe-deps/2026.11` 提供固定版本的第三方源码包、两种架构的 Go 和 golangci-lint，以及 `SHA256SUMS`。在 Bash 中设置 `PROBE_CA_FILE` 为本机可信的 GitLab PEM CA 文件路径，并在要保存依赖的目录执行：

```bash
export PROBE_DEPS_MIRROR='https://192.168.1.70/api/v4/projects/devin_zengbiao%2Fprobe/packages/generic/probe-deps/2026.11'
read -rsp '具有包读取权限的 GitLab 令牌: ' PROBE_DEPS_TOKEN; printf '\n'
export PROBE_DEPS_TOKEN PROBE_CA_FILE

download_dep() {
  printf 'PRIVATE-TOKEN: %s\n' "$PROBE_DEPS_TOKEN" |
    curl --disable --fail --location --max-redirs 0 --cacert "$PROBE_CA_FILE" \
      --header @- --output "$1" -- "$PROBE_DEPS_MIRROR/$1"
}

(
  download_dep SHA256SUMS || exit 1
  while read -r checksum filename; do
    download_dep "$filename" || exit 1
  done < SHA256SUMS
  sha256sum --strict -c SHA256SUMS
)
```

同一版本也提供 Suricata 7.0.11 官方源码及签名（内含 libhtp 0.5.51，仅用于独立夜间对照，禁止拷贝或链接进产品）、golangci-lint 1.64.8 及其 GPL 模块源码，以及仅动态链接的 nDPI 6.0 源码。

也可在仓库根目录让环境安装脚本按需下载。脚本优先使用本地缓存；无论使用缓存、镜像还是上游下载，归档都须通过脚本内固定的 SHA-256 校验才会解包。GitLab CI 自动使用同一 GitLab 实例的 `CI_JOB_TOKEN`；未设置 `PROBE_DEPS_MIRROR` 时仍使用原上游下载地址。系统库（如 libpcap、cmocka）仍由系统包管理器提供。

```sh
tools/setup_env.sh
```

#### 安装预编译库

| 目标系统 | 归档 | 所含组件 |
| --- | --- | --- |
| Ubuntu 22.04 x86_64 | `probe-deps-x86_64-ubuntu22.04.tar.gz` | DPDK 24.11.3、nDPI 6.0、librdkafka 2.6.1、YARA 4.5.2、yyjson 0.10.0 |
| openEuler 24.03 aarch64（鲲鹏 920） | `probe-deps-aarch64-openeuler24.03.tar.gz` | 同上，另含 Vectorscan 5.4.11、DPDK hns3 驱动 |

在空目录中使用上一节的变量和 `download_dep` 函数执行以下命令，鲲鹏主机将 `bundle` 改为对应的归档名。归档含头文件和 pkg-config 配置，会写入 `/opt/probe-deps` 和 `/usr/local`；不要在不同系统或架构上混装，覆盖前请备份已有安装。nDPI（LGPLv3）只提供动态库，不含 `libndpi.a`。

```sh
bundle=probe-deps-x86_64-ubuntu22.04.tar.gz
download_dep SHA256SUMS &&
  download_dep "$bundle" &&
  (awk -v bundle="$bundle" '$2 == bundle' SHA256SUMS | sha256sum -c -) &&
  sudo tar -xzf "$bundle" -C / &&
  sudo ldconfig
```

下载和安装结束后可用 `unset PROBE_DEPS_TOKEN` 清除当前 shell 中的令牌。

系统依赖仍由系统包管理器安装。安装完成后，`tools/setup_env.sh` 与 `tools/ci_local.sh` 会将预编译包的库和 pkg-config 目录加入对应的搜索路径。

## openEuler 24.03 鲲鹏构建依赖

执行 `tools/setup_env.sh` 前，需有可用的 dnf 仓库并安装以下包：

```sh
sudo dnf install -y gcc gcc-c++ make autoconf automake autoconf-archive libtool \
  pkgconf-pkg-config boost-devel ragel libyaml-devel jansson-devel file-devel \
  libcap-ng-devel numactl-devel json-c-devel python3 python3-devel \
  python3-pip python3-pyelftools python3-pyyaml libnuma-devel libpcap-devel \
  elfutils-libelf-devel openssl-devel libbsd-devel libpciaccess-devel libcmocka-devel \
  clang clang-tools-extra llvm meson ninja-build cmake zlib-devel lz4-devel \
  libzstd-devel systemd-devel curl xz
```

鲲鹏上的 DPDK 24.11.3 已安装到 `/usr/local`，`tools/setup_env.sh` 会检测并复用。setup/bootstrap 支持 `PROBE_SRC_CACHE`（默认 `$HOME/.cache/probe`）中的已校验源码归档；Go 下载基址可用 `PROBE_GO_DL_BASE` 覆盖为 `https://mirrors.ustc.edu.cn/golang`，GitHub 源码包基址可用 `PROBE_GITHUB_BASE` 覆盖。golangci-lint release 镜像可用 `PROBE_GOLANGCI_DL_BASE` 覆盖。

按顺序准备和检查鲲鹏主机：

```sh
sudo dnf install -y gcc gcc-c++ make autoconf automake autoconf-archive libtool \
  pkgconf-pkg-config boost-devel ragel libyaml-devel jansson-devel file-devel \
  libcap-ng-devel numactl-devel json-c-devel python3 python3-devel python3-pip \
  python3-pyelftools python3-pyyaml libnuma-devel libpcap-devel elfutils-libelf-devel \
  openssl-devel libbsd-devel libpciaccess-devel libcmocka-devel clang clang-tools-extra \
  llvm meson ninja-build cmake zlib-devel lz4-devel libzstd-devel systemd-devel curl xz
tools/setup_env.sh
sudo tools/nic_bind.sh bind
tools/hugepages_check.sh --grub-config /etc/default/grub
sudo dpdk-testpmd -l 24-25 -n 8 -a 0000:7d:00.0 -a 0000:7d:00.1 -- \
  -i --rxq=16 --txq=16
```

`nic_bind.sh` 默认检查并绑定 `0000:7d:00.0/1` 与 `0000:bd:00.0/1`，仅在接口没有 IP 且未处于 UP 时允许绑定；`--force` 仅用于人工确认非管理口后覆盖保护。原驱动记录在 `/var/lib/probe/nic_orig_driver`，`restore` 按记录恢复，缺少记录时使用 hns3。`hugepages_check.sh` 只读 1 GiB hugepage 总数/空闲数，并比较 `/proc/cmdline` 的 `isolcpus`、`nohz_full` 与 GRUB 配置；可用 `--min-total`、`--min-free` 设定大页下限，不修改内核参数。

`tools/setup_env.sh` 校验并安装 nDPI 6.0、yyjson 0.10.0、libyara 4.5.2；Vectorscan 5.4.11 在 aarch64 上默认构建，在其它架构可通过 `PROBE_BUILD_VECTORSCAN=1` 显式启用。Go 1.22.12 与 golangci-lint 1.64.8 下载到用户目录。T00/T01/T02 阶段结果归档在 `docs/poc/T01/` 和 `docs/poc/T02/`，未收入 PCAP、规则集或日志目录。
