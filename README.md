# 网络安全探针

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

- 已完成：main 文档基线；T10 工程骨架、构建/测试脚本和 CI。
- 未完成：T13 样本集与清单；公共接口、正式解析器与检测引擎、Web 端。
- 下一步：完成 T13 合成样本与许可证清单；完成 T11/T12 冻结；在鲲鹏 openEuler 上运行原生 CI。

## 第三方组件

| 名称 | 版本/范围 | 许可证 | 用途 |
|---|---|---|---|
| DPDK | 24.11 LTS（VM 使用 24.11.3） | BSD-3-Clause | 数据面构建依赖 |
| nDPI | 6.0 | LGPLv3 | 应用识别；只构建核心库并动态链接 |
| Hyperscan / Vectorscan | 系统提供的 `libhs` | BSD-3-Clause | 可选 MPM hello 链接验证 |
| libpcap | 系统提供版本 | BSD-3-Clause | 离线 PCAP 读取 |
| cmocka | 系统提供版本 | Apache-2.0 | C 单元测试 |
| Meson / Ninja | Meson 1.x / 系统 Ninja | Apache-2.0 | 构建 |
| Go | 1.22.x | BSD-3-Clause | 控制面最小模块 |
| golangci-lint | 1.x | MIT | Go 静态检查 |
| LLVM/Clang 工具 | 系统提供版本 | Apache-2.0 WITH LLVM-exception | 格式化、静态检查与 libFuzzer |
| PyYAML | 系统提供版本 | MIT | 校验 PCAP 样本 YAML 清单 |

第三方依赖的版本、来源和许可证记录于 `DEPENDENCIES.yaml`。nDPI 6.0 核心库按 LGPLv3 要求仅动态链接，安装到 `/opt/probe-deps`；Vectorscan 在鲲鹏上的默认前缀为 `/opt/probe-deps/vectorscan`。

## openEuler 24.03 鲲鹏构建依赖

执行 `tools/setup_env.sh` 前，需有可用的 dnf 仓库并安装以下包：

```sh
sudo dnf install -y gcc gcc-c++ make autoconf automake autoconf-archive libtool \
  pkgconf-pkg-config json-c-devel python3 python3-devel \
  python3-pip python3-pyelftools python3-pyyaml libnuma-devel libpcap-devel \
  elfutils-libelf-devel openssl-devel libbsd-devel libpciaccess-devel libcmocka-devel \
  clang clang-tools-extra llvm meson ninja-build cmake zlib-devel lz4-devel \
  libzstd-devel systemd-devel curl xz
```

`tools/setup_env.sh` 调用 `tools/bootstrap_deps.sh`；后者从提供的本地归档或上游 6.0 tag 获取 nDPI，并校验 SHA-256 后以动态库方式安装。Go 1.22.12 与 golangci-lint 1.64.8 由 bootstrap 脚本下载到用户目录；`vectorscan-devel`（或 `hyperscan-devel`）是可选 MPM hello 依赖，未安装时 `-Dmpm_lib=auto` 会说明并跳过该独立目标。脚本在 `openEuler` 上原生运行 CI，不以 x86 交叉编译或 QEMU 结果代替鲲鹏门禁。
