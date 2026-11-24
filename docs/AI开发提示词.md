---
title: "网络安全探针设备 AI 开发提示词"
subtitle: "对应《探针设备 AI 开发任务拆解 V1.0》"
date: "2026-11-24"
---

# 文档信息 {.unnumbered}

| 项目 | 内容 |
|---|---|
| 文档名称 | 网络安全探针设备 AI 开发提示词 |
| 版本 | V1.0 |
| 输入文档 | 《需求文档》《实现方案》《AI 开发任务拆解》 |
| 用途 | 每个任务一段完整提示词，复制后直接粘贴到新的 AI 会话中 |

# 使用说明

## 启动顺序

1. 阶段 1 收口是前置条件：PR #1（T10）→ #2（T13）→ #3（T11）→ #4（T12）依次合入 `main`，然后冻结 T11/T12。
2. 按 `docs/任务拆解.md` 的权威串行顺序和 `docs/PROGRESS.md` 状态表逐个开发；每个任务或分片都新开一个 AI 会话。
3. 多会话任务每次只完成一个可独立合并的分片，使用如 `feature/T20-partN` 的分支；下一分片从 PROGRESS.md 最新交接记录的“下一步”继续。
4. T02 线速部分可在接线后随时插入；Web（T60~T6B）暂缓，等待用户恢复；T3B 在阶段 7 后执行。
5. 本文提示词已填入仓库、鲲鹏和 x86 验证环境信息，不需要手工替换占位符。

## 每个会话结束后你要做的事

- 在同一个 PR 中更新 `docs/PROGRESS.md` 的状态行，并在“交接记录”顶部写明本次完成内容、未完成事项、接口变更申请和下一步。
- 在 x86 与鲲鹏两边运行 `tools/ci_local.sh`，两边都须为 0 FAIL；将两边的汇总贴进 PR 描述。
- 开 PR 到 `main`，等待评审和用户合并；不得自行合并 PR。CI 失败或审查有意见时，先在 PROGRESS.md 记录，再开新会话处理。
- PR 合入后再开新会话，粘贴 PROGRESS.md 中下一个任务对应的提示词。

# 阶段 0：PoC 与环境

## T00 开发环境搭建（已完成，仅供返工参考）

| 串行序号 | 前一任务 | 当前任务 | 后一任务 | 依赖 | 会话数 | 分支 |
|---|---|---|---|---|---|---|
| 阶段 0（已完成） | — | T00 | — | 无 | 1 | `feature/T00-env-setup` |

**提示词（第 1 个会话）：**

```text
【会话开场】
1. 拉取最新 main：`git fetch origin main`，确认新分支基于 `origin/main`。
2. 阅读 docs/PROGRESS.md 的状态表和最新交接记录；上一个任务或分片的 PR 未合入 main 时，停止并告诉用户。
3. 阅读 docs/HANDOFF.md、docs/interfaces/、与当前任务相关的需求和实现方案章节。
4. 从最新 main 创建分支 `feature/T00-env-setup`；本任务的下一分片从 PROGRESS.md 的“下一步”继续。

你负责探针项目的任务 T00：开发环境搭建。

【项目背景】
你在参与"网络安全探针设备"的开发。这是商用闭源产品，旁路接入 100G 链路，完成收包、会话管理、协议解析、威胁检测、报文存储和可视化。
- 硬件：鲲鹏 920（ARM，2×48 核，2 个 NUMA，256GB 内存，openEuler 24.03，hns3 100G 网卡）和 x86 服务器，两种架构都要支持。
- 软件版本：DPDK 24.11 LTS（鲲鹏实装 24.11.3）；nDPI 6.0（LGPLv3，只允许动态链接）。
- 架构：数据面是自研 DPDK 程序（C11），每个 NUMA 运行一个独立实例；处理流程拆成统一接口的阶段，同一套代码支持 RTC（默认）和 pipeline 两类调度模式；控制面和 Web 后端用 Go，前端用 Vue3；离线处理（probe-offline）部署在 x86 上。
- 开发方式：按 docs/PROGRESS.md 的顺序逐个串行开发，每个会话完成一个任务或任务分片，通过 docs/HANDOFF.md 和 docs/PROGRESS.md 衔接。Web 暂缓，等待用户恢复；阶段 1 的四个 PR 合入 main 并冻结 T11/T12 后，才启动数据面序列。

【仓库与分支】
代码仓库：https://github.com/dayao307/probe
分支：feature/T00-env-setup。

必读文档（仓库还没建立时，使用我附上的同名文件）：
- docs/实现方案.md：1 硬件现状与约束分析；2.2 软件栈；3.2 核分配；3.3 内存规划；8 x86 与 ARM 双平台适配
- docs/任务拆解.md：T00 任务卡片、"质量门禁"一章

【任务范围】
在鲲鹏（openEuler 24.03）和 x86 上编译安装 DPDK 24.11 LTS（鲲鹏实装 24.11.3）、Vectorscan/Hyperscan、nDPI 6.0（LGPLv3，仅动态链接）、PCRE2、librdkafka、yyjson、libyara、ClickHouse；hns3 口绑定 vfio-pci；大页与隔离核配置

【依赖】
无。

【交付物】
一键环境脚本 `tools/setup_env.sh`、环境说明

【验收标准】
`dpdk-testpmd` 能在 hns3 口启动；各库能被示例程序链接

【状态提醒】
该阶段任务已完成，仅供返工参考；不要重新启动已完成的工作。

【补充说明】
目标机器为鲲鹏服务器。不得修改内核启动参数、不得重启机器；任何其他系统级配置变更须先取得用户明确同意，并记录备份与回退命令。不要改动管理口和 10G 口（txgbe）的配置，避免失去远程连接。

【真机操作约束】
- 鲲鹏服务器：Kunpeng 920 5252C（2×48 核，2 个 NUMA，256GB，openEuler 24.03 LTS SP1）。100G 口为 hns3：NUMA0 是 7d:00.0、7d:00.1，NUMA1 是 bd:00.0、bd:00.1。10G 口（txgbe）和管理口不得改动。访问方式：在鲲鹏上运行 devin connect 接入会话；环境和代码传输方式见 docs/HANDOFF.md。
- x86 验证环境：暂无独立 x86 服务器，x86 验证使用会话 VM；性能和线速测试待 x86 服务器与 TRex 就绪。
- 不得修改内核启动参数，不得重启机器。其他系统级配置变更须先取得用户明确同意，并记录备份与回退命令。
- 每个结论都附测试条件和原始数据；没有实测的数字明确标注"估算"。
- 脚本放 tools/ 或 tests/perf/，报告放 docs/reports/。仓库还没建立时，先放在服务器的 /root/probe-work/ 下，仓库建立后再提交。

【通用规则】
- 先读必读文档和公共接口，再动手。直接执行，不需要等我确认计划；文档没写清的地方按最合理的方式实现，并记录到 README 的"设计决策"一节。
- 每次只做当前任务或分片，不并行开发其他任务。只修改本任务负责的目录。不得修改 dp/include/、schema/ 下的公共接口；接口不够用时，在 docs/interface-change/T00-短说明.md 写变更申请（原因、建议改法、影响的模块），代码里先用本模块内的适配层过渡。
- 依赖的模块还没合入时，按公共接口写桩或 mock，不要去实现别的任务的模块。
- 不得拷贝或链接 GPL 代码（Suricata、Wireshark/tshark、Linux 内核等），只能参考公开协议规范或 RFC 自行实现。新增第三方依赖要在 README 列出名称、版本和许可证，只允许 BSD/MIT/Apache/ISC，LGPL 必须动态链接。
- 代码注释、README、提交信息使用中文。
- 结束前必须做到：
  1. 脚本和测试在目标机器上实际运行通过，报告中的数字都有原始数据；
  2. 在 docs/reports/ 对应报告 写清设计说明、已知限制、与需求编号的对照，以及进度记录（已完成、未完成、下一步）；
  3. 提交到本任务分支并创建 PR（仓库没有配置远程时只在本地提交）；
  4. 按提示词末尾的“会话收尾”更新 PROGRESS.md、创建 PR 并回复总结。

【会话收尾】
1. x86 与鲲鹏两边都运行 `tools/ci_local.sh`，结果均须为 0 FAIL；把两边汇总贴进 PR 描述。
2. 在同一个 PR 中更新 docs/PROGRESS.md 的状态行，并在“交接记录”顶部写明完成内容、未完成事项、接口变更申请和下一步。
3. 创建目标为 main 的 PR；不得自行合并。等待评审与用户合并后，再开下一个会话。
4. 回复用户 PR 链接、完成与验证摘要，以及下一个任务 ID 和提示词位置。
```

## T01 离线性能基准（已完成，仅供返工参考）

| 串行序号 | 前一任务 | 当前任务 | 后一任务 | 依赖 | 会话数 | 分支 |
|---|---|---|---|---|---|---|
| 阶段 0（已完成） | — | T01 | — | T00 | 1 | `feature/T01-offline-bench` |

**提示词（第 1 个会话）：**

```text
【会话开场】
1. 拉取最新 main：`git fetch origin main`，确认新分支基于 `origin/main`。
2. 阅读 docs/PROGRESS.md 的状态表和最新交接记录；上一个任务或分片的 PR 未合入 main 时，停止并告诉用户。
3. 阅读 docs/HANDOFF.md、docs/interfaces/、与当前任务相关的需求和实现方案章节。
4. 从最新 main 创建分支 `feature/T01-offline-bench`；本任务的下一分片从 PROGRESS.md 的“下一步”继续。

你负责探针项目的任务 T01：离线性能基准。

【项目背景】
你在参与"网络安全探针设备"的开发。这是商用闭源产品，旁路接入 100G 链路，完成收包、会话管理、协议解析、威胁检测、报文存储和可视化。
- 硬件：鲲鹏 920（ARM，2×48 核，2 个 NUMA，256GB 内存，openEuler 24.03，hns3 100G 网卡）和 x86 服务器，两种架构都要支持。
- 软件版本：DPDK 24.11 LTS（鲲鹏实装 24.11.3）；nDPI 6.0（LGPLv3，只允许动态链接）。
- 架构：数据面是自研 DPDK 程序（C11），每个 NUMA 运行一个独立实例；处理流程拆成统一接口的阶段，同一套代码支持 RTC（默认）和 pipeline 两类调度模式；控制面和 Web 后端用 Go，前端用 Vue3；离线处理（probe-offline）部署在 x86 上。
- 开发方式：按 docs/PROGRESS.md 的顺序逐个串行开发，每个会话完成一个任务或任务分片，通过 docs/HANDOFF.md 和 docs/PROGRESS.md 衔接。Web 暂缓，等待用户恢复；阶段 1 的四个 PR 合入 main 并冻结 T11/T12 后，才启动数据面序列。

【仓库与分支】
代码仓库：https://github.com/dayao307/probe
分支：feature/T01-offline-bench。

必读文档（仓库还没建立时，使用我附上的同名文件）：
- docs/需求文档.md：3.12 性能指标
- docs/实现方案.md：2.1 技术路线选型；6 性能估算与验证
- docs/任务拆解.md：T01 任务卡片、"质量门禁"一章

【任务范围】
Vectorscan 跑 ET Open 规则集的匹配吞吐；Suricata 7 用 `-r` 读 PCAP 测单核吞吐（元数据模式 / 全规则模式）；x86 上对照

【依赖】
T00。依赖的模块未合入时，按公共接口写桩或 mock。

【交付物】
基准报告（单核 Gbps、规则数与吞吐的关系）

【验收标准】
给出可用于修正实现方案第 6 章估算的实测数据

【状态提醒】
该阶段任务已完成，仅供返工参考；不要重新启动已完成的工作。

【补充说明】
不需要接线。PCAP 用公开数据集（如 CIC-IDS2017 子集、Wireshark 示例）与 tcpreplay 生成的混合流量；规则集用 ET Open。Suricata 仅作为对照基准独立运行，不进入产品代码。报告中写清每个数字的测试条件（CPU 频率、核数、规则数、PCAP 来源、平均包长）。

【真机操作约束】
- 鲲鹏服务器：Kunpeng 920 5252C（2×48 核，2 个 NUMA，256GB，openEuler 24.03 LTS SP1）。100G 口为 hns3：NUMA0 是 7d:00.0、7d:00.1，NUMA1 是 bd:00.0、bd:00.1。10G 口（txgbe）和管理口不得改动。访问方式：在鲲鹏上运行 devin connect 接入会话；环境和代码传输方式见 docs/HANDOFF.md。
- x86 验证环境：暂无独立 x86 服务器，x86 验证使用会话 VM；性能和线速测试待 x86 服务器与 TRex 就绪。
- 不得修改内核启动参数，不得重启机器。其他系统级配置变更须先取得用户明确同意，并记录备份与回退命令。
- 每个结论都附测试条件和原始数据；没有实测的数字明确标注"估算"。
- 脚本放 tools/ 或 tests/perf/，报告放 docs/reports/。仓库还没建立时，先放在服务器的 /root/probe-work/ 下，仓库建立后再提交。

【通用规则】
- 先读必读文档和公共接口，再动手。直接执行，不需要等我确认计划；文档没写清的地方按最合理的方式实现，并记录到 README 的"设计决策"一节。
- 每次只做当前任务或分片，不并行开发其他任务。只修改本任务负责的目录。不得修改 dp/include/、schema/ 下的公共接口；接口不够用时，在 docs/interface-change/T01-短说明.md 写变更申请（原因、建议改法、影响的模块），代码里先用本模块内的适配层过渡。
- 依赖的模块还没合入时，按公共接口写桩或 mock，不要去实现别的任务的模块。
- 不得拷贝或链接 GPL 代码（Suricata、Wireshark/tshark、Linux 内核等），只能参考公开协议规范或 RFC 自行实现。新增第三方依赖要在 README 列出名称、版本和许可证，只允许 BSD/MIT/Apache/ISC，LGPL 必须动态链接。
- 代码注释、README、提交信息使用中文。
- 结束前必须做到：
  1. 脚本和测试在目标机器上实际运行通过，报告中的数字都有原始数据；
  2. 在 docs/reports/ 对应报告 写清设计说明、已知限制、与需求编号的对照，以及进度记录（已完成、未完成、下一步）；
  3. 提交到本任务分支并创建 PR（仓库没有配置远程时只在本地提交）；
  4. 按提示词末尾的“会话收尾”更新 PROGRESS.md、创建 PR 并回复总结。

【会话收尾】
1. x86 与鲲鹏两边都运行 `tools/ci_local.sh`，结果均须为 0 FAIL；把两边汇总贴进 PR 描述。
2. 在同一个 PR 中更新 docs/PROGRESS.md 的状态行，并在“交接记录”顶部写明完成内容、未完成事项、接口变更申请和下一步。
3. 创建目标为 main 的 PR；不得自行合并。等待评审与用户合并后，再开下一个会话。
4. 回复用户 PR 链接、完成与验证摘要，以及下一个任务 ID 和提示词位置。
```

## T02 网卡能力验证

| 串行序号 | 前一任务 | 当前任务 | 后一任务 | 依赖 | 会话数 | 分支 |
|---|---|---|---|---|---|---|
| 序列外（接线后随时插入） | — | T02 | — | T00；需要 100G 线缆和 x86 TRex | 1~2 | `feature/T02-part1` |

**提示词（第 1 个会话）：**

```text
【会话开场】
1. 拉取最新 main：`git fetch origin main`，确认新分支基于 `origin/main`。
2. 阅读 docs/PROGRESS.md 的状态表和最新交接记录；上一个任务或分片的 PR 未合入 main 时，停止并告诉用户。
3. 阅读 docs/HANDOFF.md、docs/interfaces/、与当前任务相关的需求和实现方案章节。
4. 从最新 main 创建分支 `feature/T02-part1`；本任务的下一分片从 PROGRESS.md 的“下一步”继续。

你负责探针项目的任务 T02：网卡能力验证。

【项目背景】
你在参与"网络安全探针设备"的开发。这是商用闭源产品，旁路接入 100G 链路，完成收包、会话管理、协议解析、威胁检测、报文存储和可视化。
- 硬件：鲲鹏 920（ARM，2×48 核，2 个 NUMA，256GB 内存，openEuler 24.03，hns3 100G 网卡）和 x86 服务器，两种架构都要支持。
- 软件版本：DPDK 24.11 LTS（鲲鹏实装 24.11.3）；nDPI 6.0（LGPLv3，只允许动态链接）。
- 架构：数据面是自研 DPDK 程序（C11），每个 NUMA 运行一个独立实例；处理流程拆成统一接口的阶段，同一套代码支持 RTC（默认）和 pipeline 两类调度模式；控制面和 Web 后端用 Go，前端用 Vue3；离线处理（probe-offline）部署在 x86 上。
- 开发方式：按 docs/PROGRESS.md 的顺序逐个串行开发，每个会话完成一个任务或任务分片，通过 docs/HANDOFF.md 和 docs/PROGRESS.md 衔接。Web 暂缓，等待用户恢复；阶段 1 的四个 PR 合入 main 并冻结 T11/T12 后，才启动数据面序列。

【仓库与分支】
代码仓库：https://github.com/dayao307/probe
分支：feature/T02-part1。

必读文档（仓库还没建立时，使用我附上的同名文件）：
- docs/需求文档.md：3.1 报文接入；3.12 性能指标
- docs/实现方案.md：3.1 线程模型；3.4 报文接入（DP-IN）；6.3 PoC 验证项
- docs/任务拆解.md：T02 任务卡片、"质量门禁"一章

【任务范围】
hns3 最大队列数、对称 RSS（同口、双口）、硬件时间戳、rte_flow、64B/128B/IMIX 收包上限

【依赖】
T00；需要 100G 线缆和 x86 TRex。依赖的模块未合入时，按公共接口写桩或 mock。

【交付物】
网卡能力报告；确定 Worker 数和接线方案

【验收标准】
结论覆盖实现方案 6.3 节第 1、2 项

【状态提醒】
能力查询已完成；线速验证尚未完成，接线后按 PROGRESS.md 记录插入执行。

【补充说明】
需要 x86 服务器装好 TRex，并与鲲鹏 100G 口直连。若对称 RSS 不可用，评估"RX 分发核 → Worker"两级 pipeline 的软件对称哈希方案并给出实测数据。

【分会话安排】
本任务计划分 2 个会话完成：
1. 功能验证：hns3 最大 RX/TX 队列数、对称 RSS（同口双向、跨口双向）、硬件时间戳/PTP、rte_flow 支持的 pattern/action，用 dpdk-testpmd 与小程序验证
2. 性能验证：x86 TRex 经 100G 线缆向鲲鹏发流，测 64B/128B/IMIX/1518B 收包上限、各队列分布、丢包点；给出 Worker 数与接线方案结论
每个会话只完成一个可独立合并的部分，使用 feature/<TID>-partN 分支；本会话完成第 1 部分后更新 PROGRESS.md 的下一步，PR 合入后再开下一会话。

【真机操作约束】
- 鲲鹏服务器：Kunpeng 920 5252C（2×48 核，2 个 NUMA，256GB，openEuler 24.03 LTS SP1）。100G 口为 hns3：NUMA0 是 7d:00.0、7d:00.1，NUMA1 是 bd:00.0、bd:00.1。10G 口（txgbe）和管理口不得改动。访问方式：在鲲鹏上运行 devin connect 接入会话；环境和代码传输方式见 docs/HANDOFF.md。
- x86 验证环境：暂无独立 x86 服务器，x86 验证使用会话 VM；性能和线速测试待 x86 服务器与 TRex 就绪。
- 不得修改内核启动参数，不得重启机器。其他系统级配置变更须先取得用户明确同意，并记录备份与回退命令。
- 每个结论都附测试条件和原始数据；没有实测的数字明确标注"估算"。
- 脚本放 tools/ 或 tests/perf/，报告放 docs/reports/。仓库还没建立时，先放在服务器的 /root/probe-work/ 下，仓库建立后再提交。

【通用规则】
- 先读必读文档和公共接口，再动手。直接执行，不需要等我确认计划；文档没写清的地方按最合理的方式实现，并记录到 README 的"设计决策"一节。
- 每次只做当前任务或分片，不并行开发其他任务。只修改本任务负责的目录。不得修改 dp/include/、schema/ 下的公共接口；接口不够用时，在 docs/interface-change/T02-短说明.md 写变更申请（原因、建议改法、影响的模块），代码里先用本模块内的适配层过渡。
- 依赖的模块还没合入时，按公共接口写桩或 mock，不要去实现别的任务的模块。
- 不得拷贝或链接 GPL 代码（Suricata、Wireshark/tshark、Linux 内核等），只能参考公开协议规范或 RFC 自行实现。新增第三方依赖要在 README 列出名称、版本和许可证，只允许 BSD/MIT/Apache/ISC，LGPL 必须动态链接。
- 代码注释、README、提交信息使用中文。
- 结束前必须做到：
  1. 脚本和测试在目标机器上实际运行通过，报告中的数字都有原始数据；
  2. 在 docs/reports/ 对应报告 写清设计说明、已知限制、与需求编号的对照，以及进度记录（已完成、未完成、下一步）；
  3. 提交到本任务分支并创建 PR（仓库没有配置远程时只在本地提交）；
  4. 按提示词末尾的“会话收尾”更新 PROGRESS.md、创建 PR 并回复总结。

【会话收尾】
1. x86 与鲲鹏两边都运行 `tools/ci_local.sh`，结果均须为 0 FAIL；把两边汇总贴进 PR 描述。
2. 在同一个 PR 中更新 docs/PROGRESS.md 的状态行，并在“交接记录”顶部写明完成内容、未完成事项、接口变更申请和下一步。
3. 创建目标为 main 的 PR；不得自行合并。等待评审与用户合并后，再开下一个会话。
4. 回复用户 PR 链接、完成与验证摘要，以及下一个任务 ID 和提示词位置。
```

**续接提示词（第 2 个会话）：**

```text
【会话开场】
1. 拉取最新 main：`git fetch origin main`，确认新分支基于 `origin/main`。
2. 阅读 docs/PROGRESS.md 的状态表和最新交接记录；上一个任务或分片的 PR 未合入 main 时，停止并告诉用户。
3. 阅读 docs/HANDOFF.md、docs/interfaces/、与当前任务相关的需求和实现方案章节。
4. 从最新 main 创建分支 `feature/T02-part2`；本任务的下一分片从 PROGRESS.md 的“下一步”继续。

继续探针项目任务 T02（网卡能力验证）的第 2 部分：性能验证：x86 TRex 经 100G 线缆向鲲鹏发流，测 64B/128B/IMIX/1518B 收包上限、各队列分布、丢包点；给出 Worker 数与接线方案结论
代码仓库：https://github.com/dayao307/probe。

本会话只做第 2 部分。先从 docs/PROGRESS.md 最新交接记录的“下一步”继续，并阅读 docs/AI开发提示词.md 中 T02 一节、本任务目录 的 README 进度和相关公共接口。

【会话收尾】
1. x86 与鲲鹏两边都运行 `tools/ci_local.sh`，结果均须为 0 FAIL；把两边汇总贴进 PR 描述。
2. 在同一个 PR 中更新 docs/PROGRESS.md 的状态行，并在“交接记录”顶部写明完成内容、未完成事项、接口变更申请和下一步。
3. 创建目标为 main 的 PR；不得自行合并。等待评审与用户合并后，再开下一个会话。
4. 回复用户 PR 链接、完成与验证摘要，以及下一个任务 ID 和提示词位置。
```

# 阶段 1：收口与接口冻结（必须先完成）

## T10 仓库骨架与构建（已完成，仅供返工参考）

| 串行序号 | 前一任务 | 当前任务 | 后一任务 | 依赖 | 会话数 | 分支 |
|---|---|---|---|---|---|---|
| 1 | 阶段 1 收口开始 | T10 | T13 | 无 | 1 | `feature/T10-repo-skeleton` |

**提示词（第 1 个会话）：**

```text
【会话开场】
1. 拉取最新 main：`git fetch origin main`，确认新分支基于 `origin/main`。
2. 阅读 docs/PROGRESS.md 的状态表和最新交接记录；上一个任务或分片的 PR 未合入 main 时，停止并告诉用户。
3. 阅读 docs/HANDOFF.md、docs/interfaces/、与当前任务相关的需求和实现方案章节。
4. 从最新 main 创建分支 `feature/T10-repo-skeleton`；本任务的下一分片从 PROGRESS.md 的“下一步”继续。

你负责探针项目的任务 T10：仓库骨架与构建。

【项目背景】
你在参与"网络安全探针设备"的开发。这是商用闭源产品，旁路接入 100G 链路，完成收包、会话管理、协议解析、威胁检测、报文存储和可视化。
- 硬件：鲲鹏 920（ARM，2×48 核，2 个 NUMA，256GB 内存，openEuler 24.03，hns3 100G 网卡）和 x86 服务器，两种架构都要支持。
- 软件版本：DPDK 24.11 LTS（鲲鹏实装 24.11.3）；nDPI 6.0（LGPLv3，只允许动态链接）。
- 架构：数据面是自研 DPDK 程序（C11），每个 NUMA 运行一个独立实例；处理流程拆成统一接口的阶段，同一套代码支持 RTC（默认）和 pipeline 两类调度模式；控制面和 Web 后端用 Go，前端用 Vue3；离线处理（probe-offline）部署在 x86 上。
- 开发方式：按 docs/PROGRESS.md 的顺序逐个串行开发，每个会话完成一个任务或任务分片，通过 docs/HANDOFF.md 和 docs/PROGRESS.md 衔接。Web 暂缓，等待用户恢复；阶段 1 的四个 PR 合入 main 并冻结 T11/T12 后，才启动数据面序列。

【仓库与分支】
代码仓库：https://github.com/dayao307/probe
分支：feature/T10-repo-skeleton。

必读文档（仓库还没建立时，使用我附上的同名文件）：
- docs/实现方案.md：8 x86 与 ARM 双平台适配；9.1 代码目录；9.2 测试体系
- docs/任务拆解.md：T10 任务卡片、"质量门禁"一章

【任务范围】
目录结构（实现方案 9.1 节）；meson（C）、Go modules；当前不建 pnpm/前端工程和 ESLint；x86/ARM 双架构 CI；clang-format、clang-tidy、golangci-lint；cmocka 单测框架；libFuzzer 模板；PCAP 回归测试框架（`pcap → json`，与期望文件逐字段比对）

【依赖】
无。

【交付物】
可编译的空工程、CI 配置、`CONTRIBUTING.md`（编码规范）

【验收标准】
两个架构上 CI 通过；新增一个示例测试能被自动发现并运行

【状态提醒】
该阶段任务已完成，仅供返工参考；不要重新启动已完成的工作。

【补充说明】
本任务负责把四份设计文档同步到仓库：docs/需求文档.md、docs/实现方案.md、docs/任务拆解.md、docs/AI开发提示词.md。当前只搭建数据面 C/Go 工程，不建 pnpm/前端工程，也不配置 ESLint。ARM 构建在没有 ARM CI 机器时用 aarch64 交叉编译 + qemu-user 跑单测；有鲲鹏 runner 时改为原生运行。

【构建与 CI 约束】
- C：meson + ninja，提供 x86_64 原生与 aarch64 交叉编译文件；Go：Go 1.22 modules。当前不建 pnpm/前端工程，也不配置 ESLint。
- CI 必须覆盖 docs/任务拆解.md"质量门禁 / CI 必过项"的当前适用项目，并提供本地一键运行脚本 tools/ci_local.sh。

【通用规则】
- 先读必读文档和公共接口，再动手。直接执行，不需要等我确认计划；文档没写清的地方按最合理的方式实现，并记录到 README 的"设计决策"一节。
- 每次只做当前任务或分片，不并行开发其他任务。只修改本任务负责的目录。不得修改 dp/include/、schema/ 下的公共接口；接口不够用时，在 docs/interface-change/T10-短说明.md 写变更申请（原因、建议改法、影响的模块），代码里先用本模块内的适配层过渡。
- 依赖的模块还没合入时，按公共接口写桩或 mock，不要去实现别的任务的模块。
- 不得拷贝或链接 GPL 代码（Suricata、Wireshark/tshark、Linux 内核等），只能参考公开协议规范或 RFC 自行实现。新增第三方依赖要在 README 列出名称、版本和许可证，只允许 BSD/MIT/Apache/ISC，LGPL 必须动态链接。
- 代码注释、README、提交信息使用中文。
- 结束前必须做到：
  1. docs/任务拆解.md 中"质量门禁 / CI 必过项"在本地全部通过；
  2. 在 可编译的空工程、CI 配置、`CONTRIBUTING.md`（编码规范） 的 README.md 写清设计说明、已知限制、与需求编号的对照，以及进度记录（已完成、未完成、下一步）；
  3. 提交到本任务分支并创建 PR（仓库没有配置远程时只在本地提交）；
  4. 按提示词末尾的“会话收尾”更新 PROGRESS.md、创建 PR 并回复总结。

【会话收尾】
1. x86 与鲲鹏两边都运行 `tools/ci_local.sh`，结果均须为 0 FAIL；把两边汇总贴进 PR 描述。
2. 在同一个 PR 中更新 docs/PROGRESS.md 的状态行，并在“交接记录”顶部写明完成内容、未完成事项、接口变更申请和下一步。
3. 创建目标为 main 的 PR；不得自行合并。等待评审与用户合并后，再开下一个会话。
4. 回复用户 PR 链接、完成与验证摘要，以及下一个任务 ID 和提示词位置。
```

## T13 测试数据集（已完成，仅供返工参考）

| 串行序号 | 前一任务 | 当前任务 | 后一任务 | 依赖 | 会话数 | 分支 |
|---|---|---|---|---|---|---|
| 2 | T10 | T13 | T11 | T10 | 1 | `feature/T13-testdata` |

**提示词（第 1 个会话）：**

```text
【会话开场】
1. 拉取最新 main：`git fetch origin main`，确认新分支基于 `origin/main`。
2. 阅读 docs/PROGRESS.md 的状态表和最新交接记录；上一个任务或分片的 PR 未合入 main 时，停止并告诉用户。
3. 阅读 docs/HANDOFF.md、docs/interfaces/、与当前任务相关的需求和实现方案章节。
4. 从最新 main 创建分支 `feature/T13-testdata`；本任务的下一分片从 PROGRESS.md 的“下一步”继续。

你负责探针项目的任务 T13：测试数据集。

【项目背景】
你在参与"网络安全探针设备"的开发。这是商用闭源产品，旁路接入 100G 链路，完成收包、会话管理、协议解析、威胁检测、报文存储和可视化。
- 硬件：鲲鹏 920（ARM，2×48 核，2 个 NUMA，256GB 内存，openEuler 24.03，hns3 100G 网卡）和 x86 服务器，两种架构都要支持。
- 软件版本：DPDK 24.11 LTS（鲲鹏实装 24.11.3）；nDPI 6.0（LGPLv3，只允许动态链接）。
- 架构：数据面是自研 DPDK 程序（C11），每个 NUMA 运行一个独立实例；处理流程拆成统一接口的阶段，同一套代码支持 RTC（默认）和 pipeline 两类调度模式；控制面和 Web 后端用 Go，前端用 Vue3；离线处理（probe-offline）部署在 x86 上。
- 开发方式：按 docs/PROGRESS.md 的顺序逐个串行开发，每个会话完成一个任务或任务分片，通过 docs/HANDOFF.md 和 docs/PROGRESS.md 衔接。Web 暂缓，等待用户恢复；阶段 1 的四个 PR 合入 main 并冻结 T11/T12 后，才启动数据面序列。

【仓库与分支】
代码仓库：https://github.com/dayao307/probe
分支：feature/T13-testdata。

必读文档：
- docs/需求文档.md：6 验收测试要点
- docs/实现方案.md：9.2 测试体系
- docs/任务拆解.md：T13 任务卡片、"质量门禁"一章

【任务范围】
收集整理协议样本 PCAP（Wireshark 示例库等公开来源）、攻击样本 PCAP、畸形报文种子；建立目录规范与许可证说明；生成首批期望输出模板

【依赖】
T10。依赖的模块未合入时，按公共接口写桩或 mock。

【交付物】
`tests/pcap/`（按协议与攻击类型分类）、清单文件

【验收标准】
每个 P0 协议至少 5 个样本；每类 P0 攻击至少 3 个样本

【状态提醒】
该阶段任务已完成，仅供返工参考；不要重新启动已完成的工作。

【补充说明】
只使用许可证允许再分发的公开样本，每个样本在清单中记录来源 URL 和许可证；无法确认许可证的样本不入库。期望输出模板先按 schema/fields.yaml 生成空字段，由各解析器任务补全。大于 10MB 的文件用 Git LFS。

【数据约束】
- 只收录许可证允许再分发的样本，tests/pcap/MANIFEST.yaml 中每个文件记录来源、许可证、协议/攻击类型、预期要点。
- 大于 10MB 的文件用 Git LFS；样本中如有真实 IP 等敏感信息需先脱敏。

【通用规则】
- 先读必读文档和公共接口，再动手。直接执行，不需要等我确认计划；文档没写清的地方按最合理的方式实现，并记录到 README 的"设计决策"一节。
- 每次只做当前任务或分片，不并行开发其他任务。只修改本任务负责的目录。不得修改 dp/include/、schema/ 下的公共接口；接口不够用时，在 docs/interface-change/T13-短说明.md 写变更申请（原因、建议改法、影响的模块），代码里先用本模块内的适配层过渡。
- 依赖的模块还没合入时，按公共接口写桩或 mock，不要去实现别的任务的模块。
- 不得拷贝或链接 GPL 代码（Suricata、Wireshark/tshark、Linux 内核等），只能参考公开协议规范或 RFC 自行实现。新增第三方依赖要在 README 列出名称、版本和许可证，只允许 BSD/MIT/Apache/ISC，LGPL 必须动态链接。
- 代码注释、README、提交信息使用中文。
- 结束前必须做到：
  1. docs/任务拆解.md 中"质量门禁 / CI 必过项"在本地全部通过；
  2. 在 `tests/pcap/`（按协议与攻击类型分类）、清单文件 的 README.md 写清设计说明、已知限制、与需求编号的对照，以及进度记录（已完成、未完成、下一步）；
  3. 提交到本任务分支并创建 PR（仓库没有配置远程时只在本地提交）；
  4. 按提示词末尾的“会话收尾”更新 PROGRESS.md、创建 PR 并回复总结。

【会话收尾】
1. x86 与鲲鹏两边都运行 `tools/ci_local.sh`，结果均须为 0 FAIL；把两边汇总贴进 PR 描述。
2. 在同一个 PR 中更新 docs/PROGRESS.md 的状态行，并在“交接记录”顶部写明完成内容、未完成事项、接口变更申请和下一步。
3. 创建目标为 main 的 PR；不得自行合并。等待评审与用户合并后，再开下一个会话。
4. 回复用户 PR 链接、完成与验证摘要，以及下一个任务 ID 和提示词位置。
```

## T11 数据面公共接口（已完成，仅供返工参考）

| 串行序号 | 前一任务 | 当前任务 | 后一任务 | 依赖 | 会话数 | 分支 |
|---|---|---|---|---|---|---|
| 3 | T13 | T11 | T12 | T10 | 2 | `feature/T11-part1` |

**提示词（第 1 个会话）：**

```text
【会话开场】
1. 拉取最新 main：`git fetch origin main`，确认新分支基于 `origin/main`。
2. 阅读 docs/PROGRESS.md 的状态表和最新交接记录；上一个任务或分片的 PR 未合入 main 时，停止并告诉用户。
3. 阅读 docs/HANDOFF.md、docs/interfaces/、与当前任务相关的需求和实现方案章节。
4. 从最新 main 创建分支 `feature/T11-part1`；本任务的下一分片从 PROGRESS.md 的“下一步”继续。

你负责探针项目的任务 T11：数据面公共接口。

【项目背景】
你在参与"网络安全探针设备"的开发。这是商用闭源产品，旁路接入 100G 链路，完成收包、会话管理、协议解析、威胁检测、报文存储和可视化。
- 硬件：鲲鹏 920（ARM，2×48 核，2 个 NUMA，256GB 内存，openEuler 24.03，hns3 100G 网卡）和 x86 服务器，两种架构都要支持。
- 软件版本：DPDK 24.11 LTS（鲲鹏实装 24.11.3）；nDPI 6.0（LGPLv3，只允许动态链接）。
- 架构：数据面是自研 DPDK 程序（C11），每个 NUMA 运行一个独立实例；处理流程拆成统一接口的阶段，同一套代码支持 RTC（默认）和 pipeline 两类调度模式；控制面和 Web 后端用 Go，前端用 Vue3；离线处理（probe-offline）部署在 x86 上。
- 开发方式：按 docs/PROGRESS.md 的顺序逐个串行开发，每个会话完成一个任务或任务分片，通过 docs/HANDOFF.md 和 docs/PROGRESS.md 衔接。Web 暂缓，等待用户恢复；阶段 1 的四个 PR 合入 main 并冻结 T11/T12 后，才启动数据面序列。

【仓库与分支】
代码仓库：https://github.com/dayao307/probe
分支：feature/T11-part1。

必读文档：
- docs/需求文档.md：3 数据面处理需求（全章）；附录 A 数据字典
- docs/实现方案.md：3 数据面详细设计（全章）；4.2 在线规则分级；8 x86 与 ARM 双平台适配
- docs/任务拆解.md：T11 任务卡片、"质量门禁"一章

【任务范围】
阶段接口 `dp_stage`（RTC/pipeline 共用）、`pkt_meta`（mbuf 私有区）、`flow` 会话结构（256B 布局，标明每组字段的归属阶段，含在途报文计数）、`proto_parser` 接口、检测缓冲区描述、事件二进制格式、统计计数器块、配置对象与 RCU 发布约定、`mpm_*` 匹配接口、内存池/上限约定、日志宏

【依赖】
T10。依赖的模块未合入时，按公共接口写桩或 mock。

【交付物】
`dp/include/*.h`，附接口说明文档

【验收标准】
头文件能独立编译；每个接口附一个最小桩实现与单测；评审通过后冻结

【状态提醒】
该阶段任务已完成，仅供返工参考；不要重新启动已完成的工作。

【补充说明】
这是所有后续任务的"合同"，质量优先于速度：每个结构体写明字段含义、单位、字节序、生命周期和线程归属；为后续扩展预留字段。完成后由人工评审冻结，冻结后任何修改都走接口变更流程。

【分会话安排】
本任务计划分 2 个会话完成：
1. 阶段接口 dp_stage（RTC 与 pipeline 共用，见实现方案 3.1 节）、pkt_meta（mbuf 私有区）、flow 会话结构（256B，热字段在第一个缓存行，标明每组字段的归属阶段，含在途报文计数）、proto_parser 接口、检测缓冲区描述、mpm_* 接口、内存池与容量上限约定、日志宏
2. 事件二进制格式、统计计数器块、配置对象与 RCU 发布约定；每个接口的最小桩实现与单测；docs/interfaces.md 接口说明
每个会话只完成一个可独立合并的部分，使用 feature/<TID>-partN 分支；本会话完成第 1 部分后更新 PROGRESS.md 的下一步，PR 合入后再开下一会话。

【C 数据面约束】
- C11 + DPDK 24.11 LTS，meson 构建。x86_64 和 aarch64 都要编译通过，编译选项 -Wall -Wextra -Werror。没有 ARM 机器时用交叉编译 + qemu-user 运行单测。
- 热路径（Worker 逐包处理）禁止 malloc/free、锁、系统调用和日志打印。内存从 T11 定义的内存池或大页预分配；所有表和缓存都有容量上限，到达上限时走降级路径并计数，不能崩溃或无限增长。
- 跨核共享数据只用 C11 __atomic（acquire/release）或 DPDK 封装的原子接口，不能依赖 x86 的强内存序（鲲鹏是弱内存序）。结构体用 __rte_cache_aligned，热字段集中在第一个缓存行。
- 所有长度、偏移和计数使用前都做边界检查，禁止没有上限的循环和递归。
- 代码按 T11 的阶段接口（dp_stage）组织，不假设前后阶段在同一个核上运行（数据面同时支持 RTC 和 pipeline 调度）；只修改本阶段归属的会话字段，阶段之间只通过 pkt_meta 和会话指针传递数据。
- 多模和正则匹配一律通过 mpm_* 接口调用，不直接调用 Hyperscan/Vectorscan（T41 除外）。
- 测试要求：cmocka 单测；PCAP 回归（tests/pcap/ 输入 → JSON 期望输出逐字段比对）；ASan/UBSan；处理外部输入的代码必须有 libFuzzer harness；热路径代码附微基准（输出 ns/包 或 Gbps）。

【通用规则】
- 先读必读文档和公共接口，再动手。直接执行，不需要等我确认计划；文档没写清的地方按最合理的方式实现，并记录到 README 的"设计决策"一节。
- 每次只做当前任务或分片，不并行开发其他任务。只修改本任务负责的目录。不得修改 dp/include/、schema/ 下的公共接口；接口不够用时，在 docs/interface-change/T11-短说明.md 写变更申请（原因、建议改法、影响的模块），代码里先用本模块内的适配层过渡。
- 依赖的模块还没合入时，按公共接口写桩或 mock，不要去实现别的任务的模块。
- 不得拷贝或链接 GPL 代码（Suricata、Wireshark/tshark、Linux 内核等），只能参考公开协议规范或 RFC 自行实现。新增第三方依赖要在 README 列出名称、版本和许可证，只允许 BSD/MIT/Apache/ISC，LGPL 必须动态链接。
- 代码注释、README、提交信息使用中文。
- 结束前必须做到：
  1. docs/任务拆解.md 中"质量门禁 / CI 必过项"在本地全部通过；
  2. 在 `dp/include/*.h` 的 README.md 写清设计说明、已知限制、与需求编号的对照，以及进度记录（已完成、未完成、下一步）；
  3. 提交到本任务分支并创建 PR（仓库没有配置远程时只在本地提交）；
  4. 按提示词末尾的“会话收尾”更新 PROGRESS.md、创建 PR 并回复总结。

【会话收尾】
1. x86 与鲲鹏两边都运行 `tools/ci_local.sh`，结果均须为 0 FAIL；把两边汇总贴进 PR 描述。
2. 在同一个 PR 中更新 docs/PROGRESS.md 的状态行，并在“交接记录”顶部写明完成内容、未完成事项、接口变更申请和下一步。
3. 创建目标为 main 的 PR；不得自行合并。等待评审与用户合并后，再开下一个会话。
4. 回复用户 PR 链接、完成与验证摘要，以及下一个任务 ID 和提示词位置。
```

**续接提示词（第 2 个会话）：**

```text
【会话开场】
1. 拉取最新 main：`git fetch origin main`，确认新分支基于 `origin/main`。
2. 阅读 docs/PROGRESS.md 的状态表和最新交接记录；上一个任务或分片的 PR 未合入 main 时，停止并告诉用户。
3. 阅读 docs/HANDOFF.md、docs/interfaces/、与当前任务相关的需求和实现方案章节。
4. 从最新 main 创建分支 `feature/T11-part2`；本任务的下一分片从 PROGRESS.md 的“下一步”继续。

继续探针项目任务 T11（数据面公共接口）的第 2 部分：事件二进制格式、统计计数器块、配置对象与 RCU 发布约定；每个接口的最小桩实现与单测；docs/interfaces.md 接口说明
代码仓库：https://github.com/dayao307/probe。

本会话只做第 2 部分。先从 docs/PROGRESS.md 最新交接记录的“下一步”继续，并阅读 docs/AI开发提示词.md 中 T11 一节、本任务目录 的 README 进度和相关公共接口。

【会话收尾】
1. x86 与鲲鹏两边都运行 `tools/ci_local.sh`，结果均须为 0 FAIL；把两边汇总贴进 PR 描述。
2. 在同一个 PR 中更新 docs/PROGRESS.md 的状态行，并在“交接记录”顶部写明完成内容、未完成事项、接口变更申请和下一步。
3. 创建目标为 main 的 PR；不得自行合并。等待评审与用户合并后，再开下一个会话。
4. 回复用户 PR 链接、完成与验证摘要，以及下一个任务 ID 和提示词位置。
```

## T12 数据面 schema 与数据字典（已完成，仅供返工参考）

| 串行序号 | 前一任务 | 当前任务 | 后一任务 | 依赖 | 会话数 | 分支 |
|---|---|---|---|---|---|---|
| 4 | T11 | T12 | T20 | T10 | 1~2 | `feature/T12-part1` |

**提示词（第 1 个会话）：**

```text
【会话开场】
1. 拉取最新 main：`git fetch origin main`，确认新分支基于 `origin/main`。
2. 阅读 docs/PROGRESS.md 的状态表和最新交接记录；上一个任务或分片的 PR 未合入 main 时，停止并告诉用户。
3. 阅读 docs/HANDOFF.md、docs/interfaces/、与当前任务相关的需求和实现方案章节。
4. 从最新 main 创建分支 `feature/T12-part1`；本任务的下一分片从 PROGRESS.md 的“下一步”继续。

你负责探针项目的任务 T12：数据面 schema 与数据字典。

【项目背景】
你在参与"网络安全探针设备"的开发。这是商用闭源产品，旁路接入 100G 链路，完成收包、会话管理、协议解析、威胁检测、报文存储和可视化。
- 硬件：鲲鹏 920（ARM，2×48 核，2 个 NUMA，256GB 内存，openEuler 24.03，hns3 100G 网卡）和 x86 服务器，两种架构都要支持。
- 软件版本：DPDK 24.11 LTS（鲲鹏实装 24.11.3）；nDPI 6.0（LGPLv3，只允许动态链接）。
- 架构：数据面是自研 DPDK 程序（C11），每个 NUMA 运行一个独立实例；处理流程拆成统一接口的阶段，同一套代码支持 RTC（默认）和 pipeline 两类调度模式；控制面和 Web 后端用 Go，前端用 Vue3；离线处理（probe-offline）部署在 x86 上。
- 开发方式：按 docs/PROGRESS.md 的顺序逐个串行开发，每个会话完成一个任务或任务分片，通过 docs/HANDOFF.md 和 docs/PROGRESS.md 衔接。Web 暂缓，等待用户恢复；阶段 1 的四个 PR 合入 main 并冻结 T11/T12 后，才启动数据面序列。

【仓库与分支】
代码仓库：https://github.com/dayao307/probe
分支：feature/T12-part1。

必读文档：
- docs/需求文档.md：3.11 数据输出；3.15 数据面与控制面接口；附录 A 数据字典
- docs/实现方案.md：3.12 输出（DP-OUT）；附录 A 数据字典
- docs/任务拆解.md：T12 任务卡片、"质量门禁"一章

【任务范围】
当前只做数据面部分：数据字典 YAML 单一来源（覆盖附录 A.1~A.6）；生成 C/Go 结构、ClickHouse DDL、CSV 列序、Avro/Protobuf schema 和数据字典文档。TS 类型、OpenAPI 和 PostgreSQL 表结构随 Web 一起暂缓

【依赖】
T10。依赖的模块未合入时，按公共接口写桩或 mock。

【交付物】
`schema/` 目录及生成脚本

【验收标准】
生成物可重复生成并通过检查；C/Go 结构、ClickHouse DDL、CSV、Avro/Protobuf 与字典文档齐全

【状态提醒】
该阶段任务已完成，仅供返工参考；不要重新启动已完成的工作。

【补充说明】
当前只做数据面部分：字段 YAML、C/Go 结构、ClickHouse DDL、CSV、Avro/Protobuf。TS 类型、OpenAPI 和 PostgreSQL 表结构随 Web 一起暂缓；fields.yaml 是唯一字段源，话单字段按需求文档 3.16 节和附录 A.1~A.6 定义。

【分会话安排】
本任务计划分 2 个会话完成：
1. 数据面数据字典单一来源 schema/fields.yaml（覆盖附录 A.1~A.6），生成 C 事件字段、Go 结构体和 ClickHouse DDL
2. 生成 CSV 列序、Avro/Protobuf schema 与数据字典文档，并提供可重复生成与检查
每个会话只完成一个可独立合并的部分，使用 feature/<TID>-partN 分支；本会话完成第 1 部分后更新 PROGRESS.md 的下一步，PR 合入后再开下一会话。

【C 数据面约束】
- C11 + DPDK 24.11 LTS，meson 构建。x86_64 和 aarch64 都要编译通过，编译选项 -Wall -Wextra -Werror。没有 ARM 机器时用交叉编译 + qemu-user 运行单测。
- 热路径（Worker 逐包处理）禁止 malloc/free、锁、系统调用和日志打印。内存从 T11 定义的内存池或大页预分配；所有表和缓存都有容量上限，到达上限时走降级路径并计数，不能崩溃或无限增长。
- 跨核共享数据只用 C11 __atomic（acquire/release）或 DPDK 封装的原子接口，不能依赖 x86 的强内存序（鲲鹏是弱内存序）。结构体用 __rte_cache_aligned，热字段集中在第一个缓存行。
- 所有长度、偏移和计数使用前都做边界检查，禁止没有上限的循环和递归。
- 代码按 T11 的阶段接口（dp_stage）组织，不假设前后阶段在同一个核上运行（数据面同时支持 RTC 和 pipeline 调度）；只修改本阶段归属的会话字段，阶段之间只通过 pkt_meta 和会话指针传递数据。
- 多模和正则匹配一律通过 mpm_* 接口调用，不直接调用 Hyperscan/Vectorscan（T41 除外）。
- 测试要求：cmocka 单测；PCAP 回归（tests/pcap/ 输入 → JSON 期望输出逐字段比对）；ASan/UBSan；处理外部输入的代码必须有 libFuzzer harness；热路径代码附微基准（输出 ns/包 或 Gbps）。

【通用规则】
- 先读必读文档和公共接口，再动手。直接执行，不需要等我确认计划；文档没写清的地方按最合理的方式实现，并记录到 README 的"设计决策"一节。
- 每次只做当前任务或分片，不并行开发其他任务。只修改本任务负责的目录。不得修改 dp/include/、schema/ 下的公共接口；接口不够用时，在 docs/interface-change/T12-短说明.md 写变更申请（原因、建议改法、影响的模块），代码里先用本模块内的适配层过渡。
- 依赖的模块还没合入时，按公共接口写桩或 mock，不要去实现别的任务的模块。
- 不得拷贝或链接 GPL 代码（Suricata、Wireshark/tshark、Linux 内核等），只能参考公开协议规范或 RFC 自行实现。新增第三方依赖要在 README 列出名称、版本和许可证，只允许 BSD/MIT/Apache/ISC，LGPL 必须动态链接。
- 代码注释、README、提交信息使用中文。
- 结束前必须做到：
  1. docs/任务拆解.md 中"质量门禁 / CI 必过项"在本地全部通过；
  2. 在 `schema/` 目录及生成脚本 的 README.md 写清设计说明、已知限制、与需求编号的对照，以及进度记录（已完成、未完成、下一步）；
  3. 提交到本任务分支并创建 PR（仓库没有配置远程时只在本地提交）；
  4. 按提示词末尾的“会话收尾”更新 PROGRESS.md、创建 PR 并回复总结。

【会话收尾】
1. x86 与鲲鹏两边都运行 `tools/ci_local.sh`，结果均须为 0 FAIL；把两边汇总贴进 PR 描述。
2. 在同一个 PR 中更新 docs/PROGRESS.md 的状态行，并在“交接记录”顶部写明完成内容、未完成事项、接口变更申请和下一步。
3. 创建目标为 main 的 PR；不得自行合并。等待评审与用户合并后，再开下一个会话。
4. 回复用户 PR 链接、完成与验证摘要，以及下一个任务 ID 和提示词位置。
```

**续接提示词（第 2 个会话）：**

```text
【会话开场】
1. 拉取最新 main：`git fetch origin main`，确认新分支基于 `origin/main`。
2. 阅读 docs/PROGRESS.md 的状态表和最新交接记录；上一个任务或分片的 PR 未合入 main 时，停止并告诉用户。
3. 阅读 docs/HANDOFF.md、docs/interfaces/、与当前任务相关的需求和实现方案章节。
4. 从最新 main 创建分支 `feature/T12-part2`；本任务的下一分片从 PROGRESS.md 的“下一步”继续。

继续探针项目任务 T12（数据面 schema 与数据字典）的第 2 部分：生成 CSV 列序、Avro/Protobuf schema 与数据字典文档，并提供可重复生成与检查
代码仓库：https://github.com/dayao307/probe。

本会话只做第 2 部分。先从 docs/PROGRESS.md 最新交接记录的“下一步”继续，并阅读 docs/AI开发提示词.md 中 T12 一节、本任务目录 的 README 进度和相关公共接口。

【会话收尾】
1. x86 与鲲鹏两边都运行 `tools/ci_local.sh`，结果均须为 0 FAIL；把两边汇总贴进 PR 描述。
2. 在同一个 PR 中更新 docs/PROGRESS.md 的状态行，并在“交接记录”顶部写明完成内容、未完成事项、接口变更申请和下一步。
3. 创建目标为 main 的 PR；不得自行合并。等待评审与用户合并后，再开下一个会话。
4. 回复用户 PR 链接、完成与验证摘要，以及下一个任务 ID 和提示词位置。
```

# 阶段 2：数据面基础（串行）

## T20 dp/core 与 dp/io

| 串行序号 | 前一任务 | 当前任务 | 后一任务 | 依赖 | 会话数 | 分支 |
|---|---|---|---|---|---|---|
| 5 | 阶段 1 收口并冻结 T11/T12 | T20 | T21 | T11、T12 | 3~4 | `feature/T20-part1` |

**提示词（第 1 个会话）：**

```text
【会话开场】
1. 拉取最新 main：`git fetch origin main`，确认新分支基于 `origin/main`。
2. 阅读 docs/PROGRESS.md 的状态表和最新交接记录；上一个任务或分片的 PR 未合入 main 时，停止并告诉用户。
3. 阅读 docs/HANDOFF.md、docs/interfaces/、与当前任务相关的需求和实现方案章节。
4. 从最新 main 创建分支 `feature/T20-part1`；本任务的下一分片从 PROGRESS.md 的“下一步”继续。

你负责探针项目的任务 T20：dp/core 与 dp/io。

【项目背景】
你在参与"网络安全探针设备"的开发。这是商用闭源产品，旁路接入 100G 链路，完成收包、会话管理、协议解析、威胁检测、报文存储和可视化。
- 硬件：鲲鹏 920（ARM，2×48 核，2 个 NUMA，256GB 内存，openEuler 24.03，hns3 100G 网卡）和 x86 服务器，两种架构都要支持。
- 软件版本：DPDK 24.11 LTS（鲲鹏实装 24.11.3）；nDPI 6.0（LGPLv3，只允许动态链接）。
- 架构：数据面是自研 DPDK 程序（C11），每个 NUMA 运行一个独立实例；处理流程拆成统一接口的阶段，同一套代码支持 RTC（默认）和 pipeline 两类调度模式；控制面和 Web 后端用 Go，前端用 Vue3；离线处理（probe-offline）部署在 x86 上。
- 开发方式：按 docs/PROGRESS.md 的顺序逐个串行开发，每个会话完成一个任务或任务分片，通过 docs/HANDOFF.md 和 docs/PROGRESS.md 衔接。Web 暂缓，等待用户恢复；阶段 1 的四个 PR 合入 main 并冻结 T11/T12 后，才启动数据面序列。

【仓库与分支】
代码仓库：https://github.com/dayao307/probe
分支：feature/T20-part1。

必读文档：
- docs/需求文档.md：3.1 报文接入；3.13 可靠性与过载保护；3.15 数据面与控制面接口
- docs/实现方案.md：3.1 线程模型；3.2 核分配；3.3 内存规划；3.4 报文接入（DP-IN）；3.14 配置热更新与数据面接口（DP-IF）；3.15 可靠性与过载保护（DP-REL）
- docs/任务拆解.md：T20 任务卡片、"质量门禁"一章
- 公共接口（只读）：dp/include/*.h、schema/fields.yaml

【任务范围】
EAL 初始化与 NUMA 实例；端口配置（RSS 对称密钥、双口相同 RETA、Jumbo、多段 mbuf）；lcore 角色分配；阶段化调度层（RTC / 两级 / 三级 pipeline，启动时按配置选择；级间 rte_ring、软件对称哈希分发、反压、在途会话保护）；RCU 配置切换；管理线程（Unix Socket、统计汇总、心跳）；过载检测与分级降级；probe-cli 基础命令；`net_pcap` 虚拟口支持（供离线与 CI 使用）

【依赖】
T11、T12。依赖的模块未合入时，按公共接口写桩或 mock。

【交付物】
`dp/core`、`dp/io`、`tools/probe-cli`

【验收标准】
用 `net_pcap` 口跑通"收包→计数→退出"；同一 PCAP 在三种调度模式下输出一致；RTC 模式调度开销 < 3%（微基准）；配置热切换单测；降级状态机单测

【补充说明】
网卡能力（RSS 函数、rte_flow、时间戳）在启动时探测，缺失时走软件后备。CI 中一律用 net_pcap 口运行，不依赖真实网卡。调度模式由配置 dataplane.sched_mode（rtc/pipeline2/pipeline3）在启动时选择，各模式核划分见实现方案 3.2 节。

【分会话安排】
本任务计划分 4 个会话完成：
1. EAL 初始化与按 NUMA 实例化（--file-prefix）、端口配置（对称 RSS 密钥、双口相同 RETA、Jumbo、多段 mbuf）、lcore 角色分配、net_pcap 虚拟口、RTC 模式调度（按 dp_stage 数组依次调用，批量 32 个）
2. pipeline 调度：两级（RX 核软件对称哈希分发 → Worker）、三级（RX → 会话核 → 检测核池）；级间 rte_ring、水位与反压、在途报文计数与 QSBR 延迟回收；三种模式输出一致性测试与调度开销微基准
3. RCU 配置切换、管理线程（Unix Socket 控制协议、统计汇总、心跳）
4. 过载检测与分级降级状态机、probe-cli 基础命令（状态、统计、配置加载）
每个会话只完成一个可独立合并的部分，使用 feature/<TID>-partN 分支；本会话完成第 1 部分后更新 PROGRESS.md 的下一步，PR 合入后再开下一会话。

【C 数据面约束】
- C11 + DPDK 24.11 LTS，meson 构建。x86_64 和 aarch64 都要编译通过，编译选项 -Wall -Wextra -Werror。没有 ARM 机器时用交叉编译 + qemu-user 运行单测。
- 热路径（Worker 逐包处理）禁止 malloc/free、锁、系统调用和日志打印。内存从 T11 定义的内存池或大页预分配；所有表和缓存都有容量上限，到达上限时走降级路径并计数，不能崩溃或无限增长。
- 跨核共享数据只用 C11 __atomic（acquire/release）或 DPDK 封装的原子接口，不能依赖 x86 的强内存序（鲲鹏是弱内存序）。结构体用 __rte_cache_aligned，热字段集中在第一个缓存行。
- 所有长度、偏移和计数使用前都做边界检查，禁止没有上限的循环和递归。
- 代码按 T11 的阶段接口（dp_stage）组织，不假设前后阶段在同一个核上运行（数据面同时支持 RTC 和 pipeline 调度）；只修改本阶段归属的会话字段，阶段之间只通过 pkt_meta 和会话指针传递数据。
- 多模和正则匹配一律通过 mpm_* 接口调用，不直接调用 Hyperscan/Vectorscan（T41 除外）。
- 测试要求：cmocka 单测；PCAP 回归（tests/pcap/ 输入 → JSON 期望输出逐字段比对）；ASan/UBSan；处理外部输入的代码必须有 libFuzzer harness；热路径代码附微基准（输出 ns/包 或 Gbps）。

【通用规则】
- 先读必读文档和公共接口，再动手。直接执行，不需要等我确认计划；文档没写清的地方按最合理的方式实现，并记录到 README 的"设计决策"一节。
- 每次只做当前任务或分片，不并行开发其他任务。只修改本任务负责的目录。不得修改 dp/include/、schema/ 下的公共接口；接口不够用时，在 docs/interface-change/T20-短说明.md 写变更申请（原因、建议改法、影响的模块），代码里先用本模块内的适配层过渡。
- 依赖的模块还没合入时，按公共接口写桩或 mock，不要去实现别的任务的模块。
- 不得拷贝或链接 GPL 代码（Suricata、Wireshark/tshark、Linux 内核等），只能参考公开协议规范或 RFC 自行实现。新增第三方依赖要在 README 列出名称、版本和许可证，只允许 BSD/MIT/Apache/ISC，LGPL 必须动态链接。
- 代码注释、README、提交信息使用中文。
- 结束前必须做到：
  1. docs/任务拆解.md 中"质量门禁 / CI 必过项"在本地全部通过；
  2. 在 dp/core、dp/io、tools/probe-cli 的 README.md 写清设计说明、已知限制、与需求编号的对照，以及进度记录（已完成、未完成、下一步）；
  3. 提交到本任务分支并创建 PR（仓库没有配置远程时只在本地提交）；
  4. 按提示词末尾的“会话收尾”更新 PROGRESS.md、创建 PR 并回复总结。

【会话收尾】
1. x86 与鲲鹏两边都运行 `tools/ci_local.sh`，结果均须为 0 FAIL；把两边汇总贴进 PR 描述。
2. 在同一个 PR 中更新 docs/PROGRESS.md 的状态行，并在“交接记录”顶部写明完成内容、未完成事项、接口变更申请和下一步。
3. 创建目标为 main 的 PR；不得自行合并。等待评审与用户合并后，再开下一个会话。
4. 回复用户 PR 链接、完成与验证摘要，以及下一个任务 ID 和提示词位置。
```

**续接提示词（第 2 个会话）：**

```text
【会话开场】
1. 拉取最新 main：`git fetch origin main`，确认新分支基于 `origin/main`。
2. 阅读 docs/PROGRESS.md 的状态表和最新交接记录；上一个任务或分片的 PR 未合入 main 时，停止并告诉用户。
3. 阅读 docs/HANDOFF.md、docs/interfaces/、与当前任务相关的需求和实现方案章节。
4. 从最新 main 创建分支 `feature/T20-part2`；本任务的下一分片从 PROGRESS.md 的“下一步”继续。

继续探针项目任务 T20（dp/core 与 dp/io）的第 2 部分：pipeline 调度：两级（RX 核软件对称哈希分发 → Worker）、三级（RX → 会话核 → 检测核池）；级间 rte_ring、水位与反压、在途报文计数与 QSBR 延迟回收；三种模式输出一致性测试与调度开销微基准
代码仓库：https://github.com/dayao307/probe。

本会话只做第 2 部分。先从 docs/PROGRESS.md 最新交接记录的“下一步”继续，并阅读 docs/AI开发提示词.md 中 T20 一节、dp/core、dp/io、tools/probe-cli 的 README 进度和相关公共接口。

【会话收尾】
1. x86 与鲲鹏两边都运行 `tools/ci_local.sh`，结果均须为 0 FAIL；把两边汇总贴进 PR 描述。
2. 在同一个 PR 中更新 docs/PROGRESS.md 的状态行，并在“交接记录”顶部写明完成内容、未完成事项、接口变更申请和下一步。
3. 创建目标为 main 的 PR；不得自行合并。等待评审与用户合并后，再开下一个会话。
4. 回复用户 PR 链接、完成与验证摘要，以及下一个任务 ID 和提示词位置。
```

**续接提示词（第 3 个会话）：**

```text
【会话开场】
1. 拉取最新 main：`git fetch origin main`，确认新分支基于 `origin/main`。
2. 阅读 docs/PROGRESS.md 的状态表和最新交接记录；上一个任务或分片的 PR 未合入 main 时，停止并告诉用户。
3. 阅读 docs/HANDOFF.md、docs/interfaces/、与当前任务相关的需求和实现方案章节。
4. 从最新 main 创建分支 `feature/T20-part3`；本任务的下一分片从 PROGRESS.md 的“下一步”继续。

继续探针项目任务 T20（dp/core 与 dp/io）的第 3 部分：RCU 配置切换、管理线程（Unix Socket 控制协议、统计汇总、心跳）
代码仓库：https://github.com/dayao307/probe。

本会话只做第 3 部分。先从 docs/PROGRESS.md 最新交接记录的“下一步”继续，并阅读 docs/AI开发提示词.md 中 T20 一节、dp/core、dp/io、tools/probe-cli 的 README 进度和相关公共接口。

【会话收尾】
1. x86 与鲲鹏两边都运行 `tools/ci_local.sh`，结果均须为 0 FAIL；把两边汇总贴进 PR 描述。
2. 在同一个 PR 中更新 docs/PROGRESS.md 的状态行，并在“交接记录”顶部写明完成内容、未完成事项、接口变更申请和下一步。
3. 创建目标为 main 的 PR；不得自行合并。等待评审与用户合并后，再开下一个会话。
4. 回复用户 PR 链接、完成与验证摘要，以及下一个任务 ID 和提示词位置。
```

**续接提示词（第 4 个会话）：**

```text
【会话开场】
1. 拉取最新 main：`git fetch origin main`，确认新分支基于 `origin/main`。
2. 阅读 docs/PROGRESS.md 的状态表和最新交接记录；上一个任务或分片的 PR 未合入 main 时，停止并告诉用户。
3. 阅读 docs/HANDOFF.md、docs/interfaces/、与当前任务相关的需求和实现方案章节。
4. 从最新 main 创建分支 `feature/T20-part4`；本任务的下一分片从 PROGRESS.md 的“下一步”继续。

继续探针项目任务 T20（dp/core 与 dp/io）的第 4 部分：过载检测与分级降级状态机、probe-cli 基础命令（状态、统计、配置加载）
代码仓库：https://github.com/dayao307/probe。

本会话只做第 4 部分。先从 docs/PROGRESS.md 最新交接记录的“下一步”继续，并阅读 docs/AI开发提示词.md 中 T20 一节、dp/core、dp/io、tools/probe-cli 的 README 进度和相关公共接口。

【会话收尾】
1. x86 与鲲鹏两边都运行 `tools/ci_local.sh`，结果均须为 0 FAIL；把两边汇总贴进 PR 描述。
2. 在同一个 PR 中更新 docs/PROGRESS.md 的状态行，并在“交接记录”顶部写明完成内容、未完成事项、接口变更申请和下一步。
3. 创建目标为 main 的 PR；不得自行合并。等待评审与用户合并后，再开下一个会话。
4. 回复用户 PR 链接、完成与验证摘要，以及下一个任务 ID 和提示词位置。
```

## T21 dp/decode

| 串行序号 | 前一任务 | 当前任务 | 后一任务 | 依赖 | 会话数 | 分支 |
|---|---|---|---|---|---|---|
| 6 | T20 | T21 | T22 | T11 | 2 | `feature/T21-part1` |

**提示词（第 1 个会话）：**

```text
【会话开场】
1. 拉取最新 main：`git fetch origin main`，确认新分支基于 `origin/main`。
2. 阅读 docs/PROGRESS.md 的状态表和最新交接记录；上一个任务或分片的 PR 未合入 main 时，停止并告诉用户。
3. 阅读 docs/HANDOFF.md、docs/interfaces/、与当前任务相关的需求和实现方案章节。
4. 从最新 main 创建分支 `feature/T21-part1`；本任务的下一分片从 PROGRESS.md 的“下一步”继续。

你负责探针项目的任务 T21：dp/decode。

【项目背景】
你在参与"网络安全探针设备"的开发。这是商用闭源产品，旁路接入 100G 链路，完成收包、会话管理、协议解析、威胁检测、报文存储和可视化。
- 硬件：鲲鹏 920（ARM，2×48 核，2 个 NUMA，256GB 内存，openEuler 24.03，hns3 100G 网卡）和 x86 服务器，两种架构都要支持。
- 软件版本：DPDK 24.11 LTS（鲲鹏实装 24.11.3）；nDPI 6.0（LGPLv3，只允许动态链接）。
- 架构：数据面是自研 DPDK 程序（C11），每个 NUMA 运行一个独立实例；处理流程拆成统一接口的阶段，同一套代码支持 RTC（默认）和 pipeline 两类调度模式；控制面和 Web 后端用 Go，前端用 Vue3；离线处理（probe-offline）部署在 x86 上。
- 开发方式：按 docs/PROGRESS.md 的顺序逐个串行开发，每个会话完成一个任务或任务分片，通过 docs/HANDOFF.md 和 docs/PROGRESS.md 衔接。Web 暂缓，等待用户恢复；阶段 1 的四个 PR 合入 main 并冻结 T11/T12 后，才启动数据面序列。

【仓库与分支】
代码仓库：https://github.com/dayao307/probe
分支：feature/T21-part1。

必读文档：
- docs/需求文档.md：3.2 报文预处理
- docs/实现方案.md：3.5 预处理（DP-PRE）
- docs/任务拆解.md：T21 任务卡片、"质量门禁"一章
- 公共接口（只读）：dp/include/*.h、schema/fields.yaml

【任务范围】
L2（VLAN/QinQ/MPLS/PPPoE）、IPv4/IPv6（含扩展头）、TCP/UDP/ICMP/SCTP；隧道解封装（GRE/ERSPAN/VXLAN/GTP-U/IPinIP/Geneve，最多 8 层）；IP 分片重组与重叠检测；去重；校验和标志；隧道流量按内层五元组重分发

【依赖】
T11。依赖的模块未合入时，按公共接口写桩或 mock。

【交付物】
`dp/decode`

【验收标准】
每种封装各有回归用例；分片重叠产生逃逸事件；libFuzzer 运行 1 小时无崩溃

【补充说明】
所有解析必须做长度检查，畸形报文计入对应丢弃计数而不是崩溃。分片重组表每 Worker 独立，容量和超时可配。

【分会话安排】
本任务计划分 2 个会话完成：
1. L2（VLAN/QinQ/MPLS/PPPoE）、IPv4/IPv6（含扩展头）、TCP/UDP/ICMP/SCTP 解析，去重，校验和标志
2. 隧道解封装（GRE/ERSPAN/VXLAN/GTP-U/IPinIP/Geneve，最多 8 层）、IP 分片重组与重叠检测（逃逸事件）、隧道流量按内层五元组重分发
每个会话只完成一个可独立合并的部分，使用 feature/<TID>-partN 分支；本会话完成第 1 部分后更新 PROGRESS.md 的下一步，PR 合入后再开下一会话。

【C 数据面约束】
- C11 + DPDK 24.11 LTS，meson 构建。x86_64 和 aarch64 都要编译通过，编译选项 -Wall -Wextra -Werror。没有 ARM 机器时用交叉编译 + qemu-user 运行单测。
- 热路径（Worker 逐包处理）禁止 malloc/free、锁、系统调用和日志打印。内存从 T11 定义的内存池或大页预分配；所有表和缓存都有容量上限，到达上限时走降级路径并计数，不能崩溃或无限增长。
- 跨核共享数据只用 C11 __atomic（acquire/release）或 DPDK 封装的原子接口，不能依赖 x86 的强内存序（鲲鹏是弱内存序）。结构体用 __rte_cache_aligned，热字段集中在第一个缓存行。
- 所有长度、偏移和计数使用前都做边界检查，禁止没有上限的循环和递归。
- 代码按 T11 的阶段接口（dp_stage）组织，不假设前后阶段在同一个核上运行（数据面同时支持 RTC 和 pipeline 调度）；只修改本阶段归属的会话字段，阶段之间只通过 pkt_meta 和会话指针传递数据。
- 多模和正则匹配一律通过 mpm_* 接口调用，不直接调用 Hyperscan/Vectorscan（T41 除外）。
- 测试要求：cmocka 单测；PCAP 回归（tests/pcap/ 输入 → JSON 期望输出逐字段比对）；ASan/UBSan；处理外部输入的代码必须有 libFuzzer harness；热路径代码附微基准（输出 ns/包 或 Gbps）。

【通用规则】
- 先读必读文档和公共接口，再动手。直接执行，不需要等我确认计划；文档没写清的地方按最合理的方式实现，并记录到 README 的"设计决策"一节。
- 每次只做当前任务或分片，不并行开发其他任务。只修改本任务负责的目录。不得修改 dp/include/、schema/ 下的公共接口；接口不够用时，在 docs/interface-change/T21-短说明.md 写变更申请（原因、建议改法、影响的模块），代码里先用本模块内的适配层过渡。
- 依赖的模块还没合入时，按公共接口写桩或 mock，不要去实现别的任务的模块。
- 不得拷贝或链接 GPL 代码（Suricata、Wireshark/tshark、Linux 内核等），只能参考公开协议规范或 RFC 自行实现。新增第三方依赖要在 README 列出名称、版本和许可证，只允许 BSD/MIT/Apache/ISC，LGPL 必须动态链接。
- 代码注释、README、提交信息使用中文。
- 结束前必须做到：
  1. docs/任务拆解.md 中"质量门禁 / CI 必过项"在本地全部通过；
  2. 在 dp/decode 的 README.md 写清设计说明、已知限制、与需求编号的对照，以及进度记录（已完成、未完成、下一步）；
  3. 提交到本任务分支并创建 PR（仓库没有配置远程时只在本地提交）；
  4. 按提示词末尾的“会话收尾”更新 PROGRESS.md、创建 PR 并回复总结。

【会话收尾】
1. x86 与鲲鹏两边都运行 `tools/ci_local.sh`，结果均须为 0 FAIL；把两边汇总贴进 PR 描述。
2. 在同一个 PR 中更新 docs/PROGRESS.md 的状态行，并在“交接记录”顶部写明完成内容、未完成事项、接口变更申请和下一步。
3. 创建目标为 main 的 PR；不得自行合并。等待评审与用户合并后，再开下一个会话。
4. 回复用户 PR 链接、完成与验证摘要，以及下一个任务 ID 和提示词位置。
```

**续接提示词（第 2 个会话）：**

```text
【会话开场】
1. 拉取最新 main：`git fetch origin main`，确认新分支基于 `origin/main`。
2. 阅读 docs/PROGRESS.md 的状态表和最新交接记录；上一个任务或分片的 PR 未合入 main 时，停止并告诉用户。
3. 阅读 docs/HANDOFF.md、docs/interfaces/、与当前任务相关的需求和实现方案章节。
4. 从最新 main 创建分支 `feature/T21-part2`；本任务的下一分片从 PROGRESS.md 的“下一步”继续。

继续探针项目任务 T21（dp/decode）的第 2 部分：隧道解封装（GRE/ERSPAN/VXLAN/GTP-U/IPinIP/Geneve，最多 8 层）、IP 分片重组与重叠检测（逃逸事件）、隧道流量按内层五元组重分发
代码仓库：https://github.com/dayao307/probe。

本会话只做第 2 部分。先从 docs/PROGRESS.md 最新交接记录的“下一步”继续，并阅读 docs/AI开发提示词.md 中 T21 一节、dp/decode 的 README 进度和相关公共接口。

【会话收尾】
1. x86 与鲲鹏两边都运行 `tools/ci_local.sh`，结果均须为 0 FAIL；把两边汇总贴进 PR 描述。
2. 在同一个 PR 中更新 docs/PROGRESS.md 的状态行，并在“交接记录”顶部写明完成内容、未完成事项、接口变更申请和下一步。
3. 创建目标为 main 的 PR；不得自行合并。等待评审与用户合并后，再开下一个会话。
4. 回复用户 PR 链接、完成与验证摘要，以及下一个任务 ID 和提示词位置。
```

## T22 dp/flow 会话管理

| 串行序号 | 前一任务 | 当前任务 | 后一任务 | 依赖 | 会话数 | 分支 |
|---|---|---|---|---|---|---|
| 7 | T21 | T22 | T23 | T11 | 2 | `feature/T22-part1` |

**提示词（第 1 个会话）：**

```text
【会话开场】
1. 拉取最新 main：`git fetch origin main`，确认新分支基于 `origin/main`。
2. 阅读 docs/PROGRESS.md 的状态表和最新交接记录；上一个任务或分片的 PR 未合入 main 时，停止并告诉用户。
3. 阅读 docs/HANDOFF.md、docs/interfaces/、与当前任务相关的需求和实现方案章节。
4. 从最新 main 创建分支 `feature/T22-part1`；本任务的下一分片从 PROGRESS.md 的“下一步”继续。

你负责探针项目的任务 T22：dp/flow 会话管理。

【项目背景】
你在参与"网络安全探针设备"的开发。这是商用闭源产品，旁路接入 100G 链路，完成收包、会话管理、协议解析、威胁检测、报文存储和可视化。
- 硬件：鲲鹏 920（ARM，2×48 核，2 个 NUMA，256GB 内存，openEuler 24.03，hns3 100G 网卡）和 x86 服务器，两种架构都要支持。
- 软件版本：DPDK 24.11 LTS（鲲鹏实装 24.11.3）；nDPI 6.0（LGPLv3，只允许动态链接）。
- 架构：数据面是自研 DPDK 程序（C11），每个 NUMA 运行一个独立实例；处理流程拆成统一接口的阶段，同一套代码支持 RTC（默认）和 pipeline 两类调度模式；控制面和 Web 后端用 Go，前端用 Vue3；离线处理（probe-offline）部署在 x86 上。
- 开发方式：按 docs/PROGRESS.md 的顺序逐个串行开发，每个会话完成一个任务或任务分片，通过 docs/HANDOFF.md 和 docs/PROGRESS.md 衔接。Web 暂缓，等待用户恢复；阶段 1 的四个 PR 合入 main 并冻结 T11/T12 后，才启动数据面序列。

【仓库与分支】
代码仓库：https://github.com/dayao307/probe
分支：feature/T22-part1。

必读文档：
- docs/需求文档.md：3.4 流表与会话管理
- docs/实现方案.md：3.7 流表与会话管理（DP-FLOW）；3.3 内存规划
- docs/任务拆解.md：T22 任务卡片、"质量门禁"一章
- 公共接口（只读）：dp/include/*.h、schema/fields.yaml

【任务范围】
每 Worker 流表（rte_hash 批量查找 + 预取）、规范化双向键、分层时间轮老化、TCP 状态机、RTT/重传/乱序统计、流表满淘汰、单源新建限速；session_id 生成；会话话单（统一释放出口 `flow_release()` 发出最终话单，一次且仅一次；长连接中间话单，字段按需求文档附录 A.2）

【依赖】
T11。依赖的模块未合入时，按公共接口写桩或 mock。

【交付物】
`dp/flow`（会话部分）

【验收标准】
1000 万会话插入/查找/老化单测；会话话单字段与期望输出一致；任意结束方式（含淘汰、停止冲刷）下结束会话数 = 最终会话话单数

【补充说明】
流表按每 NUMA 2000 万会话设计，会话结构使用 T11 的 flow 布局，内存从大页内存池预分配。

【分会话安排】
本任务计划分 2 个会话完成：
1. 每 Worker 流表（rte_hash 批量查找 + 预取）、规范化双向键、分层时间轮老化、流表满淘汰、单源新建限速
2. TCP 状态机、RTT/重传/乱序统计、session_id 生成、会话话单（统一释放出口 flow_release() 发出最终话单，一次且仅一次；长连接中间话单），字段按 schema/fields.yaml 与需求文档附录 A.2
每个会话只完成一个可独立合并的部分，使用 feature/<TID>-partN 分支；本会话完成第 1 部分后更新 PROGRESS.md 的下一步，PR 合入后再开下一会话。

【C 数据面约束】
- C11 + DPDK 24.11 LTS，meson 构建。x86_64 和 aarch64 都要编译通过，编译选项 -Wall -Wextra -Werror。没有 ARM 机器时用交叉编译 + qemu-user 运行单测。
- 热路径（Worker 逐包处理）禁止 malloc/free、锁、系统调用和日志打印。内存从 T11 定义的内存池或大页预分配；所有表和缓存都有容量上限，到达上限时走降级路径并计数，不能崩溃或无限增长。
- 跨核共享数据只用 C11 __atomic（acquire/release）或 DPDK 封装的原子接口，不能依赖 x86 的强内存序（鲲鹏是弱内存序）。结构体用 __rte_cache_aligned，热字段集中在第一个缓存行。
- 所有长度、偏移和计数使用前都做边界检查，禁止没有上限的循环和递归。
- 代码按 T11 的阶段接口（dp_stage）组织，不假设前后阶段在同一个核上运行（数据面同时支持 RTC 和 pipeline 调度）；只修改本阶段归属的会话字段，阶段之间只通过 pkt_meta 和会话指针传递数据。
- 多模和正则匹配一律通过 mpm_* 接口调用，不直接调用 Hyperscan/Vectorscan（T41 除外）。
- 测试要求：cmocka 单测；PCAP 回归（tests/pcap/ 输入 → JSON 期望输出逐字段比对）；ASan/UBSan；处理外部输入的代码必须有 libFuzzer harness；热路径代码附微基准（输出 ns/包 或 Gbps）。

【通用规则】
- 先读必读文档和公共接口，再动手。直接执行，不需要等我确认计划；文档没写清的地方按最合理的方式实现，并记录到 README 的"设计决策"一节。
- 每次只做当前任务或分片，不并行开发其他任务。只修改本任务负责的目录。不得修改 dp/include/、schema/ 下的公共接口；接口不够用时，在 docs/interface-change/T22-短说明.md 写变更申请（原因、建议改法、影响的模块），代码里先用本模块内的适配层过渡。
- 依赖的模块还没合入时，按公共接口写桩或 mock，不要去实现别的任务的模块。
- 不得拷贝或链接 GPL 代码（Suricata、Wireshark/tshark、Linux 内核等），只能参考公开协议规范或 RFC 自行实现。新增第三方依赖要在 README 列出名称、版本和许可证，只允许 BSD/MIT/Apache/ISC，LGPL 必须动态链接。
- 代码注释、README、提交信息使用中文。
- 结束前必须做到：
  1. docs/任务拆解.md 中"质量门禁 / CI 必过项"在本地全部通过；
  2. 在 dp/flow（会话部分） 的 README.md 写清设计说明、已知限制、与需求编号的对照，以及进度记录（已完成、未完成、下一步）；
  3. 提交到本任务分支并创建 PR（仓库没有配置远程时只在本地提交）；
  4. 按提示词末尾的“会话收尾”更新 PROGRESS.md、创建 PR 并回复总结。

【会话收尾】
1. x86 与鲲鹏两边都运行 `tools/ci_local.sh`，结果均须为 0 FAIL；把两边汇总贴进 PR 描述。
2. 在同一个 PR 中更新 docs/PROGRESS.md 的状态行，并在“交接记录”顶部写明完成内容、未完成事项、接口变更申请和下一步。
3. 创建目标为 main 的 PR；不得自行合并。等待评审与用户合并后，再开下一个会话。
4. 回复用户 PR 链接、完成与验证摘要，以及下一个任务 ID 和提示词位置。
```

**续接提示词（第 2 个会话）：**

```text
【会话开场】
1. 拉取最新 main：`git fetch origin main`，确认新分支基于 `origin/main`。
2. 阅读 docs/PROGRESS.md 的状态表和最新交接记录；上一个任务或分片的 PR 未合入 main 时，停止并告诉用户。
3. 阅读 docs/HANDOFF.md、docs/interfaces/、与当前任务相关的需求和实现方案章节。
4. 从最新 main 创建分支 `feature/T22-part2`；本任务的下一分片从 PROGRESS.md 的“下一步”继续。

继续探针项目任务 T22（dp/flow 会话管理）的第 2 部分：TCP 状态机、RTT/重传/乱序统计、session_id 生成、会话话单（统一释放出口 flow_release() 发出最终话单，一次且仅一次；长连接中间话单），字段按 schema/fields.yaml 与需求文档附录 A.2
代码仓库：https://github.com/dayao307/probe。

本会话只做第 2 部分。先从 docs/PROGRESS.md 最新交接记录的“下一步”继续，并阅读 docs/AI开发提示词.md 中 T22 一节、dp/flow（会话部分） 的 README 进度和相关公共接口。

【会话收尾】
1. x86 与鲲鹏两边都运行 `tools/ci_local.sh`，结果均须为 0 FAIL；把两边汇总贴进 PR 描述。
2. 在同一个 PR 中更新 docs/PROGRESS.md 的状态行，并在“交接记录”顶部写明完成内容、未完成事项、接口变更申请和下一步。
3. 创建目标为 main 的 PR；不得自行合并。等待评审与用户合并后，再开下一个会话。
4. 回复用户 PR 链接、完成与验证摘要，以及下一个任务 ID 和提示词位置。
```

## T23 dp/flow TCP 重组

| 串行序号 | 前一任务 | 当前任务 | 后一任务 | 依赖 | 会话数 | 分支 |
|---|---|---|---|---|---|---|
| 8 | T22 | T23 | T24 | T11、T22 接口 | 1~2 | `feature/T23-part1` |

**提示词（第 1 个会话）：**

```text
【会话开场】
1. 拉取最新 main：`git fetch origin main`，确认新分支基于 `origin/main`。
2. 阅读 docs/PROGRESS.md 的状态表和最新交接记录；上一个任务或分片的 PR 未合入 main 时，停止并告诉用户。
3. 阅读 docs/HANDOFF.md、docs/interfaces/、与当前任务相关的需求和实现方案章节。
4. 从最新 main 创建分支 `feature/T23-part1`；本任务的下一分片从 PROGRESS.md 的“下一步”继续。

你负责探针项目的任务 T23：dp/flow TCP 重组。

【项目背景】
你在参与"网络安全探针设备"的开发。这是商用闭源产品，旁路接入 100G 链路，完成收包、会话管理、协议解析、威胁检测、报文存储和可视化。
- 硬件：鲲鹏 920（ARM，2×48 核，2 个 NUMA，256GB 内存，openEuler 24.03，hns3 100G 网卡）和 x86 服务器，两种架构都要支持。
- 软件版本：DPDK 24.11 LTS（鲲鹏实装 24.11.3）；nDPI 6.0（LGPLv3，只允许动态链接）。
- 架构：数据面是自研 DPDK 程序（C11），每个 NUMA 运行一个独立实例；处理流程拆成统一接口的阶段，同一套代码支持 RTC（默认）和 pipeline 两类调度模式；控制面和 Web 后端用 Go，前端用 Vue3；离线处理（probe-offline）部署在 x86 上。
- 开发方式：按 docs/PROGRESS.md 的顺序逐个串行开发，每个会话完成一个任务或任务分片，通过 docs/HANDOFF.md 和 docs/PROGRESS.md 衔接。Web 暂缓，等待用户恢复；阶段 1 的四个 PR 合入 main 并冻结 T11/T12 后，才启动数据面序列。

【仓库与分支】
代码仓库：https://github.com/dayao307/probe
分支：feature/T23-part1。

必读文档：
- docs/需求文档.md：3.5 TCP 流重组
- docs/实现方案.md：3.8 TCP 重组（DP-TCP）
- docs/任务拆解.md：T23 任务卡片、"质量门禁"一章
- 公共接口（只读）：dp/include/*.h、schema/fields.yaml

【任务范围】
双向有序段链表（mbuf 引用零拷贝）、重叠策略（first/last/按 OS）、缺口处理、单会话与全局内存上限、降级计数、检测深度控制

【依赖】
T11、T22 接口。依赖的模块未合入时，按公共接口写桩或 mock。

【交付物】
`dp/flow`（重组部分）

【验收标准】
乱序/重传/重叠/缺口场景回归用例；内存上限触发后降级正确

【补充说明】
重组输出通过 T11 定义的检测缓冲区交给解析器和检测引擎；缺口要调用解析器的 gap() 回调。

【分会话安排】
本任务计划分 2 个会话完成：
1. 双向有序段链表（引用 mbuf，零拷贝）、乱序插入、重叠策略（first/last/按目标 OS）
2. 缺口处理、单会话与全局内存上限、降级计数、检测深度控制（超过深度后释放重组状态）
每个会话只完成一个可独立合并的部分，使用 feature/<TID>-partN 分支；本会话完成第 1 部分后更新 PROGRESS.md 的下一步，PR 合入后再开下一会话。

【C 数据面约束】
- C11 + DPDK 24.11 LTS，meson 构建。x86_64 和 aarch64 都要编译通过，编译选项 -Wall -Wextra -Werror。没有 ARM 机器时用交叉编译 + qemu-user 运行单测。
- 热路径（Worker 逐包处理）禁止 malloc/free、锁、系统调用和日志打印。内存从 T11 定义的内存池或大页预分配；所有表和缓存都有容量上限，到达上限时走降级路径并计数，不能崩溃或无限增长。
- 跨核共享数据只用 C11 __atomic（acquire/release）或 DPDK 封装的原子接口，不能依赖 x86 的强内存序（鲲鹏是弱内存序）。结构体用 __rte_cache_aligned，热字段集中在第一个缓存行。
- 所有长度、偏移和计数使用前都做边界检查，禁止没有上限的循环和递归。
- 代码按 T11 的阶段接口（dp_stage）组织，不假设前后阶段在同一个核上运行（数据面同时支持 RTC 和 pipeline 调度）；只修改本阶段归属的会话字段，阶段之间只通过 pkt_meta 和会话指针传递数据。
- 多模和正则匹配一律通过 mpm_* 接口调用，不直接调用 Hyperscan/Vectorscan（T41 除外）。
- 测试要求：cmocka 单测；PCAP 回归（tests/pcap/ 输入 → JSON 期望输出逐字段比对）；ASan/UBSan；处理外部输入的代码必须有 libFuzzer harness；热路径代码附微基准（输出 ns/包 或 Gbps）。

【通用规则】
- 先读必读文档和公共接口，再动手。直接执行，不需要等我确认计划；文档没写清的地方按最合理的方式实现，并记录到 README 的"设计决策"一节。
- 每次只做当前任务或分片，不并行开发其他任务。只修改本任务负责的目录。不得修改 dp/include/、schema/ 下的公共接口；接口不够用时，在 docs/interface-change/T23-短说明.md 写变更申请（原因、建议改法、影响的模块），代码里先用本模块内的适配层过渡。
- 依赖的模块还没合入时，按公共接口写桩或 mock，不要去实现别的任务的模块。
- 不得拷贝或链接 GPL 代码（Suricata、Wireshark/tshark、Linux 内核等），只能参考公开协议规范或 RFC 自行实现。新增第三方依赖要在 README 列出名称、版本和许可证，只允许 BSD/MIT/Apache/ISC，LGPL 必须动态链接。
- 代码注释、README、提交信息使用中文。
- 结束前必须做到：
  1. docs/任务拆解.md 中"质量门禁 / CI 必过项"在本地全部通过；
  2. 在 dp/flow（重组部分） 的 README.md 写清设计说明、已知限制、与需求编号的对照，以及进度记录（已完成、未完成、下一步）；
  3. 提交到本任务分支并创建 PR（仓库没有配置远程时只在本地提交）；
  4. 按提示词末尾的“会话收尾”更新 PROGRESS.md、创建 PR 并回复总结。

【会话收尾】
1. x86 与鲲鹏两边都运行 `tools/ci_local.sh`，结果均须为 0 FAIL；把两边汇总贴进 PR 描述。
2. 在同一个 PR 中更新 docs/PROGRESS.md 的状态行，并在“交接记录”顶部写明完成内容、未完成事项、接口变更申请和下一步。
3. 创建目标为 main 的 PR；不得自行合并。等待评审与用户合并后，再开下一个会话。
4. 回复用户 PR 链接、完成与验证摘要，以及下一个任务 ID 和提示词位置。
```

**续接提示词（第 2 个会话）：**

```text
【会话开场】
1. 拉取最新 main：`git fetch origin main`，确认新分支基于 `origin/main`。
2. 阅读 docs/PROGRESS.md 的状态表和最新交接记录；上一个任务或分片的 PR 未合入 main 时，停止并告诉用户。
3. 阅读 docs/HANDOFF.md、docs/interfaces/、与当前任务相关的需求和实现方案章节。
4. 从最新 main 创建分支 `feature/T23-part2`；本任务的下一分片从 PROGRESS.md 的“下一步”继续。

继续探针项目任务 T23（dp/flow TCP 重组）的第 2 部分：缺口处理、单会话与全局内存上限、降级计数、检测深度控制（超过深度后释放重组状态）
代码仓库：https://github.com/dayao307/probe。

本会话只做第 2 部分。先从 docs/PROGRESS.md 最新交接记录的“下一步”继续，并阅读 docs/AI开发提示词.md 中 T23 一节、dp/flow（重组部分） 的 README 进度和相关公共接口。

【会话收尾】
1. x86 与鲲鹏两边都运行 `tools/ci_local.sh`，结果均须为 0 FAIL；把两边汇总贴进 PR 描述。
2. 在同一个 PR 中更新 docs/PROGRESS.md 的状态行，并在“交接记录”顶部写明完成内容、未完成事项、接口变更申请和下一步。
3. 创建目标为 main 的 PR；不得自行合并。等待评审与用户合并后，再开下一个会话。
4. 回复用户 PR 链接、完成与验证摘要，以及下一个任务 ID 和提示词位置。
```

## T24 dp/filter 过滤与分流

| 串行序号 | 前一任务 | 当前任务 | 后一任务 | 依赖 | 会话数 | 分支 |
|---|---|---|---|---|---|---|
| 9 | T23 | T24 | T25 | T11、T20 接口 | 1 | `feature/T24-dp-filter` |

**提示词（第 1 个会话）：**

```text
【会话开场】
1. 拉取最新 main：`git fetch origin main`，确认新分支基于 `origin/main`。
2. 阅读 docs/PROGRESS.md 的状态表和最新交接记录；上一个任务或分片的 PR 未合入 main 时，停止并告诉用户。
3. 阅读 docs/HANDOFF.md、docs/interfaces/、与当前任务相关的需求和实现方案章节。
4. 从最新 main 创建分支 `feature/T24-dp-filter`；本任务的下一分片从 PROGRESS.md 的“下一步”继续。

你负责探针项目的任务 T24：dp/filter 过滤与分流。

【项目背景】
你在参与"网络安全探针设备"的开发。这是商用闭源产品，旁路接入 100G 链路，完成收包、会话管理、协议解析、威胁检测、报文存储和可视化。
- 硬件：鲲鹏 920（ARM，2×48 核，2 个 NUMA，256GB 内存，openEuler 24.03，hns3 100G 网卡）和 x86 服务器，两种架构都要支持。
- 软件版本：DPDK 24.11 LTS（鲲鹏实装 24.11.3）；nDPI 6.0（LGPLv3，只允许动态链接）。
- 架构：数据面是自研 DPDK 程序（C11），每个 NUMA 运行一个独立实例；处理流程拆成统一接口的阶段，同一套代码支持 RTC（默认）和 pipeline 两类调度模式；控制面和 Web 后端用 Go，前端用 Vue3；离线处理（probe-offline）部署在 x86 上。
- 开发方式：按 docs/PROGRESS.md 的顺序逐个串行开发，每个会话完成一个任务或任务分片，通过 docs/HANDOFF.md 和 docs/PROGRESS.md 衔接。Web 暂缓，等待用户恢复；阶段 1 的四个 PR 合入 main 并冻结 T11/T12 后，才启动数据面序列。

【仓库与分支】
代码仓库：https://github.com/dayao307/probe
分支：feature/T24-dp-filter。

必读文档：
- docs/需求文档.md：3.3 过滤与分流
- docs/实现方案.md：3.6 过滤与分流（DP-FLT）
- docs/任务拆解.md：T24 任务卡片、"质量门禁"一章
- 公共接口（只读）：dp/include/*.h、schema/fields.yaml

【任务范围】
rte_acl 五元组规则、rte_bpf（libpcap 编译 BPF）、rte_flow 下沉、白名单仅统计、大象流识别与旁路

【依赖】
T11、T20 接口。依赖的模块未合入时，按公共接口写桩或 mock。

【交付物】
`dp/filter`

【验收标准】
6.4 万条 ACL 规则加载与匹配正确；规则热更新 ≤ 5 s（单测计时）

【补充说明】
BPF 表达式在控制面用 libpcap 编译后转成 rte_bpf；rte_flow 下沉要先探测网卡能力，不支持时自动退回软件过滤。

【C 数据面约束】
- C11 + DPDK 24.11 LTS，meson 构建。x86_64 和 aarch64 都要编译通过，编译选项 -Wall -Wextra -Werror。没有 ARM 机器时用交叉编译 + qemu-user 运行单测。
- 热路径（Worker 逐包处理）禁止 malloc/free、锁、系统调用和日志打印。内存从 T11 定义的内存池或大页预分配；所有表和缓存都有容量上限，到达上限时走降级路径并计数，不能崩溃或无限增长。
- 跨核共享数据只用 C11 __atomic（acquire/release）或 DPDK 封装的原子接口，不能依赖 x86 的强内存序（鲲鹏是弱内存序）。结构体用 __rte_cache_aligned，热字段集中在第一个缓存行。
- 所有长度、偏移和计数使用前都做边界检查，禁止没有上限的循环和递归。
- 代码按 T11 的阶段接口（dp_stage）组织，不假设前后阶段在同一个核上运行（数据面同时支持 RTC 和 pipeline 调度）；只修改本阶段归属的会话字段，阶段之间只通过 pkt_meta 和会话指针传递数据。
- 多模和正则匹配一律通过 mpm_* 接口调用，不直接调用 Hyperscan/Vectorscan（T41 除外）。
- 测试要求：cmocka 单测；PCAP 回归（tests/pcap/ 输入 → JSON 期望输出逐字段比对）；ASan/UBSan；处理外部输入的代码必须有 libFuzzer harness；热路径代码附微基准（输出 ns/包 或 Gbps）。

【通用规则】
- 先读必读文档和公共接口，再动手。直接执行，不需要等我确认计划；文档没写清的地方按最合理的方式实现，并记录到 README 的"设计决策"一节。
- 每次只做当前任务或分片，不并行开发其他任务。只修改本任务负责的目录。不得修改 dp/include/、schema/ 下的公共接口；接口不够用时，在 docs/interface-change/T24-短说明.md 写变更申请（原因、建议改法、影响的模块），代码里先用本模块内的适配层过渡。
- 依赖的模块还没合入时，按公共接口写桩或 mock，不要去实现别的任务的模块。
- 不得拷贝或链接 GPL 代码（Suricata、Wireshark/tshark、Linux 内核等），只能参考公开协议规范或 RFC 自行实现。新增第三方依赖要在 README 列出名称、版本和许可证，只允许 BSD/MIT/Apache/ISC，LGPL 必须动态链接。
- 代码注释、README、提交信息使用中文。
- 结束前必须做到：
  1. docs/任务拆解.md 中"质量门禁 / CI 必过项"在本地全部通过；
  2. 在 dp/filter 的 README.md 写清设计说明、已知限制、与需求编号的对照，以及进度记录（已完成、未完成、下一步）；
  3. 提交到本任务分支并创建 PR（仓库没有配置远程时只在本地提交）；
  4. 按提示词末尾的“会话收尾”更新 PROGRESS.md、创建 PR 并回复总结。

【会话收尾】
1. x86 与鲲鹏两边都运行 `tools/ci_local.sh`，结果均须为 0 FAIL；把两边汇总贴进 PR 描述。
2. 在同一个 PR 中更新 docs/PROGRESS.md 的状态行，并在“交接记录”顶部写明完成内容、未完成事项、接口变更申请和下一步。
3. 创建目标为 main 的 PR；不得自行合并。等待评审与用户合并后，再开下一个会话。
4. 回复用户 PR 链接、完成与验证摘要，以及下一个任务 ID 和提示词位置。
```

## T25 dp/output 输出

| 串行序号 | 前一任务 | 当前任务 | 后一任务 | 依赖 | 会话数 | 分支 |
|---|---|---|---|---|---|---|
| 10 | T24 | T25 | T28 | T11、T12 | 2 | `feature/T25-part1` |

**提示词（第 1 个会话）：**

```text
【会话开场】
1. 拉取最新 main：`git fetch origin main`，确认新分支基于 `origin/main`。
2. 阅读 docs/PROGRESS.md 的状态表和最新交接记录；上一个任务或分片的 PR 未合入 main 时，停止并告诉用户。
3. 阅读 docs/HANDOFF.md、docs/interfaces/、与当前任务相关的需求和实现方案章节。
4. 从最新 main 创建分支 `feature/T25-part1`；本任务的下一分片从 PROGRESS.md 的“下一步”继续。

你负责探针项目的任务 T25：dp/output 输出。

【项目背景】
你在参与"网络安全探针设备"的开发。这是商用闭源产品，旁路接入 100G 链路，完成收包、会话管理、协议解析、威胁检测、报文存储和可视化。
- 硬件：鲲鹏 920（ARM，2×48 核，2 个 NUMA，256GB 内存，openEuler 24.03，hns3 100G 网卡）和 x86 服务器，两种架构都要支持。
- 软件版本：DPDK 24.11 LTS（鲲鹏实装 24.11.3）；nDPI 6.0（LGPLv3，只允许动态链接）。
- 架构：数据面是自研 DPDK 程序（C11），每个 NUMA 运行一个独立实例；处理流程拆成统一接口的阶段，同一套代码支持 RTC（默认）和 pipeline 两类调度模式；控制面和 Web 后端用 Go，前端用 Vue3；离线处理（probe-offline）部署在 x86 上。
- 开发方式：按 docs/PROGRESS.md 的顺序逐个串行开发，每个会话完成一个任务或任务分片，通过 docs/HANDOFF.md 和 docs/PROGRESS.md 衔接。Web 暂缓，等待用户恢复；阶段 1 的四个 PR 合入 main 并冻结 T11/T12 后，才启动数据面序列。

【仓库与分支】
代码仓库：https://github.com/dayao307/probe
分支：feature/T25-part1。

必读文档：
- docs/需求文档.md：3.11 数据输出
- docs/实现方案.md：3.12 输出（DP-OUT）
- docs/任务拆解.md：T25 任务卡片、"质量门禁"一章
- 公共接口（只读）：dp/include/*.h、schema/fields.yaml

【任务范围】
每 Worker SPSC 事件环、yyjson 序列化（字段来自 T12 生成代码）、Kafka（librdkafka）、ClickHouse RowBinary 批量写入、Syslog（RFC 5424/3164）、本地文件、溢出队列与续传、丢弃策略、IPFIX 导出；输出目的地插件接口（供 T28 话单文件 sink 接入）

【依赖】
T11、T12。依赖的模块未合入时，按公共接口写桩或 mock。

【交付物】
`dp/output`

【验收标准】
断开 Kafka/ClickHouse 后恢复无丢失（溢出队列未满时）；单输出线程 ≥ 5 万条/秒（x86 与 ARM 各测一次）

【补充说明】
Worker 只负责把二进制事件放入环，序列化和网络发送全部在输出线程完成。外部服务的集成测试用 docker 起 Kafka/ClickHouse。

【分会话安排】
本任务计划分 2 个会话完成：
1. 每 Worker SPSC 事件环、输出线程框架、yyjson 序列化（字段代码来自 T12 生成）、本地文件、Syslog（RFC 5424/3164）、Kafka（librdkafka，lz4/zstd）
2. ClickHouse RowBinary 批量写入、溢出队列（本地磁盘）与断点续传、丢弃策略与计数、IPFIX 导出、输出目的地插件接口（供 T28 话单文件 sink 接入）
每个会话只完成一个可独立合并的部分，使用 feature/<TID>-partN 分支；本会话完成第 1 部分后更新 PROGRESS.md 的下一步，PR 合入后再开下一会话。

【C 数据面约束】
- C11 + DPDK 24.11 LTS，meson 构建。x86_64 和 aarch64 都要编译通过，编译选项 -Wall -Wextra -Werror。没有 ARM 机器时用交叉编译 + qemu-user 运行单测。
- 热路径（Worker 逐包处理）禁止 malloc/free、锁、系统调用和日志打印。内存从 T11 定义的内存池或大页预分配；所有表和缓存都有容量上限，到达上限时走降级路径并计数，不能崩溃或无限增长。
- 跨核共享数据只用 C11 __atomic（acquire/release）或 DPDK 封装的原子接口，不能依赖 x86 的强内存序（鲲鹏是弱内存序）。结构体用 __rte_cache_aligned，热字段集中在第一个缓存行。
- 所有长度、偏移和计数使用前都做边界检查，禁止没有上限的循环和递归。
- 代码按 T11 的阶段接口（dp_stage）组织，不假设前后阶段在同一个核上运行（数据面同时支持 RTC 和 pipeline 调度）；只修改本阶段归属的会话字段，阶段之间只通过 pkt_meta 和会话指针传递数据。
- 多模和正则匹配一律通过 mpm_* 接口调用，不直接调用 Hyperscan/Vectorscan（T41 除外）。
- 测试要求：cmocka 单测；PCAP 回归（tests/pcap/ 输入 → JSON 期望输出逐字段比对）；ASan/UBSan；处理外部输入的代码必须有 libFuzzer harness；热路径代码附微基准（输出 ns/包 或 Gbps）。

【通用规则】
- 先读必读文档和公共接口，再动手。直接执行，不需要等我确认计划；文档没写清的地方按最合理的方式实现，并记录到 README 的"设计决策"一节。
- 每次只做当前任务或分片，不并行开发其他任务。只修改本任务负责的目录。不得修改 dp/include/、schema/ 下的公共接口；接口不够用时，在 docs/interface-change/T25-短说明.md 写变更申请（原因、建议改法、影响的模块），代码里先用本模块内的适配层过渡。
- 依赖的模块还没合入时，按公共接口写桩或 mock，不要去实现别的任务的模块。
- 不得拷贝或链接 GPL 代码（Suricata、Wireshark/tshark、Linux 内核等），只能参考公开协议规范或 RFC 自行实现。新增第三方依赖要在 README 列出名称、版本和许可证，只允许 BSD/MIT/Apache/ISC，LGPL 必须动态链接。
- 代码注释、README、提交信息使用中文。
- 结束前必须做到：
  1. docs/任务拆解.md 中"质量门禁 / CI 必过项"在本地全部通过；
  2. 在 dp/output 的 README.md 写清设计说明、已知限制、与需求编号的对照，以及进度记录（已完成、未完成、下一步）；
  3. 提交到本任务分支并创建 PR（仓库没有配置远程时只在本地提交）；
  4. 按提示词末尾的“会话收尾”更新 PROGRESS.md、创建 PR 并回复总结。

【会话收尾】
1. x86 与鲲鹏两边都运行 `tools/ci_local.sh`，结果均须为 0 FAIL；把两边汇总贴进 PR 描述。
2. 在同一个 PR 中更新 docs/PROGRESS.md 的状态行，并在“交接记录”顶部写明完成内容、未完成事项、接口变更申请和下一步。
3. 创建目标为 main 的 PR；不得自行合并。等待评审与用户合并后，再开下一个会话。
4. 回复用户 PR 链接、完成与验证摘要，以及下一个任务 ID 和提示词位置。
```

**续接提示词（第 2 个会话）：**

```text
【会话开场】
1. 拉取最新 main：`git fetch origin main`，确认新分支基于 `origin/main`。
2. 阅读 docs/PROGRESS.md 的状态表和最新交接记录；上一个任务或分片的 PR 未合入 main 时，停止并告诉用户。
3. 阅读 docs/HANDOFF.md、docs/interfaces/、与当前任务相关的需求和实现方案章节。
4. 从最新 main 创建分支 `feature/T25-part2`；本任务的下一分片从 PROGRESS.md 的“下一步”继续。

继续探针项目任务 T25（dp/output 输出）的第 2 部分：ClickHouse RowBinary 批量写入、溢出队列（本地磁盘）与断点续传、丢弃策略与计数、IPFIX 导出、输出目的地插件接口（供 T28 话单文件 sink 接入）
代码仓库：https://github.com/dayao307/probe。

本会话只做第 2 部分。先从 docs/PROGRESS.md 最新交接记录的“下一步”继续，并阅读 docs/AI开发提示词.md 中 T25 一节、dp/output 的 README 进度和相关公共接口。

【会话收尾】
1. x86 与鲲鹏两边都运行 `tools/ci_local.sh`，结果均须为 0 FAIL；把两边汇总贴进 PR 描述。
2. 在同一个 PR 中更新 docs/PROGRESS.md 的状态行，并在“交接记录”顶部写明完成内容、未完成事项、接口变更申请和下一步。
3. 创建目标为 main 的 PR；不得自行合并。等待评审与用户合并后，再开下一个会话。
4. 回复用户 PR 链接、完成与验证摘要，以及下一个任务 ID 和提示词位置。
```

## T28 dp/xdr 话单框架

| 串行序号 | 前一任务 | 当前任务 | 后一任务 | 依赖 | 会话数 | 分支 |
|---|---|---|---|---|---|---|
| 11 | T25 | T28 | T26 | T11、T12、T25 输出目的地接口 | 2~3 | `feature/T28-part1` |

**提示词（第 1 个会话）：**

```text
【会话开场】
1. 拉取最新 main：`git fetch origin main`，确认新分支基于 `origin/main`。
2. 阅读 docs/PROGRESS.md 的状态表和最新交接记录；上一个任务或分片的 PR 未合入 main 时，停止并告诉用户。
3. 阅读 docs/HANDOFF.md、docs/interfaces/、与当前任务相关的需求和实现方案章节。
4. 从最新 main 创建分支 `feature/T28-part1`；本任务的下一分片从 PROGRESS.md 的“下一步”继续。

你负责探针项目的任务 T28：dp/xdr 话单框架。

【项目背景】
你在参与"网络安全探针设备"的开发。这是商用闭源产品，旁路接入 100G 链路，完成收包、会话管理、协议解析、威胁检测、报文存储和可视化。
- 硬件：鲲鹏 920（ARM，2×48 核，2 个 NUMA，256GB 内存，openEuler 24.03，hns3 100G 网卡）和 x86 服务器，两种架构都要支持。
- 软件版本：DPDK 24.11 LTS（鲲鹏实装 24.11.3）；nDPI 6.0（LGPLv3，只允许动态链接）。
- 架构：数据面是自研 DPDK 程序（C11），每个 NUMA 运行一个独立实例；处理流程拆成统一接口的阶段，同一套代码支持 RTC（默认）和 pipeline 两类调度模式；控制面和 Web 后端用 Go，前端用 Vue3；离线处理（probe-offline）部署在 x86 上。
- 开发方式：按 docs/PROGRESS.md 的顺序逐个串行开发，每个会话完成一个任务或任务分片，通过 docs/HANDOFF.md 和 docs/PROGRESS.md 衔接。Web 暂缓，等待用户恢复；阶段 1 的四个 PR 合入 main 并冻结 T11/T12 后，才启动数据面序列。

【仓库与分支】
代码仓库：https://github.com/dayao307/probe
分支：feature/T28-part1。

必读文档：
- docs/需求文档.md：3.11 数据输出；3.16 元数据与话单（xDR）；附录 A 数据字典（A.1~A.6）
- docs/实现方案.md：3.12 输出（DP-OUT）；3.16 话单生成（DP-XDR）；5.2 ClickHouse 表设计
- docs/任务拆解.md：T28 任务卡片、"质量门禁"一章
- 公共接口（只读）：dp/include/*.h、schema/fields.yaml

【任务范围】
记录 ID 与 out_seq/boot_id、事务序号约定、中间话单口径（累计/增量）；补充信息（地理、方向、资产、应用分类、IP→账号表的 RCU 加载与查询）；输出策略（按类型启用、网段/端口/应用/方向过滤、采样、字段裁剪与掩码）；话单文件 sink（JSON Lines/CSV、按时间/大小切分、原子改名、`.ok` 清单、压缩线程、目录容量上限）；质量计数与字段填充率抽样；`probe-xdr-up` 上传进程（SFTP/FTP、重试、状态写 Redis）

【依赖】
T11、T12、T25 输出目的地接口。依赖的模块未合入时，按公共接口写桩或 mock。

【交付物】
`dp/xdr`、`ctl/xdrup`

【验收标准】
同一 PCAP 回放：结束会话数 = 最终会话话单数，out_seq 连续无重复；切分出的文件与 `.ok` 中的条数和 SHA-256 一致；过滤/采样/掩码单测；单输出线程话单文件写入 ≥ 10 万条/秒（x86 与 ARM 各测一次）；SFTP 断连后恢复续传

【补充说明】
补充信息和过滤采样都在输出线程完成，Worker 不做任何查表和序列化。有告警关联的会话不参与采样。SFTP 用 golang.org/x/crypto/ssh 与 pkg/sftp（BSD）。集成测试用 docker 起一个 SFTP 服务。

【分会话安排】
本任务计划分 2 个会话完成：
1. 记录 ID、out_seq/boot_id、中间话单口径（累计/增量）；补充信息（地理、方向、资产、应用分类、IP→账号表的 RCU 加载与查询）；输出策略（按类型启用、网段/端口/应用/方向过滤、采样、字段裁剪与掩码）；质量计数与字段填充率抽样
2. 话单文件 sink（JSON Lines/CSV、按时间/大小切分、临时文件原子改名、.ok 清单、独立压缩线程、目录容量上限）；probe-xdr-up 上传进程（Go，SFTP/FTP、指数退避重试、状态写 Redis）
每个会话只完成一个可独立合并的部分，使用 feature/<TID>-partN 分支；本会话完成第 1 部分后更新 PROGRESS.md 的下一步，PR 合入后再开下一会话。

【C 数据面约束】
- C11 + DPDK 24.11 LTS，meson 构建。x86_64 和 aarch64 都要编译通过，编译选项 -Wall -Wextra -Werror。没有 ARM 机器时用交叉编译 + qemu-user 运行单测。
- 热路径（Worker 逐包处理）禁止 malloc/free、锁、系统调用和日志打印。内存从 T11 定义的内存池或大页预分配；所有表和缓存都有容量上限，到达上限时走降级路径并计数，不能崩溃或无限增长。
- 跨核共享数据只用 C11 __atomic（acquire/release）或 DPDK 封装的原子接口，不能依赖 x86 的强内存序（鲲鹏是弱内存序）。结构体用 __rte_cache_aligned，热字段集中在第一个缓存行。
- 所有长度、偏移和计数使用前都做边界检查，禁止没有上限的循环和递归。
- 代码按 T11 的阶段接口（dp_stage）组织，不假设前后阶段在同一个核上运行（数据面同时支持 RTC 和 pipeline 调度）；只修改本阶段归属的会话字段，阶段之间只通过 pkt_meta 和会话指针传递数据。
- 多模和正则匹配一律通过 mpm_* 接口调用，不直接调用 Hyperscan/Vectorscan（T41 除外）。
- 测试要求：cmocka 单测；PCAP 回归（tests/pcap/ 输入 → JSON 期望输出逐字段比对）；ASan/UBSan；处理外部输入的代码必须有 libFuzzer harness；热路径代码附微基准（输出 ns/包 或 Gbps）。

【通用规则】
- 先读必读文档和公共接口，再动手。直接执行，不需要等我确认计划；文档没写清的地方按最合理的方式实现，并记录到 README 的"设计决策"一节。
- 每次只做当前任务或分片，不并行开发其他任务。只修改本任务负责的目录。不得修改 dp/include/、schema/ 下的公共接口；接口不够用时，在 docs/interface-change/T28-短说明.md 写变更申请（原因、建议改法、影响的模块），代码里先用本模块内的适配层过渡。
- 依赖的模块还没合入时，按公共接口写桩或 mock，不要去实现别的任务的模块。
- 不得拷贝或链接 GPL 代码（Suricata、Wireshark/tshark、Linux 内核等），只能参考公开协议规范或 RFC 自行实现。新增第三方依赖要在 README 列出名称、版本和许可证，只允许 BSD/MIT/Apache/ISC，LGPL 必须动态链接。
- 代码注释、README、提交信息使用中文。
- 结束前必须做到：
  1. docs/任务拆解.md 中"质量门禁 / CI 必过项"在本地全部通过；
  2. 在 dp/xdr、ctl/xdrup 的 README.md 写清设计说明、已知限制、与需求编号的对照，以及进度记录（已完成、未完成、下一步）；
  3. 提交到本任务分支并创建 PR（仓库没有配置远程时只在本地提交）；
  4. 按提示词末尾的“会话收尾”更新 PROGRESS.md、创建 PR 并回复总结。

【会话收尾】
1. x86 与鲲鹏两边都运行 `tools/ci_local.sh`，结果均须为 0 FAIL；把两边汇总贴进 PR 描述。
2. 在同一个 PR 中更新 docs/PROGRESS.md 的状态行，并在“交接记录”顶部写明完成内容、未完成事项、接口变更申请和下一步。
3. 创建目标为 main 的 PR；不得自行合并。等待评审与用户合并后，再开下一个会话。
4. 回复用户 PR 链接、完成与验证摘要，以及下一个任务 ID 和提示词位置。
```

**续接提示词（第 2 个会话）：**

```text
【会话开场】
1. 拉取最新 main：`git fetch origin main`，确认新分支基于 `origin/main`。
2. 阅读 docs/PROGRESS.md 的状态表和最新交接记录；上一个任务或分片的 PR 未合入 main 时，停止并告诉用户。
3. 阅读 docs/HANDOFF.md、docs/interfaces/、与当前任务相关的需求和实现方案章节。
4. 从最新 main 创建分支 `feature/T28-part2`；本任务的下一分片从 PROGRESS.md 的“下一步”继续。

继续探针项目任务 T28（dp/xdr 话单框架）的第 2 部分：话单文件 sink（JSON Lines/CSV、按时间/大小切分、临时文件原子改名、.ok 清单、独立压缩线程、目录容量上限）；probe-xdr-up 上传进程（Go，SFTP/FTP、指数退避重试、状态写 Redis）
代码仓库：https://github.com/dayao307/probe。

本会话只做第 2 部分。先从 docs/PROGRESS.md 最新交接记录的“下一步”继续，并阅读 docs/AI开发提示词.md 中 T28 一节、dp/xdr、ctl/xdrup 的 README 进度和相关公共接口。

【会话收尾】
1. x86 与鲲鹏两边都运行 `tools/ci_local.sh`，结果均须为 0 FAIL；把两边汇总贴进 PR 描述。
2. 在同一个 PR 中更新 docs/PROGRESS.md 的状态行，并在“交接记录”顶部写明完成内容、未完成事项、接口变更申请和下一步。
3. 创建目标为 main 的 PR；不得自行合并。等待评审与用户合并后，再开下一个会话。
4. 回复用户 PR 链接、完成与验证摘要，以及下一个任务 ID 和提示词位置。
```

## T26 dp/pcap 策略存储

| 串行序号 | 前一任务 | 当前任务 | 后一任务 | 依赖 | 会话数 | 分支 |
|---|---|---|---|---|---|---|
| 12 | T28 | T26 | T27 | T11、T12 | 1~2 | `feature/T26-part1` |

**提示词（第 1 个会话）：**

```text
【会话开场】
1. 拉取最新 main：`git fetch origin main`，确认新分支基于 `origin/main`。
2. 阅读 docs/PROGRESS.md 的状态表和最新交接记录；上一个任务或分片的 PR 未合入 main 时，停止并告诉用户。
3. 阅读 docs/HANDOFF.md、docs/interfaces/、与当前任务相关的需求和实现方案章节。
4. 从最新 main 创建分支 `feature/T26-part1`；本任务的下一分片从 PROGRESS.md 的“下一步”继续。

你负责探针项目的任务 T26：dp/pcap 策略存储。

【项目背景】
你在参与"网络安全探针设备"的开发。这是商用闭源产品，旁路接入 100G 链路，完成收包、会话管理、协议解析、威胁检测、报文存储和可视化。
- 硬件：鲲鹏 920（ARM，2×48 核，2 个 NUMA，256GB 内存，openEuler 24.03，hns3 100G 网卡）和 x86 服务器，两种架构都要支持。
- 软件版本：DPDK 24.11 LTS（鲲鹏实装 24.11.3）；nDPI 6.0（LGPLv3，只允许动态链接）。
- 架构：数据面是自研 DPDK 程序（C11），每个 NUMA 运行一个独立实例；处理流程拆成统一接口的阶段，同一套代码支持 RTC（默认）和 pipeline 两类调度模式；控制面和 Web 后端用 Go，前端用 Vue3；离线处理（probe-offline）部署在 x86 上。
- 开发方式：按 docs/PROGRESS.md 的顺序逐个串行开发，每个会话完成一个任务或任务分片，通过 docs/HANDOFF.md 和 docs/PROGRESS.md 衔接。Web 暂缓，等待用户恢复；阶段 1 的四个 PR 合入 main 并冻结 T11/T12 后，才启动数据面序列。

【仓库与分支】
代码仓库：https://github.com/dayao307/probe
分支：feature/T26-part1。

必读文档：
- docs/需求文档.md：3.10 全流量存储与回溯
- docs/实现方案.md：3.13 全流量存储（DP-PCAP）；7 存储规划
- docs/任务拆解.md：T26 任务卡片、"质量门禁"一章
- 公共接口（只读）：dp/include/*.h、schema/fields.yaml

【任务范围】
每会话预触发缓存（最近 N 包引用）、存储策略（告警触发/IOC/指定会话/会话前 N 包）、PCAPNG 分片写入（O_DIRECT）、索引写入 ClickHouse、本地热区环形覆盖、迁移到网络存储

【依赖】
T11、T12。依赖的模块未合入时，按公共接口写桩或 mock。

【交付物】
`dp/pcap`

【验收标准】
告警会话前后报文完整写入；索引可按五元组和时间定位；Wireshark 能打开生成的文件

【补充说明】
本硬件无法线速全量存储，按实现方案采用"告警触发 + 策略存储"。写盘线程不得阻塞 Worker，磁盘慢时按丢弃策略计数。

【分会话安排】
本任务计划分 2 个会话完成：
1. 每会话预触发缓存（最近 N 个报文的 mbuf 引用）、存储策略（告警触发/IOC 命中/指定会话/会话前 N 包）、PCAPNG 分片写入（独立写线程，O_DIRECT）
2. PCAP 索引写入 ClickHouse、本地热区环形覆盖、按策略迁移到网络存储（NFS/iSCSI 挂载目录）
每个会话只完成一个可独立合并的部分，使用 feature/<TID>-partN 分支；本会话完成第 1 部分后更新 PROGRESS.md 的下一步，PR 合入后再开下一会话。

【C 数据面约束】
- C11 + DPDK 24.11 LTS，meson 构建。x86_64 和 aarch64 都要编译通过，编译选项 -Wall -Wextra -Werror。没有 ARM 机器时用交叉编译 + qemu-user 运行单测。
- 热路径（Worker 逐包处理）禁止 malloc/free、锁、系统调用和日志打印。内存从 T11 定义的内存池或大页预分配；所有表和缓存都有容量上限，到达上限时走降级路径并计数，不能崩溃或无限增长。
- 跨核共享数据只用 C11 __atomic（acquire/release）或 DPDK 封装的原子接口，不能依赖 x86 的强内存序（鲲鹏是弱内存序）。结构体用 __rte_cache_aligned，热字段集中在第一个缓存行。
- 所有长度、偏移和计数使用前都做边界检查，禁止没有上限的循环和递归。
- 代码按 T11 的阶段接口（dp_stage）组织，不假设前后阶段在同一个核上运行（数据面同时支持 RTC 和 pipeline 调度）；只修改本阶段归属的会话字段，阶段之间只通过 pkt_meta 和会话指针传递数据。
- 多模和正则匹配一律通过 mpm_* 接口调用，不直接调用 Hyperscan/Vectorscan（T41 除外）。
- 测试要求：cmocka 单测；PCAP 回归（tests/pcap/ 输入 → JSON 期望输出逐字段比对）；ASan/UBSan；处理外部输入的代码必须有 libFuzzer harness；热路径代码附微基准（输出 ns/包 或 Gbps）。

【通用规则】
- 先读必读文档和公共接口，再动手。直接执行，不需要等我确认计划；文档没写清的地方按最合理的方式实现，并记录到 README 的"设计决策"一节。
- 每次只做当前任务或分片，不并行开发其他任务。只修改本任务负责的目录。不得修改 dp/include/、schema/ 下的公共接口；接口不够用时，在 docs/interface-change/T26-短说明.md 写变更申请（原因、建议改法、影响的模块），代码里先用本模块内的适配层过渡。
- 依赖的模块还没合入时，按公共接口写桩或 mock，不要去实现别的任务的模块。
- 不得拷贝或链接 GPL 代码（Suricata、Wireshark/tshark、Linux 内核等），只能参考公开协议规范或 RFC 自行实现。新增第三方依赖要在 README 列出名称、版本和许可证，只允许 BSD/MIT/Apache/ISC，LGPL 必须动态链接。
- 代码注释、README、提交信息使用中文。
- 结束前必须做到：
  1. docs/任务拆解.md 中"质量门禁 / CI 必过项"在本地全部通过；
  2. 在 dp/pcap 的 README.md 写清设计说明、已知限制、与需求编号的对照，以及进度记录（已完成、未完成、下一步）；
  3. 提交到本任务分支并创建 PR（仓库没有配置远程时只在本地提交）；
  4. 按提示词末尾的“会话收尾”更新 PROGRESS.md、创建 PR 并回复总结。

【会话收尾】
1. x86 与鲲鹏两边都运行 `tools/ci_local.sh`，结果均须为 0 FAIL；把两边汇总贴进 PR 描述。
2. 在同一个 PR 中更新 docs/PROGRESS.md 的状态行，并在“交接记录”顶部写明完成内容、未完成事项、接口变更申请和下一步。
3. 创建目标为 main 的 PR；不得自行合并。等待评审与用户合并后，再开下一个会话。
4. 回复用户 PR 链接、完成与验证摘要，以及下一个任务 ID 和提示词位置。
```

**续接提示词（第 2 个会话）：**

```text
【会话开场】
1. 拉取最新 main：`git fetch origin main`，确认新分支基于 `origin/main`。
2. 阅读 docs/PROGRESS.md 的状态表和最新交接记录；上一个任务或分片的 PR 未合入 main 时，停止并告诉用户。
3. 阅读 docs/HANDOFF.md、docs/interfaces/、与当前任务相关的需求和实现方案章节。
4. 从最新 main 创建分支 `feature/T26-part2`；本任务的下一分片从 PROGRESS.md 的“下一步”继续。

继续探针项目任务 T26（dp/pcap 策略存储）的第 2 部分：PCAP 索引写入 ClickHouse、本地热区环形覆盖、按策略迁移到网络存储（NFS/iSCSI 挂载目录）
代码仓库：https://github.com/dayao307/probe。

本会话只做第 2 部分。先从 docs/PROGRESS.md 最新交接记录的“下一步”继续，并阅读 docs/AI开发提示词.md 中 T26 一节、dp/pcap 的 README 进度和相关公共接口。

【会话收尾】
1. x86 与鲲鹏两边都运行 `tools/ci_local.sh`，结果均须为 0 FAIL；把两边汇总贴进 PR 描述。
2. 在同一个 PR 中更新 docs/PROGRESS.md 的状态行，并在“交接记录”顶部写明完成内容、未完成事项、接口变更申请和下一步。
3. 创建目标为 main 的 PR；不得自行合并。等待评审与用户合并后，再开下一个会话。
4. 回复用户 PR 链接、完成与验证摘要，以及下一个任务 ID 和提示词位置。
```

## T27 dp/stats 流量统计

| 串行序号 | 前一任务 | 当前任务 | 后一任务 | 依赖 | 会话数 | 分支 |
|---|---|---|---|---|---|---|
| 13 | T26 | T27 | T30 | T11、T20 接口 | 1~2 | `feature/T27-part1` |

**提示词（第 1 个会话）：**

```text
【会话开场】
1. 拉取最新 main：`git fetch origin main`，确认新分支基于 `origin/main`。
2. 阅读 docs/PROGRESS.md 的状态表和最新交接记录；上一个任务或分片的 PR 未合入 main 时，停止并告诉用户。
3. 阅读 docs/HANDOFF.md、docs/interfaces/、与当前任务相关的需求和实现方案章节。
4. 从最新 main 创建分支 `feature/T27-part1`；本任务的下一分片从 PROGRESS.md 的“下一步”继续。

你负责探针项目的任务 T27：dp/stats 流量统计。

【项目背景】
你在参与"网络安全探针设备"的开发。这是商用闭源产品，旁路接入 100G 链路，完成收包、会话管理、协议解析、威胁检测、报文存储和可视化。
- 硬件：鲲鹏 920（ARM，2×48 核，2 个 NUMA，256GB 内存，openEuler 24.03，hns3 100G 网卡）和 x86 服务器，两种架构都要支持。
- 软件版本：DPDK 24.11 LTS（鲲鹏实装 24.11.3）；nDPI 6.0（LGPLv3，只允许动态链接）。
- 架构：数据面是自研 DPDK 程序（C11），每个 NUMA 运行一个独立实例；处理流程拆成统一接口的阶段，同一套代码支持 RTC（默认）和 pipeline 两类调度模式；控制面和 Web 后端用 Go，前端用 Vue3；离线处理（probe-offline）部署在 x86 上。
- 开发方式：按 docs/PROGRESS.md 的顺序逐个串行开发，每个会话完成一个任务或任务分片，通过 docs/HANDOFF.md 和 docs/PROGRESS.md 衔接。Web 暂缓，等待用户恢复；阶段 1 的四个 PR 合入 main 并冻结 T11/T12 后，才启动数据面序列。

【仓库与分支】
代码仓库：https://github.com/dayao307/probe
分支：feature/T27-part1。

必读文档：
- docs/需求文档.md：3.9 流量统计
- docs/实现方案.md：3.11 异常行为检测（DP-ANO）
- docs/任务拆解.md：T27 任务卡片、"质量门禁"一章
- 公共接口（只读）：dp/include/*.h、schema/fields.yaml

【任务范围】
端口/协议/应用分布、TopN（每 Worker Space-Saving 算法，管理线程合并）、包长与 TCP 标志分布、网络性能指标、1 分钟聚合输出、HLL 与 Count-Min Sketch 摘要（供 probe-ana）

【依赖】
T11、T20 接口。依赖的模块未合入时，按公共接口写桩或 mock。

【交付物】
`dp/stats`

【验收标准】
统计结果与离线脚本计算结果一致（误差符合算法界）

【补充说明】
Worker 内只做本地计数，合并在管理线程完成；跨线程读取计数器使用 T11 的统计块约定。

【分会话安排】
本任务计划分 2 个会话完成：
1. 端口/协议/应用分布、包长与 TCP 标志分布、网络性能指标、1 分钟聚合输出
2. 每 Worker TopN（Space-Saving）与管理线程合并、HyperLogLog 与 Count-Min Sketch 摘要（供 probe-ana 使用的输出格式）
每个会话只完成一个可独立合并的部分，使用 feature/<TID>-partN 分支；本会话完成第 1 部分后更新 PROGRESS.md 的下一步，PR 合入后再开下一会话。

【C 数据面约束】
- C11 + DPDK 24.11 LTS，meson 构建。x86_64 和 aarch64 都要编译通过，编译选项 -Wall -Wextra -Werror。没有 ARM 机器时用交叉编译 + qemu-user 运行单测。
- 热路径（Worker 逐包处理）禁止 malloc/free、锁、系统调用和日志打印。内存从 T11 定义的内存池或大页预分配；所有表和缓存都有容量上限，到达上限时走降级路径并计数，不能崩溃或无限增长。
- 跨核共享数据只用 C11 __atomic（acquire/release）或 DPDK 封装的原子接口，不能依赖 x86 的强内存序（鲲鹏是弱内存序）。结构体用 __rte_cache_aligned，热字段集中在第一个缓存行。
- 所有长度、偏移和计数使用前都做边界检查，禁止没有上限的循环和递归。
- 代码按 T11 的阶段接口（dp_stage）组织，不假设前后阶段在同一个核上运行（数据面同时支持 RTC 和 pipeline 调度）；只修改本阶段归属的会话字段，阶段之间只通过 pkt_meta 和会话指针传递数据。
- 多模和正则匹配一律通过 mpm_* 接口调用，不直接调用 Hyperscan/Vectorscan（T41 除外）。
- 测试要求：cmocka 单测；PCAP 回归（tests/pcap/ 输入 → JSON 期望输出逐字段比对）；ASan/UBSan；处理外部输入的代码必须有 libFuzzer harness；热路径代码附微基准（输出 ns/包 或 Gbps）。

【通用规则】
- 先读必读文档和公共接口，再动手。直接执行，不需要等我确认计划；文档没写清的地方按最合理的方式实现，并记录到 README 的"设计决策"一节。
- 每次只做当前任务或分片，不并行开发其他任务。只修改本任务负责的目录。不得修改 dp/include/、schema/ 下的公共接口；接口不够用时，在 docs/interface-change/T27-短说明.md 写变更申请（原因、建议改法、影响的模块），代码里先用本模块内的适配层过渡。
- 依赖的模块还没合入时，按公共接口写桩或 mock，不要去实现别的任务的模块。
- 不得拷贝或链接 GPL 代码（Suricata、Wireshark/tshark、Linux 内核等），只能参考公开协议规范或 RFC 自行实现。新增第三方依赖要在 README 列出名称、版本和许可证，只允许 BSD/MIT/Apache/ISC，LGPL 必须动态链接。
- 代码注释、README、提交信息使用中文。
- 结束前必须做到：
  1. docs/任务拆解.md 中"质量门禁 / CI 必过项"在本地全部通过；
  2. 在 dp/stats 的 README.md 写清设计说明、已知限制、与需求编号的对照，以及进度记录（已完成、未完成、下一步）；
  3. 提交到本任务分支并创建 PR（仓库没有配置远程时只在本地提交）；
  4. 按提示词末尾的“会话收尾”更新 PROGRESS.md、创建 PR 并回复总结。

【会话收尾】
1. x86 与鲲鹏两边都运行 `tools/ci_local.sh`，结果均须为 0 FAIL；把两边汇总贴进 PR 描述。
2. 在同一个 PR 中更新 docs/PROGRESS.md 的状态行，并在“交接记录”顶部写明完成内容、未完成事项、接口变更申请和下一步。
3. 创建目标为 main 的 PR；不得自行合并。等待评审与用户合并后，再开下一个会话。
4. 回复用户 PR 链接、完成与验证摘要，以及下一个任务 ID 和提示词位置。
```

**续接提示词（第 2 个会话）：**

```text
【会话开场】
1. 拉取最新 main：`git fetch origin main`，确认新分支基于 `origin/main`。
2. 阅读 docs/PROGRESS.md 的状态表和最新交接记录；上一个任务或分片的 PR 未合入 main 时，停止并告诉用户。
3. 阅读 docs/HANDOFF.md、docs/interfaces/、与当前任务相关的需求和实现方案章节。
4. 从最新 main 创建分支 `feature/T27-part2`；本任务的下一分片从 PROGRESS.md 的“下一步”继续。

继续探针项目任务 T27（dp/stats 流量统计）的第 2 部分：每 Worker TopN（Space-Saving）与管理线程合并、HyperLogLog 与 Count-Min Sketch 摘要（供 probe-ana 使用的输出格式）
代码仓库：https://github.com/dayao307/probe。

本会话只做第 2 部分。先从 docs/PROGRESS.md 最新交接记录的“下一步”继续，并阅读 docs/AI开发提示词.md 中 T27 一节、dp/stats 的 README 进度和相关公共接口。

【会话收尾】
1. x86 与鲲鹏两边都运行 `tools/ci_local.sh`，结果均须为 0 FAIL；把两边汇总贴进 PR 描述。
2. 在同一个 PR 中更新 docs/PROGRESS.md 的状态行，并在“交接记录”顶部写明完成内容、未完成事项、接口变更申请和下一步。
3. 创建目标为 main 的 PR；不得自行合并。等待评审与用户合并后，再开下一个会话。
4. 回复用户 PR 链接、完成与验证摘要，以及下一个任务 ID 和提示词位置。
```

# 阶段 3：应用识别与协议解析（串行）

## T30 应用识别

| 串行序号 | 前一任务 | 当前任务 | 后一任务 | 依赖 | 会话数 | 分支 |
|---|---|---|---|---|---|---|
| 14 | T27 | T30 | T31 | T11 | 1~2 | `feature/T30-part1` |

**提示词（第 1 个会话）：**

```text
【会话开场】
1. 拉取最新 main：`git fetch origin main`，确认新分支基于 `origin/main`。
2. 阅读 docs/PROGRESS.md 的状态表和最新交接记录；上一个任务或分片的 PR 未合入 main 时，停止并告诉用户。
3. 阅读 docs/HANDOFF.md、docs/interfaces/、与当前任务相关的需求和实现方案章节。
4. 从最新 main 创建分支 `feature/T30-part1`；本任务的下一分片从 PROGRESS.md 的“下一步”继续。

你负责探针项目的任务 T30：应用识别。

【项目背景】
你在参与"网络安全探针设备"的开发。这是商用闭源产品，旁路接入 100G 链路，完成收包、会话管理、协议解析、威胁检测、报文存储和可视化。
- 硬件：鲲鹏 920（ARM，2×48 核，2 个 NUMA，256GB 内存，openEuler 24.03，hns3 100G 网卡）和 x86 服务器，两种架构都要支持。
- 软件版本：DPDK 24.11 LTS（鲲鹏实装 24.11.3）；nDPI 6.0（LGPLv3，只允许动态链接）。
- 架构：数据面是自研 DPDK 程序（C11），每个 NUMA 运行一个独立实例；处理流程拆成统一接口的阶段，同一套代码支持 RTC（默认）和 pipeline 两类调度模式；控制面和 Web 后端用 Go，前端用 Vue3；离线处理（probe-offline）部署在 x86 上。
- 开发方式：按 docs/PROGRESS.md 的顺序逐个串行开发，每个会话完成一个任务或任务分片，通过 docs/HANDOFF.md 和 docs/PROGRESS.md 衔接。Web 暂缓，等待用户恢复；阶段 1 的四个 PR 合入 main 并冻结 T11/T12 后，才启动数据面序列。

【仓库与分支】
代码仓库：https://github.com/dayao307/probe
分支：feature/T30-part1。

必读文档：
- docs/需求文档.md：3.6 应用协议识别
- docs/实现方案.md：3.9 应用识别与协议解析（DP-APP / DP-META）
- docs/任务拆解.md：T30 任务卡片、"质量门禁"一章
- 公共接口（只读）：dp/include/*.h、schema/fields.yaml

【任务范围】
nDPI 6.0 封装（会话前 8 个载荷包，识别后释放状态）、自研特征库（域名/SNI/IP 前缀）、特征库热更新、自定义应用

【依赖】
T11。依赖的模块未合入时，按公共接口写桩或 mock。

【交付物】
测试与调优报告（docs/reports/），以及修复代码

【验收标准】
None

【补充说明】
使用 nDPI 6.0；LGPLv3 组件只允许动态链接，不得修改后静态链接进产品。

【分会话安排】
本任务计划分 2 个会话完成：
1. nDPI 封装：会话前 8 个载荷包送识别，识别完成后释放 nDPI 状态；识别结果写入 flow
2. 自研特征库（域名/SNI/IP 前缀）、特征库 RCU 热更新、自定义应用
每个会话只完成一个可独立合并的部分，使用 feature/<TID>-partN 分支；本会话完成第 1 部分后更新 PROGRESS.md 的下一步，PR 合入后再开下一会话。

【C 数据面约束】
- C11 + DPDK 24.11 LTS，meson 构建。x86_64 和 aarch64 都要编译通过，编译选项 -Wall -Wextra -Werror。没有 ARM 机器时用交叉编译 + qemu-user 运行单测。
- 热路径（Worker 逐包处理）禁止 malloc/free、锁、系统调用和日志打印。内存从 T11 定义的内存池或大页预分配；所有表和缓存都有容量上限，到达上限时走降级路径并计数，不能崩溃或无限增长。
- 跨核共享数据只用 C11 __atomic（acquire/release）或 DPDK 封装的原子接口，不能依赖 x86 的强内存序（鲲鹏是弱内存序）。结构体用 __rte_cache_aligned，热字段集中在第一个缓存行。
- 所有长度、偏移和计数使用前都做边界检查，禁止没有上限的循环和递归。
- 代码按 T11 的阶段接口（dp_stage）组织，不假设前后阶段在同一个核上运行（数据面同时支持 RTC 和 pipeline 调度）；只修改本阶段归属的会话字段，阶段之间只通过 pkt_meta 和会话指针传递数据。
- 多模和正则匹配一律通过 mpm_* 接口调用，不直接调用 Hyperscan/Vectorscan（T41 除外）。
- 测试要求：cmocka 单测；PCAP 回归（tests/pcap/ 输入 → JSON 期望输出逐字段比对）；ASan/UBSan；处理外部输入的代码必须有 libFuzzer harness；热路径代码附微基准（输出 ns/包 或 Gbps）。

【通用规则】
- 先读必读文档和公共接口，再动手。直接执行，不需要等我确认计划；文档没写清的地方按最合理的方式实现，并记录到 README 的"设计决策"一节。
- 每次只做当前任务或分片，不并行开发其他任务。只修改本任务负责的目录。不得修改 dp/include/、schema/ 下的公共接口；接口不够用时，在 docs/interface-change/T30-短说明.md 写变更申请（原因、建议改法、影响的模块），代码里先用本模块内的适配层过渡。
- 依赖的模块还没合入时，按公共接口写桩或 mock，不要去实现别的任务的模块。
- 不得拷贝或链接 GPL 代码（Suricata、Wireshark/tshark、Linux 内核等），只能参考公开协议规范或 RFC 自行实现。新增第三方依赖要在 README 列出名称、版本和许可证，只允许 BSD/MIT/Apache/ISC，LGPL 必须动态链接。
- 代码注释、README、提交信息使用中文。
- 结束前必须做到：
  1. docs/任务拆解.md 中"质量门禁 / CI 必过项"在本地全部通过；
  2. 在 dp/app 的 README.md 写清设计说明、已知限制、与需求编号的对照，以及进度记录（已完成、未完成、下一步）；
  3. 提交到本任务分支并创建 PR（仓库没有配置远程时只在本地提交）；
  4. 按提示词末尾的“会话收尾”更新 PROGRESS.md、创建 PR 并回复总结。

【会话收尾】
1. x86 与鲲鹏两边都运行 `tools/ci_local.sh`，结果均须为 0 FAIL；把两边汇总贴进 PR 描述。
2. 在同一个 PR 中更新 docs/PROGRESS.md 的状态行，并在“交接记录”顶部写明完成内容、未完成事项、接口变更申请和下一步。
3. 创建目标为 main 的 PR；不得自行合并。等待评审与用户合并后，再开下一个会话。
4. 回复用户 PR 链接、完成与验证摘要，以及下一个任务 ID 和提示词位置。
```

**续接提示词（第 2 个会话）：**

```text
【会话开场】
1. 拉取最新 main：`git fetch origin main`，确认新分支基于 `origin/main`。
2. 阅读 docs/PROGRESS.md 的状态表和最新交接记录；上一个任务或分片的 PR 未合入 main 时，停止并告诉用户。
3. 阅读 docs/HANDOFF.md、docs/interfaces/、与当前任务相关的需求和实现方案章节。
4. 从最新 main 创建分支 `feature/T30-part2`；本任务的下一分片从 PROGRESS.md 的“下一步”继续。

继续探针项目任务 T30（应用识别）的第 2 部分：自研特征库（域名/SNI/IP 前缀）、特征库 RCU 热更新、自定义应用
代码仓库：https://github.com/dayao307/probe。

本会话只做第 2 部分。先从 docs/PROGRESS.md 最新交接记录的“下一步”继续，并阅读 docs/AI开发提示词.md 中 T30 一节、dp/app 的 README 进度和相关公共接口。

【会话收尾】
1. x86 与鲲鹏两边都运行 `tools/ci_local.sh`，结果均须为 0 FAIL；把两边汇总贴进 PR 描述。
2. 在同一个 PR 中更新 docs/PROGRESS.md 的状态行，并在“交接记录”顶部写明完成内容、未完成事项、接口变更申请和下一步。
3. 创建目标为 main 的 PR；不得自行合并。等待评审与用户合并后，再开下一个会话。
4. 回复用户 PR 链接、完成与验证摘要，以及下一个任务 ID 和提示词位置。
```

## T31 HTTP/1.x

| 串行序号 | 前一任务 | 当前任务 | 后一任务 | 依赖 | 会话数 | 分支 |
|---|---|---|---|---|---|---|
| 15 | T30 | T31 | T32 | T11 | 2 | `feature/T31-part1` |

**提示词（第 1 个会话）：**

```text
【会话开场】
1. 拉取最新 main：`git fetch origin main`，确认新分支基于 `origin/main`。
2. 阅读 docs/PROGRESS.md 的状态表和最新交接记录；上一个任务或分片的 PR 未合入 main 时，停止并告诉用户。
3. 阅读 docs/HANDOFF.md、docs/interfaces/、与当前任务相关的需求和实现方案章节。
4. 从最新 main 创建分支 `feature/T31-part1`；本任务的下一分片从 PROGRESS.md 的“下一步”继续。

你负责探针项目的任务 T31：HTTP/1.x。

【项目背景】
你在参与"网络安全探针设备"的开发。这是商用闭源产品，旁路接入 100G 链路，完成收包、会话管理、协议解析、威胁检测、报文存储和可视化。
- 硬件：鲲鹏 920（ARM，2×48 核，2 个 NUMA，256GB 内存，openEuler 24.03，hns3 100G 网卡）和 x86 服务器，两种架构都要支持。
- 软件版本：DPDK 24.11 LTS（鲲鹏实装 24.11.3）；nDPI 6.0（LGPLv3，只允许动态链接）。
- 架构：数据面是自研 DPDK 程序（C11），每个 NUMA 运行一个独立实例；处理流程拆成统一接口的阶段，同一套代码支持 RTC（默认）和 pipeline 两类调度模式；控制面和 Web 后端用 Go，前端用 Vue3；离线处理（probe-offline）部署在 x86 上。
- 开发方式：按 docs/PROGRESS.md 的顺序逐个串行开发，每个会话完成一个任务或任务分片，通过 docs/HANDOFF.md 和 docs/PROGRESS.md 衔接。Web 暂缓，等待用户恢复；阶段 1 的四个 PR 合入 main 并冻结 T11/T12 后，才启动数据面序列。

【仓库与分支】
代码仓库：https://github.com/dayao307/probe
分支：feature/T31-part1。

必读文档：
- docs/需求文档.md：3.7 协议解析与元数据提取；附录 A
- docs/实现方案.md：3.9 应用识别与协议解析；3.10 检测引擎（检测缓冲区部分）
- docs/任务拆解.md：T31 任务卡片、"质量门禁"一章
- 公共接口（只读）：dp/include/*.h、schema/fields.yaml

【任务范围】
请求/响应头、Host/URI/状态码等字段；chunked、gzip/deflate（zlib-ng）、URL 多重解码与路径归一化（抗逃逸）；文件还原钩子；检测缓冲区 `http.*`

【依赖】
T11。依赖的模块未合入时，按公共接口写桩或 mock。

【交付物】
dp/proto/http 源码；单元测试；libFuzzer harness；tests/pcap/ 对应协议的期望输出（JSON）；README.md

【验收标准】
满足"解析器统一要求"；关键字段准确率 ≥ 99%（与期望输出比对）；单会话上下文内存与单包处理耗时在 README 中给出

【补充说明】
解压必须限制解压比和输出大小，防止解压炸弹。

【分会话安排】
本任务计划分 2 个会话完成：
1. 请求/响应行与头部解析、字段提取（Host/URI/Method/UA/状态码/Content-Type 等）、chunked、gzip/deflate 解压（zlib-ng，限制解压比与输出大小）
2. URL 多重解码与路径归一化（抗逃逸）、检测缓冲区 http.*、文件还原钩子、libFuzzer 与回归用例补全
每个会话只完成一个可独立合并的部分，使用 feature/<TID>-partN 分支；本会话完成第 1 部分后更新 PROGRESS.md 的下一步，PR 合入后再开下一会话。

【C 数据面约束】
- C11 + DPDK 24.11 LTS，meson 构建。x86_64 和 aarch64 都要编译通过，编译选项 -Wall -Wextra -Werror。没有 ARM 机器时用交叉编译 + qemu-user 运行单测。
- 热路径（Worker 逐包处理）禁止 malloc/free、锁、系统调用和日志打印。内存从 T11 定义的内存池或大页预分配；所有表和缓存都有容量上限，到达上限时走降级路径并计数，不能崩溃或无限增长。
- 跨核共享数据只用 C11 __atomic（acquire/release）或 DPDK 封装的原子接口，不能依赖 x86 的强内存序（鲲鹏是弱内存序）。结构体用 __rte_cache_aligned，热字段集中在第一个缓存行。
- 所有长度、偏移和计数使用前都做边界检查，禁止没有上限的循环和递归。
- 代码按 T11 的阶段接口（dp_stage）组织，不假设前后阶段在同一个核上运行（数据面同时支持 RTC 和 pipeline 调度）；只修改本阶段归属的会话字段，阶段之间只通过 pkt_meta 和会话指针传递数据。
- 多模和正则匹配一律通过 mpm_* 接口调用，不直接调用 Hyperscan/Vectorscan（T41 除外）。
- 测试要求：cmocka 单测；PCAP 回归（tests/pcap/ 输入 → JSON 期望输出逐字段比对）；ASan/UBSan；处理外部输入的代码必须有 libFuzzer harness；热路径代码附微基准（输出 ns/包 或 Gbps）。

【解析器统一要求】
- 实现 dp/include/proto_parser.h 中的 proto_parser 接口（probe / session_init / parse / gap / session_free / buffers），并在解析器注册表中注册。
- 流式解析：数据可能在任意字节处被切开，跨包状态保存在会话上下文中；上下文大小固定，从内存池分配。收到 gap() 回调后要能重新同步或安全放弃本会话的解析。
- 按需求文档 3.16 节"话单生成规则"输出协议话单：每个事务一条，带 txn_seq 和 txn_state；会话结束时冲刷未完成事务；每会话事务表有上限，满时最旧事务提前输出并计数；字段按附录 A.4。
- 字段截断长度可配置；输出字段名与 schema/fields.yaml 一致；按 T11 的检测缓冲区接口暴露数据供检测引擎使用。
- 回归用例覆盖 tests/pcap/ 下对应协议的全部样本，样本不足时补充（只用可再分发的公开样本或自己构造的报文，记录来源）。
- libFuzzer 连续运行 1 小时无崩溃、无 ASan/UBSan 报错。

【通用规则】
- 先读必读文档和公共接口，再动手。直接执行，不需要等我确认计划；文档没写清的地方按最合理的方式实现，并记录到 README 的"设计决策"一节。
- 每次只做当前任务或分片，不并行开发其他任务。只修改本任务负责的目录。不得修改 dp/include/、schema/ 下的公共接口；接口不够用时，在 docs/interface-change/T31-短说明.md 写变更申请（原因、建议改法、影响的模块），代码里先用本模块内的适配层过渡。
- 依赖的模块还没合入时，按公共接口写桩或 mock，不要去实现别的任务的模块。
- 不得拷贝或链接 GPL 代码（Suricata、Wireshark/tshark、Linux 内核等），只能参考公开协议规范或 RFC 自行实现。新增第三方依赖要在 README 列出名称、版本和许可证，只允许 BSD/MIT/Apache/ISC，LGPL 必须动态链接。
- 代码注释、README、提交信息使用中文。
- 结束前必须做到：
  1. docs/任务拆解.md 中"质量门禁 / CI 必过项"在本地全部通过；
  2. 在 dp/proto/http 的 README.md 写清设计说明、已知限制、与需求编号的对照，以及进度记录（已完成、未完成、下一步）；
  3. 提交到本任务分支并创建 PR（仓库没有配置远程时只在本地提交）；
  4. 按提示词末尾的“会话收尾”更新 PROGRESS.md、创建 PR 并回复总结。

【会话收尾】
1. x86 与鲲鹏两边都运行 `tools/ci_local.sh`，结果均须为 0 FAIL；把两边汇总贴进 PR 描述。
2. 在同一个 PR 中更新 docs/PROGRESS.md 的状态行，并在“交接记录”顶部写明完成内容、未完成事项、接口变更申请和下一步。
3. 创建目标为 main 的 PR；不得自行合并。等待评审与用户合并后，再开下一个会话。
4. 回复用户 PR 链接、完成与验证摘要，以及下一个任务 ID 和提示词位置。
```

**续接提示词（第 2 个会话）：**

```text
【会话开场】
1. 拉取最新 main：`git fetch origin main`，确认新分支基于 `origin/main`。
2. 阅读 docs/PROGRESS.md 的状态表和最新交接记录；上一个任务或分片的 PR 未合入 main 时，停止并告诉用户。
3. 阅读 docs/HANDOFF.md、docs/interfaces/、与当前任务相关的需求和实现方案章节。
4. 从最新 main 创建分支 `feature/T31-part2`；本任务的下一分片从 PROGRESS.md 的“下一步”继续。

继续探针项目任务 T31（HTTP/1.x）的第 2 部分：URL 多重解码与路径归一化（抗逃逸）、检测缓冲区 http.*、文件还原钩子、libFuzzer 与回归用例补全
代码仓库：https://github.com/dayao307/probe。

本会话只做第 2 部分。先从 docs/PROGRESS.md 最新交接记录的“下一步”继续，并阅读 docs/AI开发提示词.md 中 T31 一节、dp/proto/http 的 README 进度和相关公共接口。

【会话收尾】
1. x86 与鲲鹏两边都运行 `tools/ci_local.sh`，结果均须为 0 FAIL；把两边汇总贴进 PR 描述。
2. 在同一个 PR 中更新 docs/PROGRESS.md 的状态行，并在“交接记录”顶部写明完成内容、未完成事项、接口变更申请和下一步。
3. 创建目标为 main 的 PR；不得自行合并。等待评审与用户合并后，再开下一个会话。
4. 回复用户 PR 链接、完成与验证摘要，以及下一个任务 ID 和提示词位置。
```

## T32 DNS

| 串行序号 | 前一任务 | 当前任务 | 后一任务 | 依赖 | 会话数 | 分支 |
|---|---|---|---|---|---|---|
| 16 | T31 | T32 | T33 | T11 | 1 | `feature/T32-dns` |

**提示词（第 1 个会话）：**

```text
【会话开场】
1. 拉取最新 main：`git fetch origin main`，确认新分支基于 `origin/main`。
2. 阅读 docs/PROGRESS.md 的状态表和最新交接记录；上一个任务或分片的 PR 未合入 main 时，停止并告诉用户。
3. 阅读 docs/HANDOFF.md、docs/interfaces/、与当前任务相关的需求和实现方案章节。
4. 从最新 main 创建分支 `feature/T32-dns`；本任务的下一分片从 PROGRESS.md 的“下一步”继续。

你负责探针项目的任务 T32：DNS。

【项目背景】
你在参与"网络安全探针设备"的开发。这是商用闭源产品，旁路接入 100G 链路，完成收包、会话管理、协议解析、威胁检测、报文存储和可视化。
- 硬件：鲲鹏 920（ARM，2×48 核，2 个 NUMA，256GB 内存，openEuler 24.03，hns3 100G 网卡）和 x86 服务器，两种架构都要支持。
- 软件版本：DPDK 24.11 LTS（鲲鹏实装 24.11.3）；nDPI 6.0（LGPLv3，只允许动态链接）。
- 架构：数据面是自研 DPDK 程序（C11），每个 NUMA 运行一个独立实例；处理流程拆成统一接口的阶段，同一套代码支持 RTC（默认）和 pipeline 两类调度模式；控制面和 Web 后端用 Go，前端用 Vue3；离线处理（probe-offline）部署在 x86 上。
- 开发方式：按 docs/PROGRESS.md 的顺序逐个串行开发，每个会话完成一个任务或任务分片，通过 docs/HANDOFF.md 和 docs/PROGRESS.md 衔接。Web 暂缓，等待用户恢复；阶段 1 的四个 PR 合入 main 并冻结 T11/T12 后，才启动数据面序列。

【仓库与分支】
代码仓库：https://github.com/dayao307/probe
分支：feature/T32-dns。

必读文档：
- docs/需求文档.md：3.7 协议解析与元数据提取；附录 A
- docs/实现方案.md：3.9 应用识别与协议解析
- docs/任务拆解.md：T32 任务卡片、"质量门禁"一章
- 公共接口（只读）：dp/include/*.h、schema/fields.yaml

【任务范围】
UDP/TCP DNS、全部常见记录类型、压缩指针防循环、请求响应配对

【依赖】
T11。依赖的模块未合入时，按公共接口写桩或 mock。

【交付物】
dp/proto/dns 源码；单元测试；libFuzzer harness；tests/pcap/ 对应协议的期望输出（JSON）；README.md

【验收标准】
满足"解析器统一要求"；关键字段准确率 ≥ 99%（与期望输出比对）；单会话上下文内存与单包处理耗时在 README 中给出

【补充说明】
压缩指针必须防循环（限制跳转次数并检查只能向前引用）；TCP DNS 需处理长度前缀跨段。

【C 数据面约束】
- C11 + DPDK 24.11 LTS，meson 构建。x86_64 和 aarch64 都要编译通过，编译选项 -Wall -Wextra -Werror。没有 ARM 机器时用交叉编译 + qemu-user 运行单测。
- 热路径（Worker 逐包处理）禁止 malloc/free、锁、系统调用和日志打印。内存从 T11 定义的内存池或大页预分配；所有表和缓存都有容量上限，到达上限时走降级路径并计数，不能崩溃或无限增长。
- 跨核共享数据只用 C11 __atomic（acquire/release）或 DPDK 封装的原子接口，不能依赖 x86 的强内存序（鲲鹏是弱内存序）。结构体用 __rte_cache_aligned，热字段集中在第一个缓存行。
- 所有长度、偏移和计数使用前都做边界检查，禁止没有上限的循环和递归。
- 代码按 T11 的阶段接口（dp_stage）组织，不假设前后阶段在同一个核上运行（数据面同时支持 RTC 和 pipeline 调度）；只修改本阶段归属的会话字段，阶段之间只通过 pkt_meta 和会话指针传递数据。
- 多模和正则匹配一律通过 mpm_* 接口调用，不直接调用 Hyperscan/Vectorscan（T41 除外）。
- 测试要求：cmocka 单测；PCAP 回归（tests/pcap/ 输入 → JSON 期望输出逐字段比对）；ASan/UBSan；处理外部输入的代码必须有 libFuzzer harness；热路径代码附微基准（输出 ns/包 或 Gbps）。

【解析器统一要求】
- 实现 dp/include/proto_parser.h 中的 proto_parser 接口（probe / session_init / parse / gap / session_free / buffers），并在解析器注册表中注册。
- 流式解析：数据可能在任意字节处被切开，跨包状态保存在会话上下文中；上下文大小固定，从内存池分配。收到 gap() 回调后要能重新同步或安全放弃本会话的解析。
- 按需求文档 3.16 节"话单生成规则"输出协议话单：每个事务一条，带 txn_seq 和 txn_state；会话结束时冲刷未完成事务；每会话事务表有上限，满时最旧事务提前输出并计数；字段按附录 A.4。
- 字段截断长度可配置；输出字段名与 schema/fields.yaml 一致；按 T11 的检测缓冲区接口暴露数据供检测引擎使用。
- 回归用例覆盖 tests/pcap/ 下对应协议的全部样本，样本不足时补充（只用可再分发的公开样本或自己构造的报文，记录来源）。
- libFuzzer 连续运行 1 小时无崩溃、无 ASan/UBSan 报错。

【通用规则】
- 先读必读文档和公共接口，再动手。直接执行，不需要等我确认计划；文档没写清的地方按最合理的方式实现，并记录到 README 的"设计决策"一节。
- 每次只做当前任务或分片，不并行开发其他任务。只修改本任务负责的目录。不得修改 dp/include/、schema/ 下的公共接口；接口不够用时，在 docs/interface-change/T32-短说明.md 写变更申请（原因、建议改法、影响的模块），代码里先用本模块内的适配层过渡。
- 依赖的模块还没合入时，按公共接口写桩或 mock，不要去实现别的任务的模块。
- 不得拷贝或链接 GPL 代码（Suricata、Wireshark/tshark、Linux 内核等），只能参考公开协议规范或 RFC 自行实现。新增第三方依赖要在 README 列出名称、版本和许可证，只允许 BSD/MIT/Apache/ISC，LGPL 必须动态链接。
- 代码注释、README、提交信息使用中文。
- 结束前必须做到：
  1. docs/任务拆解.md 中"质量门禁 / CI 必过项"在本地全部通过；
  2. 在 dp/proto/dns 的 README.md 写清设计说明、已知限制、与需求编号的对照，以及进度记录（已完成、未完成、下一步）；
  3. 提交到本任务分支并创建 PR（仓库没有配置远程时只在本地提交）；
  4. 按提示词末尾的“会话收尾”更新 PROGRESS.md、创建 PR 并回复总结。

【会话收尾】
1. x86 与鲲鹏两边都运行 `tools/ci_local.sh`，结果均须为 0 FAIL；把两边汇总贴进 PR 描述。
2. 在同一个 PR 中更新 docs/PROGRESS.md 的状态行，并在“交接记录”顶部写明完成内容、未完成事项、接口变更申请和下一步。
3. 创建目标为 main 的 PR；不得自行合并。等待评审与用户合并后，再开下一个会话。
4. 回复用户 PR 链接、完成与验证摘要，以及下一个任务 ID 和提示词位置。
```

## T33 TLS 与 QUIC

| 串行序号 | 前一任务 | 当前任务 | 后一任务 | 依赖 | 会话数 | 分支 |
|---|---|---|---|---|---|---|
| 17 | T32 | T33 | T34 | T11 | 2 | `feature/T33-part1` |

**提示词（第 1 个会话）：**

```text
【会话开场】
1. 拉取最新 main：`git fetch origin main`，确认新分支基于 `origin/main`。
2. 阅读 docs/PROGRESS.md 的状态表和最新交接记录；上一个任务或分片的 PR 未合入 main 时，停止并告诉用户。
3. 阅读 docs/HANDOFF.md、docs/interfaces/、与当前任务相关的需求和实现方案章节。
4. 从最新 main 创建分支 `feature/T33-part1`；本任务的下一分片从 PROGRESS.md 的“下一步”继续。

你负责探针项目的任务 T33：TLS 与 QUIC。

【项目背景】
你在参与"网络安全探针设备"的开发。这是商用闭源产品，旁路接入 100G 链路，完成收包、会话管理、协议解析、威胁检测、报文存储和可视化。
- 硬件：鲲鹏 920（ARM，2×48 核，2 个 NUMA，256GB 内存，openEuler 24.03，hns3 100G 网卡）和 x86 服务器，两种架构都要支持。
- 软件版本：DPDK 24.11 LTS（鲲鹏实装 24.11.3）；nDPI 6.0（LGPLv3，只允许动态链接）。
- 架构：数据面是自研 DPDK 程序（C11），每个 NUMA 运行一个独立实例；处理流程拆成统一接口的阶段，同一套代码支持 RTC（默认）和 pipeline 两类调度模式；控制面和 Web 后端用 Go，前端用 Vue3；离线处理（probe-offline）部署在 x86 上。
- 开发方式：按 docs/PROGRESS.md 的顺序逐个串行开发，每个会话完成一个任务或任务分片，通过 docs/HANDOFF.md 和 docs/PROGRESS.md 衔接。Web 暂缓，等待用户恢复；阶段 1 的四个 PR 合入 main 并冻结 T11/T12 后，才启动数据面序列。

【仓库与分支】
代码仓库：https://github.com/dayao307/probe
分支：feature/T33-part1。

必读文档：
- docs/需求文档.md：3.7 协议解析与元数据提取；附录 A
- docs/实现方案.md：3.9 应用识别与协议解析；3.10 检测引擎（IOC：JA3/证书指纹）
- docs/任务拆解.md：T33 任务卡片、"质量门禁"一章
- 公共接口（只读）：dp/include/*.h、schema/fields.yaml

【任务范围】
ClientHello/ServerHello/证书解析（X.509 DER）、SNI/ALPN、JA3/JA3S/JA4、自签名/过期判断；QUIC Initial 包解密取 SNI

【依赖】
T11。依赖的模块未合入时，按公共接口写桩或 mock。

【交付物】
dp/proto/tls 源码；单元测试；libFuzzer harness；tests/pcap/ 对应协议的期望输出（JSON）；README.md

【验收标准】
满足"解析器统一要求"；关键字段准确率 ≥ 99%（与期望输出比对）；单会话上下文内存与单包处理耗时在 README 中给出

【补充说明】
ASN.1 解析限制嵌套深度和长度，不使用递归无上限的实现。

【分会话安排】
本任务计划分 2 个会话完成：
1. TLS ClientHello/ServerHello/Certificate 解析（X.509 DER，自研有界解析器）、SNI/ALPN、JA3/JA3S/JA4、自签名/过期判断、检测缓冲区 tls.*
2. QUIC Initial 包解密（按 RFC 9001 派生密钥）并提取 SNI/ALPN
每个会话只完成一个可独立合并的部分，使用 feature/<TID>-partN 分支；本会话完成第 1 部分后更新 PROGRESS.md 的下一步，PR 合入后再开下一会话。

【C 数据面约束】
- C11 + DPDK 24.11 LTS，meson 构建。x86_64 和 aarch64 都要编译通过，编译选项 -Wall -Wextra -Werror。没有 ARM 机器时用交叉编译 + qemu-user 运行单测。
- 热路径（Worker 逐包处理）禁止 malloc/free、锁、系统调用和日志打印。内存从 T11 定义的内存池或大页预分配；所有表和缓存都有容量上限，到达上限时走降级路径并计数，不能崩溃或无限增长。
- 跨核共享数据只用 C11 __atomic（acquire/release）或 DPDK 封装的原子接口，不能依赖 x86 的强内存序（鲲鹏是弱内存序）。结构体用 __rte_cache_aligned，热字段集中在第一个缓存行。
- 所有长度、偏移和计数使用前都做边界检查，禁止没有上限的循环和递归。
- 代码按 T11 的阶段接口（dp_stage）组织，不假设前后阶段在同一个核上运行（数据面同时支持 RTC 和 pipeline 调度）；只修改本阶段归属的会话字段，阶段之间只通过 pkt_meta 和会话指针传递数据。
- 多模和正则匹配一律通过 mpm_* 接口调用，不直接调用 Hyperscan/Vectorscan（T41 除外）。
- 测试要求：cmocka 单测；PCAP 回归（tests/pcap/ 输入 → JSON 期望输出逐字段比对）；ASan/UBSan；处理外部输入的代码必须有 libFuzzer harness；热路径代码附微基准（输出 ns/包 或 Gbps）。

【解析器统一要求】
- 实现 dp/include/proto_parser.h 中的 proto_parser 接口（probe / session_init / parse / gap / session_free / buffers），并在解析器注册表中注册。
- 流式解析：数据可能在任意字节处被切开，跨包状态保存在会话上下文中；上下文大小固定，从内存池分配。收到 gap() 回调后要能重新同步或安全放弃本会话的解析。
- 按需求文档 3.16 节"话单生成规则"输出协议话单：每个事务一条，带 txn_seq 和 txn_state；会话结束时冲刷未完成事务；每会话事务表有上限，满时最旧事务提前输出并计数；字段按附录 A.4。
- 字段截断长度可配置；输出字段名与 schema/fields.yaml 一致；按 T11 的检测缓冲区接口暴露数据供检测引擎使用。
- 回归用例覆盖 tests/pcap/ 下对应协议的全部样本，样本不足时补充（只用可再分发的公开样本或自己构造的报文，记录来源）。
- libFuzzer 连续运行 1 小时无崩溃、无 ASan/UBSan 报错。

【通用规则】
- 先读必读文档和公共接口，再动手。直接执行，不需要等我确认计划；文档没写清的地方按最合理的方式实现，并记录到 README 的"设计决策"一节。
- 每次只做当前任务或分片，不并行开发其他任务。只修改本任务负责的目录。不得修改 dp/include/、schema/ 下的公共接口；接口不够用时，在 docs/interface-change/T33-短说明.md 写变更申请（原因、建议改法、影响的模块），代码里先用本模块内的适配层过渡。
- 依赖的模块还没合入时，按公共接口写桩或 mock，不要去实现别的任务的模块。
- 不得拷贝或链接 GPL 代码（Suricata、Wireshark/tshark、Linux 内核等），只能参考公开协议规范或 RFC 自行实现。新增第三方依赖要在 README 列出名称、版本和许可证，只允许 BSD/MIT/Apache/ISC，LGPL 必须动态链接。
- 代码注释、README、提交信息使用中文。
- 结束前必须做到：
  1. docs/任务拆解.md 中"质量门禁 / CI 必过项"在本地全部通过；
  2. 在 dp/proto/tls 的 README.md 写清设计说明、已知限制、与需求编号的对照，以及进度记录（已完成、未完成、下一步）；
  3. 提交到本任务分支并创建 PR（仓库没有配置远程时只在本地提交）；
  4. 按提示词末尾的“会话收尾”更新 PROGRESS.md、创建 PR 并回复总结。

【会话收尾】
1. x86 与鲲鹏两边都运行 `tools/ci_local.sh`，结果均须为 0 FAIL；把两边汇总贴进 PR 描述。
2. 在同一个 PR 中更新 docs/PROGRESS.md 的状态行，并在“交接记录”顶部写明完成内容、未完成事项、接口变更申请和下一步。
3. 创建目标为 main 的 PR；不得自行合并。等待评审与用户合并后，再开下一个会话。
4. 回复用户 PR 链接、完成与验证摘要，以及下一个任务 ID 和提示词位置。
```

**续接提示词（第 2 个会话）：**

```text
【会话开场】
1. 拉取最新 main：`git fetch origin main`，确认新分支基于 `origin/main`。
2. 阅读 docs/PROGRESS.md 的状态表和最新交接记录；上一个任务或分片的 PR 未合入 main 时，停止并告诉用户。
3. 阅读 docs/HANDOFF.md、docs/interfaces/、与当前任务相关的需求和实现方案章节。
4. 从最新 main 创建分支 `feature/T33-part2`；本任务的下一分片从 PROGRESS.md 的“下一步”继续。

继续探针项目任务 T33（TLS 与 QUIC）的第 2 部分：QUIC Initial 包解密（按 RFC 9001 派生密钥）并提取 SNI/ALPN
代码仓库：https://github.com/dayao307/probe。

本会话只做第 2 部分。先从 docs/PROGRESS.md 最新交接记录的“下一步”继续，并阅读 docs/AI开发提示词.md 中 T33 一节、dp/proto/tls 的 README 进度和相关公共接口。

【会话收尾】
1. x86 与鲲鹏两边都运行 `tools/ci_local.sh`，结果均须为 0 FAIL；把两边汇总贴进 PR 描述。
2. 在同一个 PR 中更新 docs/PROGRESS.md 的状态行，并在“交接记录”顶部写明完成内容、未完成事项、接口变更申请和下一步。
3. 创建目标为 main 的 PR；不得自行合并。等待评审与用户合并后，再开下一个会话。
4. 回复用户 PR 链接、完成与验证摘要，以及下一个任务 ID 和提示词位置。
```

## T34 邮件协议

| 串行序号 | 前一任务 | 当前任务 | 后一任务 | 依赖 | 会话数 | 分支 |
|---|---|---|---|---|---|---|
| 18 | T33 | T34 | T35 | T11 | 1~2 | `feature/T34-part1` |

**提示词（第 1 个会话）：**

```text
【会话开场】
1. 拉取最新 main：`git fetch origin main`，确认新分支基于 `origin/main`。
2. 阅读 docs/PROGRESS.md 的状态表和最新交接记录；上一个任务或分片的 PR 未合入 main 时，停止并告诉用户。
3. 阅读 docs/HANDOFF.md、docs/interfaces/、与当前任务相关的需求和实现方案章节。
4. 从最新 main 创建分支 `feature/T34-part1`；本任务的下一分片从 PROGRESS.md 的“下一步”继续。

你负责探针项目的任务 T34：邮件协议。

【项目背景】
你在参与"网络安全探针设备"的开发。这是商用闭源产品，旁路接入 100G 链路，完成收包、会话管理、协议解析、威胁检测、报文存储和可视化。
- 硬件：鲲鹏 920（ARM，2×48 核，2 个 NUMA，256GB 内存，openEuler 24.03，hns3 100G 网卡）和 x86 服务器，两种架构都要支持。
- 软件版本：DPDK 24.11 LTS（鲲鹏实装 24.11.3）；nDPI 6.0（LGPLv3，只允许动态链接）。
- 架构：数据面是自研 DPDK 程序（C11），每个 NUMA 运行一个独立实例；处理流程拆成统一接口的阶段，同一套代码支持 RTC（默认）和 pipeline 两类调度模式；控制面和 Web 后端用 Go，前端用 Vue3；离线处理（probe-offline）部署在 x86 上。
- 开发方式：按 docs/PROGRESS.md 的顺序逐个串行开发，每个会话完成一个任务或任务分片，通过 docs/HANDOFF.md 和 docs/PROGRESS.md 衔接。Web 暂缓，等待用户恢复；阶段 1 的四个 PR 合入 main 并冻结 T11/T12 后，才启动数据面序列。

【仓库与分支】
代码仓库：https://github.com/dayao307/probe
分支：feature/T34-part1。

必读文档：
- docs/需求文档.md：3.7 协议解析与元数据提取；3.8.4 文件还原与检测
- docs/实现方案.md：3.9 应用识别与协议解析；3.10.3 文件还原
- docs/任务拆解.md：T34 任务卡片、"质量门禁"一章
- 公共接口（只读）：dp/include/*.h、schema/fields.yaml

【任务范围】
SMTP/POP3/IMAP 命令与响应、STARTTLS 识别、MIME 解析（Base64/QP 解码）、附件还原钩子

【依赖】
T11。依赖的模块未合入时，按公共接口写桩或 mock。

【交付物】
dp/proto/smtp、pop3、imap 源码；单元测试；libFuzzer harness；tests/pcap/ 对应协议的期望输出（JSON）；README.md

【验收标准】
满足"解析器统一要求"；关键字段准确率 ≥ 99%（与期望输出比对）；单会话上下文内存与单包处理耗时在 README 中给出

【分会话安排】
本任务计划分 2 个会话完成：
1. SMTP/POP3/IMAP 命令与响应解析、发件人/收件人/主题/认证用户名、STARTTLS 识别
2. MIME 解析（多层 multipart、Base64/QP 解码）、附件还原钩子
每个会话只完成一个可独立合并的部分，使用 feature/<TID>-partN 分支；本会话完成第 1 部分后更新 PROGRESS.md 的下一步，PR 合入后再开下一会话。

【C 数据面约束】
- C11 + DPDK 24.11 LTS，meson 构建。x86_64 和 aarch64 都要编译通过，编译选项 -Wall -Wextra -Werror。没有 ARM 机器时用交叉编译 + qemu-user 运行单测。
- 热路径（Worker 逐包处理）禁止 malloc/free、锁、系统调用和日志打印。内存从 T11 定义的内存池或大页预分配；所有表和缓存都有容量上限，到达上限时走降级路径并计数，不能崩溃或无限增长。
- 跨核共享数据只用 C11 __atomic（acquire/release）或 DPDK 封装的原子接口，不能依赖 x86 的强内存序（鲲鹏是弱内存序）。结构体用 __rte_cache_aligned，热字段集中在第一个缓存行。
- 所有长度、偏移和计数使用前都做边界检查，禁止没有上限的循环和递归。
- 代码按 T11 的阶段接口（dp_stage）组织，不假设前后阶段在同一个核上运行（数据面同时支持 RTC 和 pipeline 调度）；只修改本阶段归属的会话字段，阶段之间只通过 pkt_meta 和会话指针传递数据。
- 多模和正则匹配一律通过 mpm_* 接口调用，不直接调用 Hyperscan/Vectorscan（T41 除外）。
- 测试要求：cmocka 单测；PCAP 回归（tests/pcap/ 输入 → JSON 期望输出逐字段比对）；ASan/UBSan；处理外部输入的代码必须有 libFuzzer harness；热路径代码附微基准（输出 ns/包 或 Gbps）。

【解析器统一要求】
- 实现 dp/include/proto_parser.h 中的 proto_parser 接口（probe / session_init / parse / gap / session_free / buffers），并在解析器注册表中注册。
- 流式解析：数据可能在任意字节处被切开，跨包状态保存在会话上下文中；上下文大小固定，从内存池分配。收到 gap() 回调后要能重新同步或安全放弃本会话的解析。
- 按需求文档 3.16 节"话单生成规则"输出协议话单：每个事务一条，带 txn_seq 和 txn_state；会话结束时冲刷未完成事务；每会话事务表有上限，满时最旧事务提前输出并计数；字段按附录 A.4。
- 字段截断长度可配置；输出字段名与 schema/fields.yaml 一致；按 T11 的检测缓冲区接口暴露数据供检测引擎使用。
- 回归用例覆盖 tests/pcap/ 下对应协议的全部样本，样本不足时补充（只用可再分发的公开样本或自己构造的报文，记录来源）。
- libFuzzer 连续运行 1 小时无崩溃、无 ASan/UBSan 报错。

【通用规则】
- 先读必读文档和公共接口，再动手。直接执行，不需要等我确认计划；文档没写清的地方按最合理的方式实现，并记录到 README 的"设计决策"一节。
- 每次只做当前任务或分片，不并行开发其他任务。只修改本任务负责的目录。不得修改 dp/include/、schema/ 下的公共接口；接口不够用时，在 docs/interface-change/T34-短说明.md 写变更申请（原因、建议改法、影响的模块），代码里先用本模块内的适配层过渡。
- 依赖的模块还没合入时，按公共接口写桩或 mock，不要去实现别的任务的模块。
- 不得拷贝或链接 GPL 代码（Suricata、Wireshark/tshark、Linux 内核等），只能参考公开协议规范或 RFC 自行实现。新增第三方依赖要在 README 列出名称、版本和许可证，只允许 BSD/MIT/Apache/ISC，LGPL 必须动态链接。
- 代码注释、README、提交信息使用中文。
- 结束前必须做到：
  1. docs/任务拆解.md 中"质量门禁 / CI 必过项"在本地全部通过；
  2. 在 dp/proto/smtp、pop3、imap 的 README.md 写清设计说明、已知限制、与需求编号的对照，以及进度记录（已完成、未完成、下一步）；
  3. 提交到本任务分支并创建 PR（仓库没有配置远程时只在本地提交）；
  4. 按提示词末尾的“会话收尾”更新 PROGRESS.md、创建 PR 并回复总结。

【会话收尾】
1. x86 与鲲鹏两边都运行 `tools/ci_local.sh`，结果均须为 0 FAIL；把两边汇总贴进 PR 描述。
2. 在同一个 PR 中更新 docs/PROGRESS.md 的状态行，并在“交接记录”顶部写明完成内容、未完成事项、接口变更申请和下一步。
3. 创建目标为 main 的 PR；不得自行合并。等待评审与用户合并后，再开下一个会话。
4. 回复用户 PR 链接、完成与验证摘要，以及下一个任务 ID 和提示词位置。
```

**续接提示词（第 2 个会话）：**

```text
【会话开场】
1. 拉取最新 main：`git fetch origin main`，确认新分支基于 `origin/main`。
2. 阅读 docs/PROGRESS.md 的状态表和最新交接记录；上一个任务或分片的 PR 未合入 main 时，停止并告诉用户。
3. 阅读 docs/HANDOFF.md、docs/interfaces/、与当前任务相关的需求和实现方案章节。
4. 从最新 main 创建分支 `feature/T34-part2`；本任务的下一分片从 PROGRESS.md 的“下一步”继续。

继续探针项目任务 T34（邮件协议）的第 2 部分：MIME 解析（多层 multipart、Base64/QP 解码）、附件还原钩子
代码仓库：https://github.com/dayao307/probe。

本会话只做第 2 部分。先从 docs/PROGRESS.md 最新交接记录的“下一步”继续，并阅读 docs/AI开发提示词.md 中 T34 一节、dp/proto/smtp、pop3、imap 的 README 进度和相关公共接口。

【会话收尾】
1. x86 与鲲鹏两边都运行 `tools/ci_local.sh`，结果均须为 0 FAIL；把两边汇总贴进 PR 描述。
2. 在同一个 PR 中更新 docs/PROGRESS.md 的状态行，并在“交接记录”顶部写明完成内容、未完成事项、接口变更申请和下一步。
3. 创建目标为 main 的 PR；不得自行合并。等待评审与用户合并后，再开下一个会话。
4. 回复用户 PR 链接、完成与验证摘要，以及下一个任务 ID 和提示词位置。
```

## T35 FTP/TFTP

| 串行序号 | 前一任务 | 当前任务 | 后一任务 | 依赖 | 会话数 | 分支 |
|---|---|---|---|---|---|---|
| 19 | T34 | T35 | T36 | T11、T22 接口 | 1 | `feature/T35-ftp` |

**提示词（第 1 个会话）：**

```text
【会话开场】
1. 拉取最新 main：`git fetch origin main`，确认新分支基于 `origin/main`。
2. 阅读 docs/PROGRESS.md 的状态表和最新交接记录；上一个任务或分片的 PR 未合入 main 时，停止并告诉用户。
3. 阅读 docs/HANDOFF.md、docs/interfaces/、与当前任务相关的需求和实现方案章节。
4. 从最新 main 创建分支 `feature/T35-ftp`；本任务的下一分片从 PROGRESS.md 的“下一步”继续。

你负责探针项目的任务 T35：FTP/TFTP。

【项目背景】
你在参与"网络安全探针设备"的开发。这是商用闭源产品，旁路接入 100G 链路，完成收包、会话管理、协议解析、威胁检测、报文存储和可视化。
- 硬件：鲲鹏 920（ARM，2×48 核，2 个 NUMA，256GB 内存，openEuler 24.03，hns3 100G 网卡）和 x86 服务器，两种架构都要支持。
- 软件版本：DPDK 24.11 LTS（鲲鹏实装 24.11.3）；nDPI 6.0（LGPLv3，只允许动态链接）。
- 架构：数据面是自研 DPDK 程序（C11），每个 NUMA 运行一个独立实例；处理流程拆成统一接口的阶段，同一套代码支持 RTC（默认）和 pipeline 两类调度模式；控制面和 Web 后端用 Go，前端用 Vue3；离线处理（probe-offline）部署在 x86 上。
- 开发方式：按 docs/PROGRESS.md 的顺序逐个串行开发，每个会话完成一个任务或任务分片，通过 docs/HANDOFF.md 和 docs/PROGRESS.md 衔接。Web 暂缓，等待用户恢复；阶段 1 的四个 PR 合入 main 并冻结 T11/T12 后，才启动数据面序列。

【仓库与分支】
代码仓库：https://github.com/dayao307/probe
分支：feature/T35-ftp。

必读文档：
- docs/需求文档.md：3.7 协议解析与元数据提取；3.8.4 文件还原与检测
- docs/实现方案.md：3.9 应用识别与协议解析；3.7 流表与会话管理（预期会话）
- docs/任务拆解.md：T35 任务卡片、"质量门禁"一章
- 公共接口（只读）：dp/include/*.h、schema/fields.yaml

【任务范围】
控制通道命令、PORT/PASV/EPSV 解析与数据通道关联（预期会话表）、文件还原钩子

【依赖】
T11、T22 接口。依赖的模块未合入时，按公共接口写桩或 mock。

【交付物】
dp/proto/ftp 源码；单元测试；libFuzzer harness；tests/pcap/ 对应协议的期望输出（JSON）；README.md

【验收标准】
满足"解析器统一要求"；关键字段准确率 ≥ 99%（与期望输出比对）；单会话上下文内存与单包处理耗时在 README 中给出

【补充说明】
数据通道关联需要 T22 的"预期会话表"接口；若尚未合入，按 T11 头文件写桩。注意数据通道可能落在不同 Worker，按 T11 约定的方式处理。

【C 数据面约束】
- C11 + DPDK 24.11 LTS，meson 构建。x86_64 和 aarch64 都要编译通过，编译选项 -Wall -Wextra -Werror。没有 ARM 机器时用交叉编译 + qemu-user 运行单测。
- 热路径（Worker 逐包处理）禁止 malloc/free、锁、系统调用和日志打印。内存从 T11 定义的内存池或大页预分配；所有表和缓存都有容量上限，到达上限时走降级路径并计数，不能崩溃或无限增长。
- 跨核共享数据只用 C11 __atomic（acquire/release）或 DPDK 封装的原子接口，不能依赖 x86 的强内存序（鲲鹏是弱内存序）。结构体用 __rte_cache_aligned，热字段集中在第一个缓存行。
- 所有长度、偏移和计数使用前都做边界检查，禁止没有上限的循环和递归。
- 代码按 T11 的阶段接口（dp_stage）组织，不假设前后阶段在同一个核上运行（数据面同时支持 RTC 和 pipeline 调度）；只修改本阶段归属的会话字段，阶段之间只通过 pkt_meta 和会话指针传递数据。
- 多模和正则匹配一律通过 mpm_* 接口调用，不直接调用 Hyperscan/Vectorscan（T41 除外）。
- 测试要求：cmocka 单测；PCAP 回归（tests/pcap/ 输入 → JSON 期望输出逐字段比对）；ASan/UBSan；处理外部输入的代码必须有 libFuzzer harness；热路径代码附微基准（输出 ns/包 或 Gbps）。

【解析器统一要求】
- 实现 dp/include/proto_parser.h 中的 proto_parser 接口（probe / session_init / parse / gap / session_free / buffers），并在解析器注册表中注册。
- 流式解析：数据可能在任意字节处被切开，跨包状态保存在会话上下文中；上下文大小固定，从内存池分配。收到 gap() 回调后要能重新同步或安全放弃本会话的解析。
- 按需求文档 3.16 节"话单生成规则"输出协议话单：每个事务一条，带 txn_seq 和 txn_state；会话结束时冲刷未完成事务；每会话事务表有上限，满时最旧事务提前输出并计数；字段按附录 A.4。
- 字段截断长度可配置；输出字段名与 schema/fields.yaml 一致；按 T11 的检测缓冲区接口暴露数据供检测引擎使用。
- 回归用例覆盖 tests/pcap/ 下对应协议的全部样本，样本不足时补充（只用可再分发的公开样本或自己构造的报文，记录来源）。
- libFuzzer 连续运行 1 小时无崩溃、无 ASan/UBSan 报错。

【通用规则】
- 先读必读文档和公共接口，再动手。直接执行，不需要等我确认计划；文档没写清的地方按最合理的方式实现，并记录到 README 的"设计决策"一节。
- 每次只做当前任务或分片，不并行开发其他任务。只修改本任务负责的目录。不得修改 dp/include/、schema/ 下的公共接口；接口不够用时，在 docs/interface-change/T35-短说明.md 写变更申请（原因、建议改法、影响的模块），代码里先用本模块内的适配层过渡。
- 依赖的模块还没合入时，按公共接口写桩或 mock，不要去实现别的任务的模块。
- 不得拷贝或链接 GPL 代码（Suricata、Wireshark/tshark、Linux 内核等），只能参考公开协议规范或 RFC 自行实现。新增第三方依赖要在 README 列出名称、版本和许可证，只允许 BSD/MIT/Apache/ISC，LGPL 必须动态链接。
- 代码注释、README、提交信息使用中文。
- 结束前必须做到：
  1. docs/任务拆解.md 中"质量门禁 / CI 必过项"在本地全部通过；
  2. 在 dp/proto/ftp 的 README.md 写清设计说明、已知限制、与需求编号的对照，以及进度记录（已完成、未完成、下一步）；
  3. 提交到本任务分支并创建 PR（仓库没有配置远程时只在本地提交）；
  4. 按提示词末尾的“会话收尾”更新 PROGRESS.md、创建 PR 并回复总结。

【会话收尾】
1. x86 与鲲鹏两边都运行 `tools/ci_local.sh`，结果均须为 0 FAIL；把两边汇总贴进 PR 描述。
2. 在同一个 PR 中更新 docs/PROGRESS.md 的状态行，并在“交接记录”顶部写明完成内容、未完成事项、接口变更申请和下一步。
3. 创建目标为 main 的 PR；不得自行合并。等待评审与用户合并后，再开下一个会话。
4. 回复用户 PR 链接、完成与验证摘要，以及下一个任务 ID 和提示词位置。
```

## T36 SMB2/3

| 串行序号 | 前一任务 | 当前任务 | 后一任务 | 依赖 | 会话数 | 分支 |
|---|---|---|---|---|---|---|
| 20 | T35 | T36 | T37 | T11 | 2 | `feature/T36-part1` |

**提示词（第 1 个会话）：**

```text
【会话开场】
1. 拉取最新 main：`git fetch origin main`，确认新分支基于 `origin/main`。
2. 阅读 docs/PROGRESS.md 的状态表和最新交接记录；上一个任务或分片的 PR 未合入 main 时，停止并告诉用户。
3. 阅读 docs/HANDOFF.md、docs/interfaces/、与当前任务相关的需求和实现方案章节。
4. 从最新 main 创建分支 `feature/T36-part1`；本任务的下一分片从 PROGRESS.md 的“下一步”继续。

你负责探针项目的任务 T36：SMB2/3。

【项目背景】
你在参与"网络安全探针设备"的开发。这是商用闭源产品，旁路接入 100G 链路，完成收包、会话管理、协议解析、威胁检测、报文存储和可视化。
- 硬件：鲲鹏 920（ARM，2×48 核，2 个 NUMA，256GB 内存，openEuler 24.03，hns3 100G 网卡）和 x86 服务器，两种架构都要支持。
- 软件版本：DPDK 24.11 LTS（鲲鹏实装 24.11.3）；nDPI 6.0（LGPLv3，只允许动态链接）。
- 架构：数据面是自研 DPDK 程序（C11），每个 NUMA 运行一个独立实例；处理流程拆成统一接口的阶段，同一套代码支持 RTC（默认）和 pipeline 两类调度模式；控制面和 Web 后端用 Go，前端用 Vue3；离线处理（probe-offline）部署在 x86 上。
- 开发方式：按 docs/PROGRESS.md 的顺序逐个串行开发，每个会话完成一个任务或任务分片，通过 docs/HANDOFF.md 和 docs/PROGRESS.md 衔接。Web 暂缓，等待用户恢复；阶段 1 的四个 PR 合入 main 并冻结 T11/T12 后，才启动数据面序列。

【仓库与分支】
代码仓库：https://github.com/dayao307/probe
分支：feature/T36-part1。

必读文档：
- docs/需求文档.md：3.7 协议解析与元数据提取；3.8.4 文件还原与检测
- docs/实现方案.md：3.9 应用识别与协议解析；3.10.3 文件还原
- docs/任务拆解.md：T36 任务卡片、"质量门禁"一章
- 公共接口（只读）：dp/include/*.h、schema/fields.yaml

【任务范围】
协商、会话建立（NTLMSSP 用户名/域）、Tree Connect、Create/Read/Write/Close、文件还原钩子

【依赖】
T11。依赖的模块未合入时，按公共接口写桩或 mock。

【交付物】
dp/proto/smb 源码；单元测试；libFuzzer harness；tests/pcap/ 对应协议的期望输出（JSON）；README.md

【验收标准】
满足"解析器统一要求"；关键字段准确率 ≥ 99%（与期望输出比对）；单会话上下文内存与单包处理耗时在 README 中给出

【补充说明】
SMB3 加密会话只记录元数据，不尝试解密。

【分会话安排】
本任务计划分 2 个会话完成：
1. NetBIOS 会话头、SMB2/3 协商、Session Setup（NTLMSSP 提取用户名/域/主机名）、Tree Connect
2. Create/Read/Write/Close 跟踪、文件名与操作类型字段、文件还原钩子（按 FileId 与偏移拼接）
每个会话只完成一个可独立合并的部分，使用 feature/<TID>-partN 分支；本会话完成第 1 部分后更新 PROGRESS.md 的下一步，PR 合入后再开下一会话。

【C 数据面约束】
- C11 + DPDK 24.11 LTS，meson 构建。x86_64 和 aarch64 都要编译通过，编译选项 -Wall -Wextra -Werror。没有 ARM 机器时用交叉编译 + qemu-user 运行单测。
- 热路径（Worker 逐包处理）禁止 malloc/free、锁、系统调用和日志打印。内存从 T11 定义的内存池或大页预分配；所有表和缓存都有容量上限，到达上限时走降级路径并计数，不能崩溃或无限增长。
- 跨核共享数据只用 C11 __atomic（acquire/release）或 DPDK 封装的原子接口，不能依赖 x86 的强内存序（鲲鹏是弱内存序）。结构体用 __rte_cache_aligned，热字段集中在第一个缓存行。
- 所有长度、偏移和计数使用前都做边界检查，禁止没有上限的循环和递归。
- 代码按 T11 的阶段接口（dp_stage）组织，不假设前后阶段在同一个核上运行（数据面同时支持 RTC 和 pipeline 调度）；只修改本阶段归属的会话字段，阶段之间只通过 pkt_meta 和会话指针传递数据。
- 多模和正则匹配一律通过 mpm_* 接口调用，不直接调用 Hyperscan/Vectorscan（T41 除外）。
- 测试要求：cmocka 单测；PCAP 回归（tests/pcap/ 输入 → JSON 期望输出逐字段比对）；ASan/UBSan；处理外部输入的代码必须有 libFuzzer harness；热路径代码附微基准（输出 ns/包 或 Gbps）。

【解析器统一要求】
- 实现 dp/include/proto_parser.h 中的 proto_parser 接口（probe / session_init / parse / gap / session_free / buffers），并在解析器注册表中注册。
- 流式解析：数据可能在任意字节处被切开，跨包状态保存在会话上下文中；上下文大小固定，从内存池分配。收到 gap() 回调后要能重新同步或安全放弃本会话的解析。
- 按需求文档 3.16 节"话单生成规则"输出协议话单：每个事务一条，带 txn_seq 和 txn_state；会话结束时冲刷未完成事务；每会话事务表有上限，满时最旧事务提前输出并计数；字段按附录 A.4。
- 字段截断长度可配置；输出字段名与 schema/fields.yaml 一致；按 T11 的检测缓冲区接口暴露数据供检测引擎使用。
- 回归用例覆盖 tests/pcap/ 下对应协议的全部样本，样本不足时补充（只用可再分发的公开样本或自己构造的报文，记录来源）。
- libFuzzer 连续运行 1 小时无崩溃、无 ASan/UBSan 报错。

【通用规则】
- 先读必读文档和公共接口，再动手。直接执行，不需要等我确认计划；文档没写清的地方按最合理的方式实现，并记录到 README 的"设计决策"一节。
- 每次只做当前任务或分片，不并行开发其他任务。只修改本任务负责的目录。不得修改 dp/include/、schema/ 下的公共接口；接口不够用时，在 docs/interface-change/T36-短说明.md 写变更申请（原因、建议改法、影响的模块），代码里先用本模块内的适配层过渡。
- 依赖的模块还没合入时，按公共接口写桩或 mock，不要去实现别的任务的模块。
- 不得拷贝或链接 GPL 代码（Suricata、Wireshark/tshark、Linux 内核等），只能参考公开协议规范或 RFC 自行实现。新增第三方依赖要在 README 列出名称、版本和许可证，只允许 BSD/MIT/Apache/ISC，LGPL 必须动态链接。
- 代码注释、README、提交信息使用中文。
- 结束前必须做到：
  1. docs/任务拆解.md 中"质量门禁 / CI 必过项"在本地全部通过；
  2. 在 dp/proto/smb 的 README.md 写清设计说明、已知限制、与需求编号的对照，以及进度记录（已完成、未完成、下一步）；
  3. 提交到本任务分支并创建 PR（仓库没有配置远程时只在本地提交）；
  4. 按提示词末尾的“会话收尾”更新 PROGRESS.md、创建 PR 并回复总结。

【会话收尾】
1. x86 与鲲鹏两边都运行 `tools/ci_local.sh`，结果均须为 0 FAIL；把两边汇总贴进 PR 描述。
2. 在同一个 PR 中更新 docs/PROGRESS.md 的状态行，并在“交接记录”顶部写明完成内容、未完成事项、接口变更申请和下一步。
3. 创建目标为 main 的 PR；不得自行合并。等待评审与用户合并后，再开下一个会话。
4. 回复用户 PR 链接、完成与验证摘要，以及下一个任务 ID 和提示词位置。
```

**续接提示词（第 2 个会话）：**

```text
【会话开场】
1. 拉取最新 main：`git fetch origin main`，确认新分支基于 `origin/main`。
2. 阅读 docs/PROGRESS.md 的状态表和最新交接记录；上一个任务或分片的 PR 未合入 main 时，停止并告诉用户。
3. 阅读 docs/HANDOFF.md、docs/interfaces/、与当前任务相关的需求和实现方案章节。
4. 从最新 main 创建分支 `feature/T36-part2`；本任务的下一分片从 PROGRESS.md 的“下一步”继续。

继续探针项目任务 T36（SMB2/3）的第 2 部分：Create/Read/Write/Close 跟踪、文件名与操作类型字段、文件还原钩子（按 FileId 与偏移拼接）
代码仓库：https://github.com/dayao307/probe。

本会话只做第 2 部分。先从 docs/PROGRESS.md 最新交接记录的“下一步”继续，并阅读 docs/AI开发提示词.md 中 T36 一节、dp/proto/smb 的 README 进度和相关公共接口。

【会话收尾】
1. x86 与鲲鹏两边都运行 `tools/ci_local.sh`，结果均须为 0 FAIL；把两边汇总贴进 PR 描述。
2. 在同一个 PR 中更新 docs/PROGRESS.md 的状态行，并在“交接记录”顶部写明完成内容、未完成事项、接口变更申请和下一步。
3. 创建目标为 main 的 PR；不得自行合并。等待评审与用户合并后，再开下一个会话。
4. 回复用户 PR 链接、完成与验证摘要，以及下一个任务 ID 和提示词位置。
```

## T37 远程访问协议

| 串行序号 | 前一任务 | 当前任务 | 后一任务 | 依赖 | 会话数 | 分支 |
|---|---|---|---|---|---|---|
| 21 | T36 | T37 | T39 | T11 | 1 | `feature/T37-remote` |

**提示词（第 1 个会话）：**

```text
【会话开场】
1. 拉取最新 main：`git fetch origin main`，确认新分支基于 `origin/main`。
2. 阅读 docs/PROGRESS.md 的状态表和最新交接记录；上一个任务或分片的 PR 未合入 main 时，停止并告诉用户。
3. 阅读 docs/HANDOFF.md、docs/interfaces/、与当前任务相关的需求和实现方案章节。
4. 从最新 main 创建分支 `feature/T37-remote`；本任务的下一分片从 PROGRESS.md 的“下一步”继续。

你负责探针项目的任务 T37：远程访问协议。

【项目背景】
你在参与"网络安全探针设备"的开发。这是商用闭源产品，旁路接入 100G 链路，完成收包、会话管理、协议解析、威胁检测、报文存储和可视化。
- 硬件：鲲鹏 920（ARM，2×48 核，2 个 NUMA，256GB 内存，openEuler 24.03，hns3 100G 网卡）和 x86 服务器，两种架构都要支持。
- 软件版本：DPDK 24.11 LTS（鲲鹏实装 24.11.3）；nDPI 6.0（LGPLv3，只允许动态链接）。
- 架构：数据面是自研 DPDK 程序（C11），每个 NUMA 运行一个独立实例；处理流程拆成统一接口的阶段，同一套代码支持 RTC（默认）和 pipeline 两类调度模式；控制面和 Web 后端用 Go，前端用 Vue3；离线处理（probe-offline）部署在 x86 上。
- 开发方式：按 docs/PROGRESS.md 的顺序逐个串行开发，每个会话完成一个任务或任务分片，通过 docs/HANDOFF.md 和 docs/PROGRESS.md 衔接。Web 暂缓，等待用户恢复；阶段 1 的四个 PR 合入 main 并冻结 T11/T12 后，才启动数据面序列。

【仓库与分支】
代码仓库：https://github.com/dayao307/probe
分支：feature/T37-remote。

必读文档：
- docs/需求文档.md：3.7 协议解析与元数据提取
- docs/实现方案.md：3.9 应用识别与协议解析
- docs/任务拆解.md：T37 任务卡片、"质量门禁"一章
- 公共接口（只读）：dp/include/*.h、schema/fields.yaml

【任务范围】
SSH（版本、算法协商）、Telnet（用户名提取）、RDP（Cookie、协商）、VNC（版本、认证结果）

【依赖】
T11。依赖的模块未合入时，按公共接口写桩或 mock。

【交付物】
dp/proto/ssh、telnet、rdp、vnc 源码；单元测试；libFuzzer harness；tests/pcap/ 对应协议的期望输出（JSON）；README.md

【验收标准】
满足"解析器统一要求"；关键字段准确率 ≥ 99%（与期望输出比对）；单会话上下文内存与单包处理耗时在 README 中给出

【C 数据面约束】
- C11 + DPDK 24.11 LTS，meson 构建。x86_64 和 aarch64 都要编译通过，编译选项 -Wall -Wextra -Werror。没有 ARM 机器时用交叉编译 + qemu-user 运行单测。
- 热路径（Worker 逐包处理）禁止 malloc/free、锁、系统调用和日志打印。内存从 T11 定义的内存池或大页预分配；所有表和缓存都有容量上限，到达上限时走降级路径并计数，不能崩溃或无限增长。
- 跨核共享数据只用 C11 __atomic（acquire/release）或 DPDK 封装的原子接口，不能依赖 x86 的强内存序（鲲鹏是弱内存序）。结构体用 __rte_cache_aligned，热字段集中在第一个缓存行。
- 所有长度、偏移和计数使用前都做边界检查，禁止没有上限的循环和递归。
- 代码按 T11 的阶段接口（dp_stage）组织，不假设前后阶段在同一个核上运行（数据面同时支持 RTC 和 pipeline 调度）；只修改本阶段归属的会话字段，阶段之间只通过 pkt_meta 和会话指针传递数据。
- 多模和正则匹配一律通过 mpm_* 接口调用，不直接调用 Hyperscan/Vectorscan（T41 除外）。
- 测试要求：cmocka 单测；PCAP 回归（tests/pcap/ 输入 → JSON 期望输出逐字段比对）；ASan/UBSan；处理外部输入的代码必须有 libFuzzer harness；热路径代码附微基准（输出 ns/包 或 Gbps）。

【解析器统一要求】
- 实现 dp/include/proto_parser.h 中的 proto_parser 接口（probe / session_init / parse / gap / session_free / buffers），并在解析器注册表中注册。
- 流式解析：数据可能在任意字节处被切开，跨包状态保存在会话上下文中；上下文大小固定，从内存池分配。收到 gap() 回调后要能重新同步或安全放弃本会话的解析。
- 按需求文档 3.16 节"话单生成规则"输出协议话单：每个事务一条，带 txn_seq 和 txn_state；会话结束时冲刷未完成事务；每会话事务表有上限，满时最旧事务提前输出并计数；字段按附录 A.4。
- 字段截断长度可配置；输出字段名与 schema/fields.yaml 一致；按 T11 的检测缓冲区接口暴露数据供检测引擎使用。
- 回归用例覆盖 tests/pcap/ 下对应协议的全部样本，样本不足时补充（只用可再分发的公开样本或自己构造的报文，记录来源）。
- libFuzzer 连续运行 1 小时无崩溃、无 ASan/UBSan 报错。

【通用规则】
- 先读必读文档和公共接口，再动手。直接执行，不需要等我确认计划；文档没写清的地方按最合理的方式实现，并记录到 README 的"设计决策"一节。
- 每次只做当前任务或分片，不并行开发其他任务。只修改本任务负责的目录。不得修改 dp/include/、schema/ 下的公共接口；接口不够用时，在 docs/interface-change/T37-短说明.md 写变更申请（原因、建议改法、影响的模块），代码里先用本模块内的适配层过渡。
- 依赖的模块还没合入时，按公共接口写桩或 mock，不要去实现别的任务的模块。
- 不得拷贝或链接 GPL 代码（Suricata、Wireshark/tshark、Linux 内核等），只能参考公开协议规范或 RFC 自行实现。新增第三方依赖要在 README 列出名称、版本和许可证，只允许 BSD/MIT/Apache/ISC，LGPL 必须动态链接。
- 代码注释、README、提交信息使用中文。
- 结束前必须做到：
  1. docs/任务拆解.md 中"质量门禁 / CI 必过项"在本地全部通过；
  2. 在 dp/proto/ssh、telnet、rdp、vnc 的 README.md 写清设计说明、已知限制、与需求编号的对照，以及进度记录（已完成、未完成、下一步）；
  3. 提交到本任务分支并创建 PR（仓库没有配置远程时只在本地提交）；
  4. 按提示词末尾的“会话收尾”更新 PROGRESS.md、创建 PR 并回复总结。

【会话收尾】
1. x86 与鲲鹏两边都运行 `tools/ci_local.sh`，结果均须为 0 FAIL；把两边汇总贴进 PR 描述。
2. 在同一个 PR 中更新 docs/PROGRESS.md 的状态行，并在“交接记录”顶部写明完成内容、未完成事项、接口变更申请和下一步。
3. 创建目标为 main 的 PR；不得自行合并。等待评审与用户合并后，再开下一个会话。
4. 回复用户 PR 链接、完成与验证摘要，以及下一个任务 ID 和提示词位置。
```

## T39 认证与基础协议

| 串行序号 | 前一任务 | 当前任务 | 后一任务 | 依赖 | 会话数 | 分支 |
|---|---|---|---|---|---|---|
| 22 | T37 | T39 | T38 | T11 | 2 | `feature/T39-part1` |

**提示词（第 1 个会话）：**

```text
【会话开场】
1. 拉取最新 main：`git fetch origin main`，确认新分支基于 `origin/main`。
2. 阅读 docs/PROGRESS.md 的状态表和最新交接记录；上一个任务或分片的 PR 未合入 main 时，停止并告诉用户。
3. 阅读 docs/HANDOFF.md、docs/interfaces/、与当前任务相关的需求和实现方案章节。
4. 从最新 main 创建分支 `feature/T39-part1`；本任务的下一分片从 PROGRESS.md 的“下一步”继续。

你负责探针项目的任务 T39：认证与基础协议。

【项目背景】
你在参与"网络安全探针设备"的开发。这是商用闭源产品，旁路接入 100G 链路，完成收包、会话管理、协议解析、威胁检测、报文存储和可视化。
- 硬件：鲲鹏 920（ARM，2×48 核，2 个 NUMA，256GB 内存，openEuler 24.03，hns3 100G 网卡）和 x86 服务器，两种架构都要支持。
- 软件版本：DPDK 24.11 LTS（鲲鹏实装 24.11.3）；nDPI 6.0（LGPLv3，只允许动态链接）。
- 架构：数据面是自研 DPDK 程序（C11），每个 NUMA 运行一个独立实例；处理流程拆成统一接口的阶段，同一套代码支持 RTC（默认）和 pipeline 两类调度模式；控制面和 Web 后端用 Go，前端用 Vue3；离线处理（probe-offline）部署在 x86 上。
- 开发方式：按 docs/PROGRESS.md 的顺序逐个串行开发，每个会话完成一个任务或任务分片，通过 docs/HANDOFF.md 和 docs/PROGRESS.md 衔接。Web 暂缓，等待用户恢复；阶段 1 的四个 PR 合入 main 并冻结 T11/T12 后，才启动数据面序列。

【仓库与分支】
代码仓库：https://github.com/dayao307/probe
分支：feature/T39-part1。

必读文档：
- docs/需求文档.md：3.7 协议解析与元数据提取
- docs/实现方案.md：3.9 应用识别与协议解析
- docs/任务拆解.md：T39 任务卡片、"质量门禁"一章
- 公共接口（只读）：dp/include/*.h、schema/fields.yaml

【任务范围】
LDAP、Kerberos、NTLM、RADIUS、DHCP、ARP、ICMP、NTP、SNMP

【依赖】
T11。依赖的模块未合入时，按公共接口写桩或 mock。

【交付物】
dp/proto/ldap、kerberos、ntlm、radius、dhcp、arp、icmp、ntp、snmp 源码；单元测试；libFuzzer harness；tests/pcap/ 对应协议的期望输出（JSON）；README.md

【验收标准】
满足"解析器统一要求"；关键字段准确率 ≥ 99%（与期望输出比对）；单会话上下文内存与单包处理耗时在 README 中给出

【补充说明】
LDAP/Kerberos/SNMP 都是 ASN.1 BER 编码，抽一个公共的有界 BER 解析器（放在 dp/proto/common/），限制嵌套深度。auth、dhcp 话单是 probe-ana 建立 IP→账号对应表的输入，用户名、域、分配 IP、MAC 字段必须准确。

【分会话安排】
本任务计划分 2 个会话完成：
1. LDAP、Kerberos（AS/TGS 请求响应、加密类型、主体名）、NTLM、RADIUS
2. DHCP、ARP、ICMP、NTP、SNMP（v1/v2c community、v3 用户名）
每个会话只完成一个可独立合并的部分，使用 feature/<TID>-partN 分支；本会话完成第 1 部分后更新 PROGRESS.md 的下一步，PR 合入后再开下一会话。

【C 数据面约束】
- C11 + DPDK 24.11 LTS，meson 构建。x86_64 和 aarch64 都要编译通过，编译选项 -Wall -Wextra -Werror。没有 ARM 机器时用交叉编译 + qemu-user 运行单测。
- 热路径（Worker 逐包处理）禁止 malloc/free、锁、系统调用和日志打印。内存从 T11 定义的内存池或大页预分配；所有表和缓存都有容量上限，到达上限时走降级路径并计数，不能崩溃或无限增长。
- 跨核共享数据只用 C11 __atomic（acquire/release）或 DPDK 封装的原子接口，不能依赖 x86 的强内存序（鲲鹏是弱内存序）。结构体用 __rte_cache_aligned，热字段集中在第一个缓存行。
- 所有长度、偏移和计数使用前都做边界检查，禁止没有上限的循环和递归。
- 代码按 T11 的阶段接口（dp_stage）组织，不假设前后阶段在同一个核上运行（数据面同时支持 RTC 和 pipeline 调度）；只修改本阶段归属的会话字段，阶段之间只通过 pkt_meta 和会话指针传递数据。
- 多模和正则匹配一律通过 mpm_* 接口调用，不直接调用 Hyperscan/Vectorscan（T41 除外）。
- 测试要求：cmocka 单测；PCAP 回归（tests/pcap/ 输入 → JSON 期望输出逐字段比对）；ASan/UBSan；处理外部输入的代码必须有 libFuzzer harness；热路径代码附微基准（输出 ns/包 或 Gbps）。

【解析器统一要求】
- 实现 dp/include/proto_parser.h 中的 proto_parser 接口（probe / session_init / parse / gap / session_free / buffers），并在解析器注册表中注册。
- 流式解析：数据可能在任意字节处被切开，跨包状态保存在会话上下文中；上下文大小固定，从内存池分配。收到 gap() 回调后要能重新同步或安全放弃本会话的解析。
- 按需求文档 3.16 节"话单生成规则"输出协议话单：每个事务一条，带 txn_seq 和 txn_state；会话结束时冲刷未完成事务；每会话事务表有上限，满时最旧事务提前输出并计数；字段按附录 A.4。
- 字段截断长度可配置；输出字段名与 schema/fields.yaml 一致；按 T11 的检测缓冲区接口暴露数据供检测引擎使用。
- 回归用例覆盖 tests/pcap/ 下对应协议的全部样本，样本不足时补充（只用可再分发的公开样本或自己构造的报文，记录来源）。
- libFuzzer 连续运行 1 小时无崩溃、无 ASan/UBSan 报错。

【通用规则】
- 先读必读文档和公共接口，再动手。直接执行，不需要等我确认计划；文档没写清的地方按最合理的方式实现，并记录到 README 的"设计决策"一节。
- 每次只做当前任务或分片，不并行开发其他任务。只修改本任务负责的目录。不得修改 dp/include/、schema/ 下的公共接口；接口不够用时，在 docs/interface-change/T39-短说明.md 写变更申请（原因、建议改法、影响的模块），代码里先用本模块内的适配层过渡。
- 依赖的模块还没合入时，按公共接口写桩或 mock，不要去实现别的任务的模块。
- 不得拷贝或链接 GPL 代码（Suricata、Wireshark/tshark、Linux 内核等），只能参考公开协议规范或 RFC 自行实现。新增第三方依赖要在 README 列出名称、版本和许可证，只允许 BSD/MIT/Apache/ISC，LGPL 必须动态链接。
- 代码注释、README、提交信息使用中文。
- 结束前必须做到：
  1. docs/任务拆解.md 中"质量门禁 / CI 必过项"在本地全部通过；
  2. 在 dp/proto/ldap、kerberos、ntlm、radius、dhcp、arp、icmp、ntp、snmp 的 README.md 写清设计说明、已知限制、与需求编号的对照，以及进度记录（已完成、未完成、下一步）；
  3. 提交到本任务分支并创建 PR（仓库没有配置远程时只在本地提交）；
  4. 按提示词末尾的“会话收尾”更新 PROGRESS.md、创建 PR 并回复总结。

【会话收尾】
1. x86 与鲲鹏两边都运行 `tools/ci_local.sh`，结果均须为 0 FAIL；把两边汇总贴进 PR 描述。
2. 在同一个 PR 中更新 docs/PROGRESS.md 的状态行，并在“交接记录”顶部写明完成内容、未完成事项、接口变更申请和下一步。
3. 创建目标为 main 的 PR；不得自行合并。等待评审与用户合并后，再开下一个会话。
4. 回复用户 PR 链接、完成与验证摘要，以及下一个任务 ID 和提示词位置。
```

**续接提示词（第 2 个会话）：**

```text
【会话开场】
1. 拉取最新 main：`git fetch origin main`，确认新分支基于 `origin/main`。
2. 阅读 docs/PROGRESS.md 的状态表和最新交接记录；上一个任务或分片的 PR 未合入 main 时，停止并告诉用户。
3. 阅读 docs/HANDOFF.md、docs/interfaces/、与当前任务相关的需求和实现方案章节。
4. 从最新 main 创建分支 `feature/T39-part2`；本任务的下一分片从 PROGRESS.md 的“下一步”继续。

继续探针项目任务 T39（认证与基础协议）的第 2 部分：DHCP、ARP、ICMP、NTP、SNMP（v1/v2c community、v3 用户名）
代码仓库：https://github.com/dayao307/probe。

本会话只做第 2 部分。先从 docs/PROGRESS.md 最新交接记录的“下一步”继续，并阅读 docs/AI开发提示词.md 中 T39 一节、dp/proto/ldap、kerberos、ntlm、radius、dhcp、arp、icmp、ntp、snmp 的 README 进度和相关公共接口。

【会话收尾】
1. x86 与鲲鹏两边都运行 `tools/ci_local.sh`，结果均须为 0 FAIL；把两边汇总贴进 PR 描述。
2. 在同一个 PR 中更新 docs/PROGRESS.md 的状态行，并在“交接记录”顶部写明完成内容、未完成事项、接口变更申请和下一步。
3. 创建目标为 main 的 PR；不得自行合并。等待评审与用户合并后，再开下一个会话。
4. 回复用户 PR 链接、完成与验证摘要，以及下一个任务 ID 和提示词位置。
```

## T38 数据库协议

| 串行序号 | 前一任务 | 当前任务 | 后一任务 | 依赖 | 会话数 | 分支 |
|---|---|---|---|---|---|---|
| 23 | T39 | T38 | T3A | T11 | 2 | `feature/T38-part1` |

**提示词（第 1 个会话）：**

```text
【会话开场】
1. 拉取最新 main：`git fetch origin main`，确认新分支基于 `origin/main`。
2. 阅读 docs/PROGRESS.md 的状态表和最新交接记录；上一个任务或分片的 PR 未合入 main 时，停止并告诉用户。
3. 阅读 docs/HANDOFF.md、docs/interfaces/、与当前任务相关的需求和实现方案章节。
4. 从最新 main 创建分支 `feature/T38-part1`；本任务的下一分片从 PROGRESS.md 的“下一步”继续。

你负责探针项目的任务 T38：数据库协议。

【项目背景】
你在参与"网络安全探针设备"的开发。这是商用闭源产品，旁路接入 100G 链路，完成收包、会话管理、协议解析、威胁检测、报文存储和可视化。
- 硬件：鲲鹏 920（ARM，2×48 核，2 个 NUMA，256GB 内存，openEuler 24.03，hns3 100G 网卡）和 x86 服务器，两种架构都要支持。
- 软件版本：DPDK 24.11 LTS（鲲鹏实装 24.11.3）；nDPI 6.0（LGPLv3，只允许动态链接）。
- 架构：数据面是自研 DPDK 程序（C11），每个 NUMA 运行一个独立实例；处理流程拆成统一接口的阶段，同一套代码支持 RTC（默认）和 pipeline 两类调度模式；控制面和 Web 后端用 Go，前端用 Vue3；离线处理（probe-offline）部署在 x86 上。
- 开发方式：按 docs/PROGRESS.md 的顺序逐个串行开发，每个会话完成一个任务或任务分片，通过 docs/HANDOFF.md 和 docs/PROGRESS.md 衔接。Web 暂缓，等待用户恢复；阶段 1 的四个 PR 合入 main 并冻结 T11/T12 后，才启动数据面序列。

【仓库与分支】
代码仓库：https://github.com/dayao307/probe
分支：feature/T38-part1。

必读文档：
- docs/需求文档.md：3.7 协议解析与元数据提取
- docs/实现方案.md：3.9 应用识别与协议解析
- docs/任务拆解.md：T38 任务卡片、"质量门禁"一章
- 公共接口（只读）：dp/include/*.h、schema/fields.yaml

【任务范围】
MySQL、PostgreSQL、SQL Server(TDS)、Oracle(TNS)、Redis、MongoDB：用户名、库名、SQL 语句、返回码

【依赖】
T11。依赖的模块未合入时，按公共接口写桩或 mock。

【交付物】
dp/proto/mysql、pgsql、tds、tns、redis、mongodb 源码；单元测试；libFuzzer harness；tests/pcap/ 对应协议的期望输出（JSON）；README.md

【验收标准】
满足"解析器统一要求"；关键字段准确率 ≥ 99%（与期望输出比对）；单会话上下文内存与单包处理耗时在 README 中给出

【补充说明】
SQL 语句字段按配置截断（默认 4KB）；加密连接只记录握手元数据。

【分会话安排】
本任务计划分 2 个会话完成：
1. MySQL、PostgreSQL、SQL Server（TDS）
2. Oracle（TNS）、Redis（RESP）、MongoDB（OP_MSG）
每个会话只完成一个可独立合并的部分，使用 feature/<TID>-partN 分支；本会话完成第 1 部分后更新 PROGRESS.md 的下一步，PR 合入后再开下一会话。

【C 数据面约束】
- C11 + DPDK 24.11 LTS，meson 构建。x86_64 和 aarch64 都要编译通过，编译选项 -Wall -Wextra -Werror。没有 ARM 机器时用交叉编译 + qemu-user 运行单测。
- 热路径（Worker 逐包处理）禁止 malloc/free、锁、系统调用和日志打印。内存从 T11 定义的内存池或大页预分配；所有表和缓存都有容量上限，到达上限时走降级路径并计数，不能崩溃或无限增长。
- 跨核共享数据只用 C11 __atomic（acquire/release）或 DPDK 封装的原子接口，不能依赖 x86 的强内存序（鲲鹏是弱内存序）。结构体用 __rte_cache_aligned，热字段集中在第一个缓存行。
- 所有长度、偏移和计数使用前都做边界检查，禁止没有上限的循环和递归。
- 代码按 T11 的阶段接口（dp_stage）组织，不假设前后阶段在同一个核上运行（数据面同时支持 RTC 和 pipeline 调度）；只修改本阶段归属的会话字段，阶段之间只通过 pkt_meta 和会话指针传递数据。
- 多模和正则匹配一律通过 mpm_* 接口调用，不直接调用 Hyperscan/Vectorscan（T41 除外）。
- 测试要求：cmocka 单测；PCAP 回归（tests/pcap/ 输入 → JSON 期望输出逐字段比对）；ASan/UBSan；处理外部输入的代码必须有 libFuzzer harness；热路径代码附微基准（输出 ns/包 或 Gbps）。

【解析器统一要求】
- 实现 dp/include/proto_parser.h 中的 proto_parser 接口（probe / session_init / parse / gap / session_free / buffers），并在解析器注册表中注册。
- 流式解析：数据可能在任意字节处被切开，跨包状态保存在会话上下文中；上下文大小固定，从内存池分配。收到 gap() 回调后要能重新同步或安全放弃本会话的解析。
- 按需求文档 3.16 节"话单生成规则"输出协议话单：每个事务一条，带 txn_seq 和 txn_state；会话结束时冲刷未完成事务；每会话事务表有上限，满时最旧事务提前输出并计数；字段按附录 A.4。
- 字段截断长度可配置；输出字段名与 schema/fields.yaml 一致；按 T11 的检测缓冲区接口暴露数据供检测引擎使用。
- 回归用例覆盖 tests/pcap/ 下对应协议的全部样本，样本不足时补充（只用可再分发的公开样本或自己构造的报文，记录来源）。
- libFuzzer 连续运行 1 小时无崩溃、无 ASan/UBSan 报错。

【通用规则】
- 先读必读文档和公共接口，再动手。直接执行，不需要等我确认计划；文档没写清的地方按最合理的方式实现，并记录到 README 的"设计决策"一节。
- 每次只做当前任务或分片，不并行开发其他任务。只修改本任务负责的目录。不得修改 dp/include/、schema/ 下的公共接口；接口不够用时，在 docs/interface-change/T38-短说明.md 写变更申请（原因、建议改法、影响的模块），代码里先用本模块内的适配层过渡。
- 依赖的模块还没合入时，按公共接口写桩或 mock，不要去实现别的任务的模块。
- 不得拷贝或链接 GPL 代码（Suricata、Wireshark/tshark、Linux 内核等），只能参考公开协议规范或 RFC 自行实现。新增第三方依赖要在 README 列出名称、版本和许可证，只允许 BSD/MIT/Apache/ISC，LGPL 必须动态链接。
- 代码注释、README、提交信息使用中文。
- 结束前必须做到：
  1. docs/任务拆解.md 中"质量门禁 / CI 必过项"在本地全部通过；
  2. 在 dp/proto/mysql、pgsql、tds、tns、redis、mongodb 的 README.md 写清设计说明、已知限制、与需求编号的对照，以及进度记录（已完成、未完成、下一步）；
  3. 提交到本任务分支并创建 PR（仓库没有配置远程时只在本地提交）；
  4. 按提示词末尾的“会话收尾”更新 PROGRESS.md、创建 PR 并回复总结。

【会话收尾】
1. x86 与鲲鹏两边都运行 `tools/ci_local.sh`，结果均须为 0 FAIL；把两边汇总贴进 PR 描述。
2. 在同一个 PR 中更新 docs/PROGRESS.md 的状态行，并在“交接记录”顶部写明完成内容、未完成事项、接口变更申请和下一步。
3. 创建目标为 main 的 PR；不得自行合并。等待评审与用户合并后，再开下一个会话。
4. 回复用户 PR 链接、完成与验证摘要，以及下一个任务 ID 和提示词位置。
```

**续接提示词（第 2 个会话）：**

```text
【会话开场】
1. 拉取最新 main：`git fetch origin main`，确认新分支基于 `origin/main`。
2. 阅读 docs/PROGRESS.md 的状态表和最新交接记录；上一个任务或分片的 PR 未合入 main 时，停止并告诉用户。
3. 阅读 docs/HANDOFF.md、docs/interfaces/、与当前任务相关的需求和实现方案章节。
4. 从最新 main 创建分支 `feature/T38-part2`；本任务的下一分片从 PROGRESS.md 的“下一步”继续。

继续探针项目任务 T38（数据库协议）的第 2 部分：Oracle（TNS）、Redis（RESP）、MongoDB（OP_MSG）
代码仓库：https://github.com/dayao307/probe。

本会话只做第 2 部分。先从 docs/PROGRESS.md 最新交接记录的“下一步”继续，并阅读 docs/AI开发提示词.md 中 T38 一节、dp/proto/mysql、pgsql、tds、tns、redis、mongodb 的 README 进度和相关公共接口。

【会话收尾】
1. x86 与鲲鹏两边都运行 `tools/ci_local.sh`，结果均须为 0 FAIL；把两边汇总贴进 PR 描述。
2. 在同一个 PR 中更新 docs/PROGRESS.md 的状态行，并在“交接记录”顶部写明完成内容、未完成事项、接口变更申请和下一步。
3. 创建目标为 main 的 PR；不得自行合并。等待评审与用户合并后，再开下一个会话。
4. 回复用户 PR 链接、完成与验证摘要，以及下一个任务 ID 和提示词位置。
```

## T3A HTTP/2

| 串行序号 | 前一任务 | 当前任务 | 后一任务 | 依赖 | 会话数 | 分支 |
|---|---|---|---|---|---|---|
| 24 | T38 | T3A | T40 | T11、T31 字段约定 | 1 | `feature/T3A-http2` |

**提示词（第 1 个会话）：**

```text
【会话开场】
1. 拉取最新 main：`git fetch origin main`，确认新分支基于 `origin/main`。
2. 阅读 docs/PROGRESS.md 的状态表和最新交接记录；上一个任务或分片的 PR 未合入 main 时，停止并告诉用户。
3. 阅读 docs/HANDOFF.md、docs/interfaces/、与当前任务相关的需求和实现方案章节。
4. 从最新 main 创建分支 `feature/T3A-http2`；本任务的下一分片从 PROGRESS.md 的“下一步”继续。

你负责探针项目的任务 T3A：HTTP/2。

【项目背景】
你在参与"网络安全探针设备"的开发。这是商用闭源产品，旁路接入 100G 链路，完成收包、会话管理、协议解析、威胁检测、报文存储和可视化。
- 硬件：鲲鹏 920（ARM，2×48 核，2 个 NUMA，256GB 内存，openEuler 24.03，hns3 100G 网卡）和 x86 服务器，两种架构都要支持。
- 软件版本：DPDK 24.11 LTS（鲲鹏实装 24.11.3）；nDPI 6.0（LGPLv3，只允许动态链接）。
- 架构：数据面是自研 DPDK 程序（C11），每个 NUMA 运行一个独立实例；处理流程拆成统一接口的阶段，同一套代码支持 RTC（默认）和 pipeline 两类调度模式；控制面和 Web 后端用 Go，前端用 Vue3；离线处理（probe-offline）部署在 x86 上。
- 开发方式：按 docs/PROGRESS.md 的顺序逐个串行开发，每个会话完成一个任务或任务分片，通过 docs/HANDOFF.md 和 docs/PROGRESS.md 衔接。Web 暂缓，等待用户恢复；阶段 1 的四个 PR 合入 main 并冻结 T11/T12 后，才启动数据面序列。

【仓库与分支】
代码仓库：https://github.com/dayao307/probe
分支：feature/T3A-http2。

必读文档：
- docs/需求文档.md：3.7 协议解析与元数据提取
- docs/实现方案.md：3.9 应用识别与协议解析
- docs/任务拆解.md：T3A 任务卡片、"质量门禁"一章
- 公共接口（只读）：dp/include/*.h、schema/fields.yaml

【任务范围】
帧解析、HPACK 解码、流复用

【依赖】
T11、T31 字段约定。依赖的模块未合入时，按公共接口写桩或 mock。

【交付物】
dp/proto/http2 源码；单元测试；libFuzzer harness；tests/pcap/ 对应协议的期望输出（JSON）；README.md

【验收标准】
满足"解析器统一要求"；关键字段准确率 ≥ 99%（与期望输出比对）；单会话上下文内存与单包处理耗时在 README 中给出

【补充说明】
输出字段与检测缓冲区沿用 T31 的 http.* 约定；HPACK 动态表大小按协议协商值限制。只处理明文 h2c 和解密后的数据，不做 TLS 解密。

【C 数据面约束】
- C11 + DPDK 24.11 LTS，meson 构建。x86_64 和 aarch64 都要编译通过，编译选项 -Wall -Wextra -Werror。没有 ARM 机器时用交叉编译 + qemu-user 运行单测。
- 热路径（Worker 逐包处理）禁止 malloc/free、锁、系统调用和日志打印。内存从 T11 定义的内存池或大页预分配；所有表和缓存都有容量上限，到达上限时走降级路径并计数，不能崩溃或无限增长。
- 跨核共享数据只用 C11 __atomic（acquire/release）或 DPDK 封装的原子接口，不能依赖 x86 的强内存序（鲲鹏是弱内存序）。结构体用 __rte_cache_aligned，热字段集中在第一个缓存行。
- 所有长度、偏移和计数使用前都做边界检查，禁止没有上限的循环和递归。
- 代码按 T11 的阶段接口（dp_stage）组织，不假设前后阶段在同一个核上运行（数据面同时支持 RTC 和 pipeline 调度）；只修改本阶段归属的会话字段，阶段之间只通过 pkt_meta 和会话指针传递数据。
- 多模和正则匹配一律通过 mpm_* 接口调用，不直接调用 Hyperscan/Vectorscan（T41 除外）。
- 测试要求：cmocka 单测；PCAP 回归（tests/pcap/ 输入 → JSON 期望输出逐字段比对）；ASan/UBSan；处理外部输入的代码必须有 libFuzzer harness；热路径代码附微基准（输出 ns/包 或 Gbps）。

【解析器统一要求】
- 实现 dp/include/proto_parser.h 中的 proto_parser 接口（probe / session_init / parse / gap / session_free / buffers），并在解析器注册表中注册。
- 流式解析：数据可能在任意字节处被切开，跨包状态保存在会话上下文中；上下文大小固定，从内存池分配。收到 gap() 回调后要能重新同步或安全放弃本会话的解析。
- 按需求文档 3.16 节"话单生成规则"输出协议话单：每个事务一条，带 txn_seq 和 txn_state；会话结束时冲刷未完成事务；每会话事务表有上限，满时最旧事务提前输出并计数；字段按附录 A.4。
- 字段截断长度可配置；输出字段名与 schema/fields.yaml 一致；按 T11 的检测缓冲区接口暴露数据供检测引擎使用。
- 回归用例覆盖 tests/pcap/ 下对应协议的全部样本，样本不足时补充（只用可再分发的公开样本或自己构造的报文，记录来源）。
- libFuzzer 连续运行 1 小时无崩溃、无 ASan/UBSan 报错。

【通用规则】
- 先读必读文档和公共接口，再动手。直接执行，不需要等我确认计划；文档没写清的地方按最合理的方式实现，并记录到 README 的"设计决策"一节。
- 每次只做当前任务或分片，不并行开发其他任务。只修改本任务负责的目录。不得修改 dp/include/、schema/ 下的公共接口；接口不够用时，在 docs/interface-change/T3A-短说明.md 写变更申请（原因、建议改法、影响的模块），代码里先用本模块内的适配层过渡。
- 依赖的模块还没合入时，按公共接口写桩或 mock，不要去实现别的任务的模块。
- 不得拷贝或链接 GPL 代码（Suricata、Wireshark/tshark、Linux 内核等），只能参考公开协议规范或 RFC 自行实现。新增第三方依赖要在 README 列出名称、版本和许可证，只允许 BSD/MIT/Apache/ISC，LGPL 必须动态链接。
- 代码注释、README、提交信息使用中文。
- 结束前必须做到：
  1. docs/任务拆解.md 中"质量门禁 / CI 必过项"在本地全部通过；
  2. 在 dp/proto/http2 的 README.md 写清设计说明、已知限制、与需求编号的对照，以及进度记录（已完成、未完成、下一步）；
  3. 提交到本任务分支并创建 PR（仓库没有配置远程时只在本地提交）；
  4. 按提示词末尾的“会话收尾”更新 PROGRESS.md、创建 PR 并回复总结。

【会话收尾】
1. x86 与鲲鹏两边都运行 `tools/ci_local.sh`，结果均须为 0 FAIL；把两边汇总贴进 PR 描述。
2. 在同一个 PR 中更新 docs/PROGRESS.md 的状态行，并在“交接记录”顶部写明完成内容、未完成事项、接口变更申请和下一步。
3. 创建目标为 main 的 PR；不得自行合并。等待评审与用户合并后，再开下一个会话。
4. 回复用户 PR 链接、完成与验证摘要，以及下一个任务 ID 和提示词位置。
```

# 阶段 4：检测引擎（串行）

## T40 规则解析器

| 串行序号 | 前一任务 | 当前任务 | 后一任务 | 依赖 | 会话数 | 分支 |
|---|---|---|---|---|---|---|
| 25 | T3A | T40 | T41 | T11 | 2 | `feature/T40-part1` |

**提示词（第 1 个会话）：**

```text
【会话开场】
1. 拉取最新 main：`git fetch origin main`，确认新分支基于 `origin/main`。
2. 阅读 docs/PROGRESS.md 的状态表和最新交接记录；上一个任务或分片的 PR 未合入 main 时，停止并告诉用户。
3. 阅读 docs/HANDOFF.md、docs/interfaces/、与当前任务相关的需求和实现方案章节。
4. 从最新 main 创建分支 `feature/T40-part1`；本任务的下一分片从 PROGRESS.md 的“下一步”继续。

你负责探针项目的任务 T40：规则解析器。

【项目背景】
你在参与"网络安全探针设备"的开发。这是商用闭源产品，旁路接入 100G 链路，完成收包、会话管理、协议解析、威胁检测、报文存储和可视化。
- 硬件：鲲鹏 920（ARM，2×48 核，2 个 NUMA，256GB 内存，openEuler 24.03，hns3 100G 网卡）和 x86 服务器，两种架构都要支持。
- 软件版本：DPDK 24.11 LTS（鲲鹏实装 24.11.3）；nDPI 6.0（LGPLv3，只允许动态链接）。
- 架构：数据面是自研 DPDK 程序（C11），每个 NUMA 运行一个独立实例；处理流程拆成统一接口的阶段，同一套代码支持 RTC（默认）和 pipeline 两类调度模式；控制面和 Web 后端用 Go，前端用 Vue3；离线处理（probe-offline）部署在 x86 上。
- 开发方式：按 docs/PROGRESS.md 的顺序逐个串行开发，每个会话完成一个任务或任务分片，通过 docs/HANDOFF.md 和 docs/PROGRESS.md 衔接。Web 暂缓，等待用户恢复；阶段 1 的四个 PR 合入 main 并冻结 T11/T12 后，才启动数据面序列。

【仓库与分支】
代码仓库：https://github.com/dayao307/probe
分支：feature/T40-part1。

必读文档：
- docs/需求文档.md：3.8.1 特征检测（IDS）
- docs/实现方案.md：2.1 技术路线选型；3.10 检测引擎（规则编译与匹配流程）；4.2 在线规则分级
- docs/任务拆解.md：T40 任务卡片、"质量门禁"一章
- 公共接口（只读）：dp/include/*.h、schema/fields.yaml

【任务范围】
Suricata 规则语法子集（实现方案 3.10 节一期关键字）、规则对象、语法校验、不支持关键字报告（含不支持关键字的规则自动标为 T3）、`tier` 级别字段、规则转换工具

【依赖】
T11。依赖的模块未合入时，按公共接口写桩或 mock。

【交付物】
`dp/detect/rule_*`、`tools/rule-convert`

【验收标准】
ET Open 规则集解析，报告支持率；错误规则给出行号与原因

【补充说明】
只参考 Suricata 的规则语法文档自行实现，不拷贝 Suricata 源码（GPLv2）。

【分会话安排】
本任务计划分 2 个会话完成：
1. 规则词法/语法解析（header + options）、规则对象、实现方案 3.10 节一期关键字
2. 语法校验与错误定位（行号与原因）、不支持关键字报告（此类规则自动标为 T3）、tier 字段与按 classtype/metadata 的建议级别、rule-convert 工具、ET Open 支持率报告
每个会话只完成一个可独立合并的部分，使用 feature/<TID>-partN 分支；本会话完成第 1 部分后更新 PROGRESS.md 的下一步，PR 合入后再开下一会话。

【C 数据面约束】
- C11 + DPDK 24.11 LTS，meson 构建。x86_64 和 aarch64 都要编译通过，编译选项 -Wall -Wextra -Werror。没有 ARM 机器时用交叉编译 + qemu-user 运行单测。
- 热路径（Worker 逐包处理）禁止 malloc/free、锁、系统调用和日志打印。内存从 T11 定义的内存池或大页预分配；所有表和缓存都有容量上限，到达上限时走降级路径并计数，不能崩溃或无限增长。
- 跨核共享数据只用 C11 __atomic（acquire/release）或 DPDK 封装的原子接口，不能依赖 x86 的强内存序（鲲鹏是弱内存序）。结构体用 __rte_cache_aligned，热字段集中在第一个缓存行。
- 所有长度、偏移和计数使用前都做边界检查，禁止没有上限的循环和递归。
- 代码按 T11 的阶段接口（dp_stage）组织，不假设前后阶段在同一个核上运行（数据面同时支持 RTC 和 pipeline 调度）；只修改本阶段归属的会话字段，阶段之间只通过 pkt_meta 和会话指针传递数据。
- 多模和正则匹配一律通过 mpm_* 接口调用，不直接调用 Hyperscan/Vectorscan（T41 除外）。
- 测试要求：cmocka 单测；PCAP 回归（tests/pcap/ 输入 → JSON 期望输出逐字段比对）；ASan/UBSan；处理外部输入的代码必须有 libFuzzer harness；热路径代码附微基准（输出 ns/包 或 Gbps）。

【通用规则】
- 先读必读文档和公共接口，再动手。直接执行，不需要等我确认计划；文档没写清的地方按最合理的方式实现，并记录到 README 的"设计决策"一节。
- 每次只做当前任务或分片，不并行开发其他任务。只修改本任务负责的目录。不得修改 dp/include/、schema/ 下的公共接口；接口不够用时，在 docs/interface-change/T40-短说明.md 写变更申请（原因、建议改法、影响的模块），代码里先用本模块内的适配层过渡。
- 依赖的模块还没合入时，按公共接口写桩或 mock，不要去实现别的任务的模块。
- 不得拷贝或链接 GPL 代码（Suricata、Wireshark/tshark、Linux 内核等），只能参考公开协议规范或 RFC 自行实现。新增第三方依赖要在 README 列出名称、版本和许可证，只允许 BSD/MIT/Apache/ISC，LGPL 必须动态链接。
- 代码注释、README、提交信息使用中文。
- 结束前必须做到：
  1. docs/任务拆解.md 中"质量门禁 / CI 必过项"在本地全部通过；
  2. 在 dp/detect/rule_*、tools/rule-convert 的 README.md 写清设计说明、已知限制、与需求编号的对照，以及进度记录（已完成、未完成、下一步）；
  3. 提交到本任务分支并创建 PR（仓库没有配置远程时只在本地提交）；
  4. 按提示词末尾的“会话收尾”更新 PROGRESS.md、创建 PR 并回复总结。

【会话收尾】
1. x86 与鲲鹏两边都运行 `tools/ci_local.sh`，结果均须为 0 FAIL；把两边汇总贴进 PR 描述。
2. 在同一个 PR 中更新 docs/PROGRESS.md 的状态行，并在“交接记录”顶部写明完成内容、未完成事项、接口变更申请和下一步。
3. 创建目标为 main 的 PR；不得自行合并。等待评审与用户合并后，再开下一个会话。
4. 回复用户 PR 链接、完成与验证摘要，以及下一个任务 ID 和提示词位置。
```

**续接提示词（第 2 个会话）：**

```text
【会话开场】
1. 拉取最新 main：`git fetch origin main`，确认新分支基于 `origin/main`。
2. 阅读 docs/PROGRESS.md 的状态表和最新交接记录；上一个任务或分片的 PR 未合入 main 时，停止并告诉用户。
3. 阅读 docs/HANDOFF.md、docs/interfaces/、与当前任务相关的需求和实现方案章节。
4. 从最新 main 创建分支 `feature/T40-part2`；本任务的下一分片从 PROGRESS.md 的“下一步”继续。

继续探针项目任务 T40（规则解析器）的第 2 部分：语法校验与错误定位（行号与原因）、不支持关键字报告（此类规则自动标为 T3）、tier 字段与按 classtype/metadata 的建议级别、rule-convert 工具、ET Open 支持率报告
代码仓库：https://github.com/dayao307/probe。

本会话只做第 2 部分。先从 docs/PROGRESS.md 最新交接记录的“下一步”继续，并阅读 docs/AI开发提示词.md 中 T40 一节、dp/detect/rule_*、tools/rule-convert 的 README 进度和相关公共接口。

【会话收尾】
1. x86 与鲲鹏两边都运行 `tools/ci_local.sh`，结果均须为 0 FAIL；把两边汇总贴进 PR 描述。
2. 在同一个 PR 中更新 docs/PROGRESS.md 的状态行，并在“交接记录”顶部写明完成内容、未完成事项、接口变更申请和下一步。
3. 创建目标为 main 的 PR；不得自行合并。等待评审与用户合并后，再开下一个会话。
4. 回复用户 PR 链接、完成与验证摘要，以及下一个任务 ID 和提示词位置。
```

## T41 mpm 封装与编译

| 串行序号 | 前一任务 | 当前任务 | 后一任务 | 依赖 | 会话数 | 分支 |
|---|---|---|---|---|---|---|
| 26 | T40 | T41 | T42 | T11 | 1~2 | `feature/T41-part1` |

**提示词（第 1 个会话）：**

```text
【会话开场】
1. 拉取最新 main：`git fetch origin main`，确认新分支基于 `origin/main`。
2. 阅读 docs/PROGRESS.md 的状态表和最新交接记录；上一个任务或分片的 PR 未合入 main 时，停止并告诉用户。
3. 阅读 docs/HANDOFF.md、docs/interfaces/、与当前任务相关的需求和实现方案章节。
4. 从最新 main 创建分支 `feature/T41-part1`；本任务的下一分片从 PROGRESS.md 的“下一步”继续。

你负责探针项目的任务 T41：mpm 封装与编译。

【项目背景】
你在参与"网络安全探针设备"的开发。这是商用闭源产品，旁路接入 100G 链路，完成收包、会话管理、协议解析、威胁检测、报文存储和可视化。
- 硬件：鲲鹏 920（ARM，2×48 核，2 个 NUMA，256GB 内存，openEuler 24.03，hns3 100G 网卡）和 x86 服务器，两种架构都要支持。
- 软件版本：DPDK 24.11 LTS（鲲鹏实装 24.11.3）；nDPI 6.0（LGPLv3，只允许动态链接）。
- 架构：数据面是自研 DPDK 程序（C11），每个 NUMA 运行一个独立实例；处理流程拆成统一接口的阶段，同一套代码支持 RTC（默认）和 pipeline 两类调度模式；控制面和 Web 后端用 Go，前端用 Vue3；离线处理（probe-offline）部署在 x86 上。
- 开发方式：按 docs/PROGRESS.md 的顺序逐个串行开发，每个会话完成一个任务或任务分片，通过 docs/HANDOFF.md 和 docs/PROGRESS.md 衔接。Web 暂缓，等待用户恢复；阶段 1 的四个 PR 合入 main 并冻结 T11/T12 后，才启动数据面序列。

【仓库与分支】
代码仓库：https://github.com/dayao307/probe
分支：feature/T41-part1。

必读文档：
- docs/需求文档.md：3.8.1 特征检测（IDS）
- docs/实现方案.md：3.10 检测引擎（规则编译与匹配流程）；8 x86 与 ARM 双平台适配
- docs/任务拆解.md：T41 任务卡片、"质量门禁"一章
- 公共接口（只读）：dp/include/*.h、schema/fields.yaml

【任务范围】
`mpm_*` 统一接口（Hyperscan/Vectorscan 编译期选择）、按缓冲区分组的数据库编译、序列化/反序列化、每 Worker scratch、流模式；控制面侧 cgo 编译接口

【依赖】
T11。依赖的模块未合入时，按公共接口写桩或 mock。

【交付物】
`dp/detect/mpm_*`、`ctl/rulecomp`

【验收标准】
x86 与 ARM 上对同一规则集匹配结果一致；3 万条规则编译时间与内存有报告

【补充说明】
数据库按架构分别编译，不能跨架构共用；序列化格式带架构与版本校验。

【分会话安排】
本任务计划分 2 个会话完成：
1. mpm_* 统一接口（编译期选择 Hyperscan/Vectorscan）、按缓冲区分组的数据库编译、序列化/反序列化、每 Worker scratch
2. 流模式（hs_scan_stream，流状态挂在会话上）、控制面 cgo 编译接口、x86/ARM 匹配结果一致性测试、3 万条规则编译耗时与内存报告
每个会话只完成一个可独立合并的部分，使用 feature/<TID>-partN 分支；本会话完成第 1 部分后更新 PROGRESS.md 的下一步，PR 合入后再开下一会话。

【C 数据面约束】
- C11 + DPDK 24.11 LTS，meson 构建。x86_64 和 aarch64 都要编译通过，编译选项 -Wall -Wextra -Werror。没有 ARM 机器时用交叉编译 + qemu-user 运行单测。
- 热路径（Worker 逐包处理）禁止 malloc/free、锁、系统调用和日志打印。内存从 T11 定义的内存池或大页预分配；所有表和缓存都有容量上限，到达上限时走降级路径并计数，不能崩溃或无限增长。
- 跨核共享数据只用 C11 __atomic（acquire/release）或 DPDK 封装的原子接口，不能依赖 x86 的强内存序（鲲鹏是弱内存序）。结构体用 __rte_cache_aligned，热字段集中在第一个缓存行。
- 所有长度、偏移和计数使用前都做边界检查，禁止没有上限的循环和递归。
- 代码按 T11 的阶段接口（dp_stage）组织，不假设前后阶段在同一个核上运行（数据面同时支持 RTC 和 pipeline 调度）；只修改本阶段归属的会话字段，阶段之间只通过 pkt_meta 和会话指针传递数据。
- 多模和正则匹配一律通过 mpm_* 接口调用，不直接调用 Hyperscan/Vectorscan（T41 除外）。
- 测试要求：cmocka 单测；PCAP 回归（tests/pcap/ 输入 → JSON 期望输出逐字段比对）；ASan/UBSan；处理外部输入的代码必须有 libFuzzer harness；热路径代码附微基准（输出 ns/包 或 Gbps）。

【通用规则】
- 先读必读文档和公共接口，再动手。直接执行，不需要等我确认计划；文档没写清的地方按最合理的方式实现，并记录到 README 的"设计决策"一节。
- 每次只做当前任务或分片，不并行开发其他任务。只修改本任务负责的目录。不得修改 dp/include/、schema/ 下的公共接口；接口不够用时，在 docs/interface-change/T41-短说明.md 写变更申请（原因、建议改法、影响的模块），代码里先用本模块内的适配层过渡。
- 依赖的模块还没合入时，按公共接口写桩或 mock，不要去实现别的任务的模块。
- 不得拷贝或链接 GPL 代码（Suricata、Wireshark/tshark、Linux 内核等），只能参考公开协议规范或 RFC 自行实现。新增第三方依赖要在 README 列出名称、版本和许可证，只允许 BSD/MIT/Apache/ISC，LGPL 必须动态链接。
- 代码注释、README、提交信息使用中文。
- 结束前必须做到：
  1. docs/任务拆解.md 中"质量门禁 / CI 必过项"在本地全部通过；
  2. 在 dp/detect/mpm_*、ctl/rulecomp 的 README.md 写清设计说明、已知限制、与需求编号的对照，以及进度记录（已完成、未完成、下一步）；
  3. 提交到本任务分支并创建 PR（仓库没有配置远程时只在本地提交）；
  4. 按提示词末尾的“会话收尾”更新 PROGRESS.md、创建 PR 并回复总结。

【会话收尾】
1. x86 与鲲鹏两边都运行 `tools/ci_local.sh`，结果均须为 0 FAIL；把两边汇总贴进 PR 描述。
2. 在同一个 PR 中更新 docs/PROGRESS.md 的状态行，并在“交接记录”顶部写明完成内容、未完成事项、接口变更申请和下一步。
3. 创建目标为 main 的 PR；不得自行合并。等待评审与用户合并后，再开下一个会话。
4. 回复用户 PR 链接、完成与验证摘要，以及下一个任务 ID 和提示词位置。
```

**续接提示词（第 2 个会话）：**

```text
【会话开场】
1. 拉取最新 main：`git fetch origin main`，确认新分支基于 `origin/main`。
2. 阅读 docs/PROGRESS.md 的状态表和最新交接记录；上一个任务或分片的 PR 未合入 main 时，停止并告诉用户。
3. 阅读 docs/HANDOFF.md、docs/interfaces/、与当前任务相关的需求和实现方案章节。
4. 从最新 main 创建分支 `feature/T41-part2`；本任务的下一分片从 PROGRESS.md 的“下一步”继续。

继续探针项目任务 T41（mpm 封装与编译）的第 2 部分：流模式（hs_scan_stream，流状态挂在会话上）、控制面 cgo 编译接口、x86/ARM 匹配结果一致性测试、3 万条规则编译耗时与内存报告
代码仓库：https://github.com/dayao307/probe。

本会话只做第 2 部分。先从 docs/PROGRESS.md 最新交接记录的“下一步”继续，并阅读 docs/AI开发提示词.md 中 T41 一节、dp/detect/mpm_*、ctl/rulecomp 的 README 进度和相关公共接口。

【会话收尾】
1. x86 与鲲鹏两边都运行 `tools/ci_local.sh`，结果均须为 0 FAIL；把两边汇总贴进 PR 描述。
2. 在同一个 PR 中更新 docs/PROGRESS.md 的状态行，并在“交接记录”顶部写明完成内容、未完成事项、接口变更申请和下一步。
3. 创建目标为 main 的 PR；不得自行合并。等待评审与用户合并后，再开下一个会话。
4. 回复用户 PR 链接、完成与验证摘要，以及下一个任务 ID 和提示词位置。
```

## T42 检测运行时

| 串行序号 | 前一任务 | 当前任务 | 后一任务 | 依赖 | 会话数 | 分支 |
|---|---|---|---|---|---|---|
| 27 | T41 | T42 | T43 | T40、T41、T11 | 2~3 | `feature/T42-part1` |

**提示词（第 1 个会话）：**

```text
【会话开场】
1. 拉取最新 main：`git fetch origin main`，确认新分支基于 `origin/main`。
2. 阅读 docs/PROGRESS.md 的状态表和最新交接记录；上一个任务或分片的 PR 未合入 main 时，停止并告诉用户。
3. 阅读 docs/HANDOFF.md、docs/interfaces/、与当前任务相关的需求和实现方案章节。
4. 从最新 main 创建分支 `feature/T42-part1`；本任务的下一分片从 PROGRESS.md 的“下一步”继续。

你负责探针项目的任务 T42：检测运行时。

【项目背景】
你在参与"网络安全探针设备"的开发。这是商用闭源产品，旁路接入 100G 链路，完成收包、会话管理、协议解析、威胁检测、报文存储和可视化。
- 硬件：鲲鹏 920（ARM，2×48 核，2 个 NUMA，256GB 内存，openEuler 24.03，hns3 100G 网卡）和 x86 服务器，两种架构都要支持。
- 软件版本：DPDK 24.11 LTS（鲲鹏实装 24.11.3）；nDPI 6.0（LGPLv3，只允许动态链接）。
- 架构：数据面是自研 DPDK 程序（C11），每个 NUMA 运行一个独立实例；处理流程拆成统一接口的阶段，同一套代码支持 RTC（默认）和 pipeline 两类调度模式；控制面和 Web 后端用 Go，前端用 Vue3；离线处理（probe-offline）部署在 x86 上。
- 开发方式：按 docs/PROGRESS.md 的顺序逐个串行开发，每个会话完成一个任务或任务分片，通过 docs/HANDOFF.md 和 docs/PROGRESS.md 衔接。Web 暂缓，等待用户恢复；阶段 1 的四个 PR 合入 main 并冻结 T11/T12 后，才启动数据面序列。

【仓库与分支】
代码仓库：https://github.com/dayao307/probe
分支：feature/T42-part1。

必读文档：
- docs/需求文档.md：3.8.1 特征检测（IDS）
- docs/实现方案.md：3.10 检测引擎；4.2 在线规则分级
- docs/任务拆解.md：T42 任务卡片、"质量门禁"一章
- 公共接口（只读）：dp/include/*.h、schema/fields.yaml

【任务范围】
缓冲区调度、候选规则校验（content 位置约束、PCRE2 JIT、flow、flowbits、threshold）、告警事件生成（含命中偏移，供界面高亮）、规则性能画像（采样计数）、触发报文送 PCAP

【依赖】
T40、T41、T11。依赖的模块未合入时，按公共接口写桩或 mock。

【交付物】
`dp/detect/engine_*`

【验收标准】
T13 攻击样本检出率 ≥ 95%，与 Suricata 结果对比差异有说明；误报样本集误报率 ≤ 1%

【补充说明】
这是关键路径任务。检出率评估脚本放在 tests/detect/，CI 每晚运行。

【分会话安排】
本任务计划分 3 个会话完成：
1. 缓冲区调度、候选规则校验（content 及位置约束、nocase、PCRE2 JIT）
2. flow、flowbits、threshold；告警事件生成（含命中偏移，供界面高亮）
3. 规则性能画像（采样计数，开销 < 2%）、触发报文送 PCAP、T13 攻击样本检出率评估与 Suricata 对照差异报告
每个会话只完成一个可独立合并的部分，使用 feature/<TID>-partN 分支；本会话完成第 1 部分后更新 PROGRESS.md 的下一步，PR 合入后再开下一会话。

【C 数据面约束】
- C11 + DPDK 24.11 LTS，meson 构建。x86_64 和 aarch64 都要编译通过，编译选项 -Wall -Wextra -Werror。没有 ARM 机器时用交叉编译 + qemu-user 运行单测。
- 热路径（Worker 逐包处理）禁止 malloc/free、锁、系统调用和日志打印。内存从 T11 定义的内存池或大页预分配；所有表和缓存都有容量上限，到达上限时走降级路径并计数，不能崩溃或无限增长。
- 跨核共享数据只用 C11 __atomic（acquire/release）或 DPDK 封装的原子接口，不能依赖 x86 的强内存序（鲲鹏是弱内存序）。结构体用 __rte_cache_aligned，热字段集中在第一个缓存行。
- 所有长度、偏移和计数使用前都做边界检查，禁止没有上限的循环和递归。
- 代码按 T11 的阶段接口（dp_stage）组织，不假设前后阶段在同一个核上运行（数据面同时支持 RTC 和 pipeline 调度）；只修改本阶段归属的会话字段，阶段之间只通过 pkt_meta 和会话指针传递数据。
- 多模和正则匹配一律通过 mpm_* 接口调用，不直接调用 Hyperscan/Vectorscan（T41 除外）。
- 测试要求：cmocka 单测；PCAP 回归（tests/pcap/ 输入 → JSON 期望输出逐字段比对）；ASan/UBSan；处理外部输入的代码必须有 libFuzzer harness；热路径代码附微基准（输出 ns/包 或 Gbps）。

【通用规则】
- 先读必读文档和公共接口，再动手。直接执行，不需要等我确认计划；文档没写清的地方按最合理的方式实现，并记录到 README 的"设计决策"一节。
- 每次只做当前任务或分片，不并行开发其他任务。只修改本任务负责的目录。不得修改 dp/include/、schema/ 下的公共接口；接口不够用时，在 docs/interface-change/T42-短说明.md 写变更申请（原因、建议改法、影响的模块），代码里先用本模块内的适配层过渡。
- 依赖的模块还没合入时，按公共接口写桩或 mock，不要去实现别的任务的模块。
- 不得拷贝或链接 GPL 代码（Suricata、Wireshark/tshark、Linux 内核等），只能参考公开协议规范或 RFC 自行实现。新增第三方依赖要在 README 列出名称、版本和许可证，只允许 BSD/MIT/Apache/ISC，LGPL 必须动态链接。
- 代码注释、README、提交信息使用中文。
- 结束前必须做到：
  1. docs/任务拆解.md 中"质量门禁 / CI 必过项"在本地全部通过；
  2. 在 dp/detect/engine_* 的 README.md 写清设计说明、已知限制、与需求编号的对照，以及进度记录（已完成、未完成、下一步）；
  3. 提交到本任务分支并创建 PR（仓库没有配置远程时只在本地提交）；
  4. 按提示词末尾的“会话收尾”更新 PROGRESS.md、创建 PR 并回复总结。

【会话收尾】
1. x86 与鲲鹏两边都运行 `tools/ci_local.sh`，结果均须为 0 FAIL；把两边汇总贴进 PR 描述。
2. 在同一个 PR 中更新 docs/PROGRESS.md 的状态行，并在“交接记录”顶部写明完成内容、未完成事项、接口变更申请和下一步。
3. 创建目标为 main 的 PR；不得自行合并。等待评审与用户合并后，再开下一个会话。
4. 回复用户 PR 链接、完成与验证摘要，以及下一个任务 ID 和提示词位置。
```

**续接提示词（第 2 个会话）：**

```text
【会话开场】
1. 拉取最新 main：`git fetch origin main`，确认新分支基于 `origin/main`。
2. 阅读 docs/PROGRESS.md 的状态表和最新交接记录；上一个任务或分片的 PR 未合入 main 时，停止并告诉用户。
3. 阅读 docs/HANDOFF.md、docs/interfaces/、与当前任务相关的需求和实现方案章节。
4. 从最新 main 创建分支 `feature/T42-part2`；本任务的下一分片从 PROGRESS.md 的“下一步”继续。

继续探针项目任务 T42（检测运行时）的第 2 部分：flow、flowbits、threshold；告警事件生成（含命中偏移，供界面高亮）
代码仓库：https://github.com/dayao307/probe。

本会话只做第 2 部分。先从 docs/PROGRESS.md 最新交接记录的“下一步”继续，并阅读 docs/AI开发提示词.md 中 T42 一节、dp/detect/engine_* 的 README 进度和相关公共接口。

【会话收尾】
1. x86 与鲲鹏两边都运行 `tools/ci_local.sh`，结果均须为 0 FAIL；把两边汇总贴进 PR 描述。
2. 在同一个 PR 中更新 docs/PROGRESS.md 的状态行，并在“交接记录”顶部写明完成内容、未完成事项、接口变更申请和下一步。
3. 创建目标为 main 的 PR；不得自行合并。等待评审与用户合并后，再开下一个会话。
4. 回复用户 PR 链接、完成与验证摘要，以及下一个任务 ID 和提示词位置。
```

**续接提示词（第 3 个会话）：**

```text
【会话开场】
1. 拉取最新 main：`git fetch origin main`，确认新分支基于 `origin/main`。
2. 阅读 docs/PROGRESS.md 的状态表和最新交接记录；上一个任务或分片的 PR 未合入 main 时，停止并告诉用户。
3. 阅读 docs/HANDOFF.md、docs/interfaces/、与当前任务相关的需求和实现方案章节。
4. 从最新 main 创建分支 `feature/T42-part3`；本任务的下一分片从 PROGRESS.md 的“下一步”继续。

继续探针项目任务 T42（检测运行时）的第 3 部分：规则性能画像（采样计数，开销 < 2%）、触发报文送 PCAP、T13 攻击样本检出率评估与 Suricata 对照差异报告
代码仓库：https://github.com/dayao307/probe。

本会话只做第 3 部分。先从 docs/PROGRESS.md 最新交接记录的“下一步”继续，并阅读 docs/AI开发提示词.md 中 T42 一节、dp/detect/engine_* 的 README 进度和相关公共接口。

【会话收尾】
1. x86 与鲲鹏两边都运行 `tools/ci_local.sh`，结果均须为 0 FAIL；把两边汇总贴进 PR 描述。
2. 在同一个 PR 中更新 docs/PROGRESS.md 的状态行，并在“交接记录”顶部写明完成内容、未完成事项、接口变更申请和下一步。
3. 创建目标为 main 的 PR；不得自行合并。等待评审与用户合并后，再开下一个会话。
4. 回复用户 PR 链接、完成与验证摘要，以及下一个任务 ID 和提示词位置。
```

## T43 IOC 引擎

| 串行序号 | 前一任务 | 当前任务 | 后一任务 | 依赖 | 会话数 | 分支 |
|---|---|---|---|---|---|---|
| 28 | T42 | T43 | T44 | T11 | 1~2 | `feature/T43-part1` |

**提示词（第 1 个会话）：**

```text
【会话开场】
1. 拉取最新 main：`git fetch origin main`，确认新分支基于 `origin/main`。
2. 阅读 docs/PROGRESS.md 的状态表和最新交接记录；上一个任务或分片的 PR 未合入 main 时，停止并告诉用户。
3. 阅读 docs/HANDOFF.md、docs/interfaces/、与当前任务相关的需求和实现方案章节。
4. 从最新 main 创建分支 `feature/T43-part1`；本任务的下一分片从 PROGRESS.md 的“下一步”继续。

你负责探针项目的任务 T43：IOC 引擎。

【项目背景】
你在参与"网络安全探针设备"的开发。这是商用闭源产品，旁路接入 100G 链路，完成收包、会话管理、协议解析、威胁检测、报文存储和可视化。
- 硬件：鲲鹏 920（ARM，2×48 核，2 个 NUMA，256GB 内存，openEuler 24.03，hns3 100G 网卡）和 x86 服务器，两种架构都要支持。
- 软件版本：DPDK 24.11 LTS（鲲鹏实装 24.11.3）；nDPI 6.0（LGPLv3，只允许动态链接）。
- 架构：数据面是自研 DPDK 程序（C11），每个 NUMA 运行一个独立实例；处理流程拆成统一接口的阶段，同一套代码支持 RTC（默认）和 pipeline 两类调度模式；控制面和 Web 后端用 Go，前端用 Vue3；离线处理（probe-offline）部署在 x86 上。
- 开发方式：按 docs/PROGRESS.md 的顺序逐个串行开发，每个会话完成一个任务或任务分片，通过 docs/HANDOFF.md 和 docs/PROGRESS.md 衔接。Web 暂缓，等待用户恢复；阶段 1 的四个 PR 合入 main 并冻结 T11/T12 后，才启动数据面序列。

【仓库与分支】
代码仓库：https://github.com/dayao307/probe
分支：feature/T43-part1。

必读文档：
- docs/需求文档.md：3.8.2 威胁情报（IOC）匹配
- docs/实现方案.md：3.10.2 IOC 匹配
- docs/任务拆解.md：T43 任务卡片、"质量门禁"一章
- 公共接口（只读）：dp/include/*.h、schema/fields.yaml

【任务范围】
rte_lpm/lpm6、域名反转后缀匹配、URL/Hash/JA3/证书指纹哈希表、STIX 2.x/CSV/JSON 导入、整表 RCU 替换

【依赖】
T11。依赖的模块未合入时，按公共接口写桩或 mock。

【交付物】
`dp/detect/ioc_*`、`ctl/ioc`

【验收标准】
1000 万条 IOC 加载时间与内存有报告；匹配正确性单测

【分会话安排】
本任务计划分 2 个会话完成：
1. 匹配数据结构：rte_lpm/lpm6（IP）、域名反转后缀匹配、URL/Hash/JA3/证书指纹哈希表；数据面匹配调用点
2. STIX 2.x/CSV/JSON 导入（ctl/ioc，Go）、整表构建后 RCU 替换、1000 万条加载时间与内存报告
每个会话只完成一个可独立合并的部分，使用 feature/<TID>-partN 分支；本会话完成第 1 部分后更新 PROGRESS.md 的下一步，PR 合入后再开下一会话。

【C 数据面约束】
- C11 + DPDK 24.11 LTS，meson 构建。x86_64 和 aarch64 都要编译通过，编译选项 -Wall -Wextra -Werror。没有 ARM 机器时用交叉编译 + qemu-user 运行单测。
- 热路径（Worker 逐包处理）禁止 malloc/free、锁、系统调用和日志打印。内存从 T11 定义的内存池或大页预分配；所有表和缓存都有容量上限，到达上限时走降级路径并计数，不能崩溃或无限增长。
- 跨核共享数据只用 C11 __atomic（acquire/release）或 DPDK 封装的原子接口，不能依赖 x86 的强内存序（鲲鹏是弱内存序）。结构体用 __rte_cache_aligned，热字段集中在第一个缓存行。
- 所有长度、偏移和计数使用前都做边界检查，禁止没有上限的循环和递归。
- 代码按 T11 的阶段接口（dp_stage）组织，不假设前后阶段在同一个核上运行（数据面同时支持 RTC 和 pipeline 调度）；只修改本阶段归属的会话字段，阶段之间只通过 pkt_meta 和会话指针传递数据。
- 多模和正则匹配一律通过 mpm_* 接口调用，不直接调用 Hyperscan/Vectorscan（T41 除外）。
- 测试要求：cmocka 单测；PCAP 回归（tests/pcap/ 输入 → JSON 期望输出逐字段比对）；ASan/UBSan；处理外部输入的代码必须有 libFuzzer harness；热路径代码附微基准（输出 ns/包 或 Gbps）。

【通用规则】
- 先读必读文档和公共接口，再动手。直接执行，不需要等我确认计划；文档没写清的地方按最合理的方式实现，并记录到 README 的"设计决策"一节。
- 每次只做当前任务或分片，不并行开发其他任务。只修改本任务负责的目录。不得修改 dp/include/、schema/ 下的公共接口；接口不够用时，在 docs/interface-change/T43-短说明.md 写变更申请（原因、建议改法、影响的模块），代码里先用本模块内的适配层过渡。
- 依赖的模块还没合入时，按公共接口写桩或 mock，不要去实现别的任务的模块。
- 不得拷贝或链接 GPL 代码（Suricata、Wireshark/tshark、Linux 内核等），只能参考公开协议规范或 RFC 自行实现。新增第三方依赖要在 README 列出名称、版本和许可证，只允许 BSD/MIT/Apache/ISC，LGPL 必须动态链接。
- 代码注释、README、提交信息使用中文。
- 结束前必须做到：
  1. docs/任务拆解.md 中"质量门禁 / CI 必过项"在本地全部通过；
  2. 在 dp/detect/ioc_*、ctl/ioc 的 README.md 写清设计说明、已知限制、与需求编号的对照，以及进度记录（已完成、未完成、下一步）；
  3. 提交到本任务分支并创建 PR（仓库没有配置远程时只在本地提交）；
  4. 按提示词末尾的“会话收尾”更新 PROGRESS.md、创建 PR 并回复总结。

【会话收尾】
1. x86 与鲲鹏两边都运行 `tools/ci_local.sh`，结果均须为 0 FAIL；把两边汇总贴进 PR 描述。
2. 在同一个 PR 中更新 docs/PROGRESS.md 的状态行，并在“交接记录”顶部写明完成内容、未完成事项、接口变更申请和下一步。
3. 创建目标为 main 的 PR；不得自行合并。等待评审与用户合并后，再开下一个会话。
4. 回复用户 PR 链接、完成与验证摘要，以及下一个任务 ID 和提示词位置。
```

**续接提示词（第 2 个会话）：**

```text
【会话开场】
1. 拉取最新 main：`git fetch origin main`，确认新分支基于 `origin/main`。
2. 阅读 docs/PROGRESS.md 的状态表和最新交接记录；上一个任务或分片的 PR 未合入 main 时，停止并告诉用户。
3. 阅读 docs/HANDOFF.md、docs/interfaces/、与当前任务相关的需求和实现方案章节。
4. 从最新 main 创建分支 `feature/T43-part2`；本任务的下一分片从 PROGRESS.md 的“下一步”继续。

继续探针项目任务 T43（IOC 引擎）的第 2 部分：STIX 2.x/CSV/JSON 导入（ctl/ioc，Go）、整表构建后 RCU 替换、1000 万条加载时间与内存报告
代码仓库：https://github.com/dayao307/probe。

本会话只做第 2 部分。先从 docs/PROGRESS.md 最新交接记录的“下一步”继续，并阅读 docs/AI开发提示词.md 中 T43 一节、dp/detect/ioc_*、ctl/ioc 的 README 进度和相关公共接口。

【会话收尾】
1. x86 与鲲鹏两边都运行 `tools/ci_local.sh`，结果均须为 0 FAIL；把两边汇总贴进 PR 描述。
2. 在同一个 PR 中更新 docs/PROGRESS.md 的状态行，并在“交接记录”顶部写明完成内容、未完成事项、接口变更申请和下一步。
3. 创建目标为 main 的 PR；不得自行合并。等待评审与用户合并后，再开下一个会话。
4. 回复用户 PR 链接、完成与验证摘要，以及下一个任务 ID 和提示词位置。
```

## T44 文件还原与检测

| 串行序号 | 前一任务 | 当前任务 | 后一任务 | 依赖 | 会话数 | 分支 |
|---|---|---|---|---|---|---|
| 29 | T43 | T44 | T50 | T11、解析器钩子接口 | 2 | `feature/T44-part1` |

**提示词（第 1 个会话）：**

```text
【会话开场】
1. 拉取最新 main：`git fetch origin main`，确认新分支基于 `origin/main`。
2. 阅读 docs/PROGRESS.md 的状态表和最新交接记录；上一个任务或分片的 PR 未合入 main 时，停止并告诉用户。
3. 阅读 docs/HANDOFF.md、docs/interfaces/、与当前任务相关的需求和实现方案章节。
4. 从最新 main 创建分支 `feature/T44-part1`；本任务的下一分片从 PROGRESS.md 的“下一步”继续。

你负责探针项目的任务 T44：文件还原与检测。

【项目背景】
你在参与"网络安全探针设备"的开发。这是商用闭源产品，旁路接入 100G 链路，完成收包、会话管理、协议解析、威胁检测、报文存储和可视化。
- 硬件：鲲鹏 920（ARM，2×48 核，2 个 NUMA，256GB 内存，openEuler 24.03，hns3 100G 网卡）和 x86 服务器，两种架构都要支持。
- 软件版本：DPDK 24.11 LTS（鲲鹏实装 24.11.3）；nDPI 6.0（LGPLv3，只允许动态链接）。
- 架构：数据面是自研 DPDK 程序（C11），每个 NUMA 运行一个独立实例；处理流程拆成统一接口的阶段，同一套代码支持 RTC（默认）和 pipeline 两类调度模式；控制面和 Web 后端用 Go，前端用 Vue3；离线处理（probe-offline）部署在 x86 上。
- 开发方式：按 docs/PROGRESS.md 的顺序逐个串行开发，每个会话完成一个任务或任务分片，通过 docs/HANDOFF.md 和 docs/PROGRESS.md 衔接。Web 暂缓，等待用户恢复；阶段 1 的四个 PR 合入 main 并冻结 T11/T12 后，才启动数据面序列。

【仓库与分支】
代码仓库：https://github.com/dayao307/probe
分支：feature/T44-part1。

必读文档：
- docs/需求文档.md：3.8.4 文件还原与检测
- docs/实现方案.md：3.10.3 文件还原
- docs/任务拆解.md：T44 任务卡片、"质量门禁"一章
- 公共接口（只读）：dp/include/*.h、schema/fields.yaml

【任务范围】
文件还原框架（对接 T31/T34/T35/T36 的钩子）、魔数识别、流式 MD5/SHA1/SHA256、文件仓库、YARA 扫描进程池、沙箱 API 对接、文件话单（需求文档附录 A.5）

【依赖】
T11、解析器钩子接口。依赖的模块未合入时，按公共接口写桩或 mock。

【交付物】
`dp/file`、`ana/yara_pool`

【验收标准】
各协议样本还原出的文件 Hash 与原文件一致；YARA 命中产生告警

【补充说明】
YARA 扫描不得在 Worker 中运行。

【分会话安排】
本任务计划分 2 个会话完成：
1. 文件还原框架（对接 T31/T34/T35/T36 的钩子接口）、魔数识别、流式 MD5/SHA1/SHA256、文件仓库（大小与容量上限）
2. YARA 扫描进程池（独立进程，非隔离核）、沙箱 API 对接（可配置的 HTTP 接口）、命中产生告警、文件话单（需求文档附录 A.5，关联来源协议话单的 record_id）
每个会话只完成一个可独立合并的部分，使用 feature/<TID>-partN 分支；本会话完成第 1 部分后更新 PROGRESS.md 的下一步，PR 合入后再开下一会话。

【C 数据面约束】
- C11 + DPDK 24.11 LTS，meson 构建。x86_64 和 aarch64 都要编译通过，编译选项 -Wall -Wextra -Werror。没有 ARM 机器时用交叉编译 + qemu-user 运行单测。
- 热路径（Worker 逐包处理）禁止 malloc/free、锁、系统调用和日志打印。内存从 T11 定义的内存池或大页预分配；所有表和缓存都有容量上限，到达上限时走降级路径并计数，不能崩溃或无限增长。
- 跨核共享数据只用 C11 __atomic（acquire/release）或 DPDK 封装的原子接口，不能依赖 x86 的强内存序（鲲鹏是弱内存序）。结构体用 __rte_cache_aligned，热字段集中在第一个缓存行。
- 所有长度、偏移和计数使用前都做边界检查，禁止没有上限的循环和递归。
- 代码按 T11 的阶段接口（dp_stage）组织，不假设前后阶段在同一个核上运行（数据面同时支持 RTC 和 pipeline 调度）；只修改本阶段归属的会话字段，阶段之间只通过 pkt_meta 和会话指针传递数据。
- 多模和正则匹配一律通过 mpm_* 接口调用，不直接调用 Hyperscan/Vectorscan（T41 除外）。
- 测试要求：cmocka 单测；PCAP 回归（tests/pcap/ 输入 → JSON 期望输出逐字段比对）；ASan/UBSan；处理外部输入的代码必须有 libFuzzer harness；热路径代码附微基准（输出 ns/包 或 Gbps）。

【通用规则】
- 先读必读文档和公共接口，再动手。直接执行，不需要等我确认计划；文档没写清的地方按最合理的方式实现，并记录到 README 的"设计决策"一节。
- 每次只做当前任务或分片，不并行开发其他任务。只修改本任务负责的目录。不得修改 dp/include/、schema/ 下的公共接口；接口不够用时，在 docs/interface-change/T44-短说明.md 写变更申请（原因、建议改法、影响的模块），代码里先用本模块内的适配层过渡。
- 依赖的模块还没合入时，按公共接口写桩或 mock，不要去实现别的任务的模块。
- 不得拷贝或链接 GPL 代码（Suricata、Wireshark/tshark、Linux 内核等），只能参考公开协议规范或 RFC 自行实现。新增第三方依赖要在 README 列出名称、版本和许可证，只允许 BSD/MIT/Apache/ISC，LGPL 必须动态链接。
- 代码注释、README、提交信息使用中文。
- 结束前必须做到：
  1. docs/任务拆解.md 中"质量门禁 / CI 必过项"在本地全部通过；
  2. 在 dp/file、ana/yara_pool 的 README.md 写清设计说明、已知限制、与需求编号的对照，以及进度记录（已完成、未完成、下一步）；
  3. 提交到本任务分支并创建 PR（仓库没有配置远程时只在本地提交）；
  4. 按提示词末尾的“会话收尾”更新 PROGRESS.md、创建 PR 并回复总结。

【会话收尾】
1. x86 与鲲鹏两边都运行 `tools/ci_local.sh`，结果均须为 0 FAIL；把两边汇总贴进 PR 描述。
2. 在同一个 PR 中更新 docs/PROGRESS.md 的状态行，并在“交接记录”顶部写明完成内容、未完成事项、接口变更申请和下一步。
3. 创建目标为 main 的 PR；不得自行合并。等待评审与用户合并后，再开下一个会话。
4. 回复用户 PR 链接、完成与验证摘要，以及下一个任务 ID 和提示词位置。
```

**续接提示词（第 2 个会话）：**

```text
【会话开场】
1. 拉取最新 main：`git fetch origin main`，确认新分支基于 `origin/main`。
2. 阅读 docs/PROGRESS.md 的状态表和最新交接记录；上一个任务或分片的 PR 未合入 main 时，停止并告诉用户。
3. 阅读 docs/HANDOFF.md、docs/interfaces/、与当前任务相关的需求和实现方案章节。
4. 从最新 main 创建分支 `feature/T44-part2`；本任务的下一分片从 PROGRESS.md 的“下一步”继续。

继续探针项目任务 T44（文件还原与检测）的第 2 部分：YARA 扫描进程池（独立进程，非隔离核）、沙箱 API 对接（可配置的 HTTP 接口）、命中产生告警、文件话单（需求文档附录 A.5，关联来源协议话单的 record_id）
代码仓库：https://github.com/dayao307/probe。

本会话只做第 2 部分。先从 docs/PROGRESS.md 最新交接记录的“下一步”继续，并阅读 docs/AI开发提示词.md 中 T44 一节、dp/file、ana/yara_pool 的 README 进度和相关公共接口。

【会话收尾】
1. x86 与鲲鹏两边都运行 `tools/ci_local.sh`，结果均须为 0 FAIL；把两边汇总贴进 PR 描述。
2. 在同一个 PR 中更新 docs/PROGRESS.md 的状态行，并在“交接记录”顶部写明完成内容、未完成事项、接口变更申请和下一步。
3. 创建目标为 main 的 PR；不得自行合并。等待评审与用户合并后，再开下一个会话。
4. 回复用户 PR 链接、完成与验证摘要，以及下一个任务 ID 和提示词位置。
```

# 阶段 5：控制面与离线（串行）

## T50 probe-ctl

| 串行序号 | 前一任务 | 当前任务 | 后一任务 | 依赖 | 会话数 | 分支 |
|---|---|---|---|---|---|---|
| 30 | T44 | T50 | T51 | T12；与 T20 联调 | 2~3 | `feature/T50-part1` |

**提示词（第 1 个会话）：**

```text
【会话开场】
1. 拉取最新 main：`git fetch origin main`，确认新分支基于 `origin/main`。
2. 阅读 docs/PROGRESS.md 的状态表和最新交接记录；上一个任务或分片的 PR 未合入 main 时，停止并告诉用户。
3. 阅读 docs/HANDOFF.md、docs/interfaces/、与当前任务相关的需求和实现方案章节。
4. 从最新 main 创建分支 `feature/T50-part1`；本任务的下一分片从 PROGRESS.md 的“下一步”继续。

你负责探针项目的任务 T50：probe-ctl。

【项目背景】
你在参与"网络安全探针设备"的开发。这是商用闭源产品，旁路接入 100G 链路，完成收包、会话管理、协议解析、威胁检测、报文存储和可视化。
- 硬件：鲲鹏 920（ARM，2×48 核，2 个 NUMA，256GB 内存，openEuler 24.03，hns3 100G 网卡）和 x86 服务器，两种架构都要支持。
- 软件版本：DPDK 24.11 LTS（鲲鹏实装 24.11.3）；nDPI 6.0（LGPLv3，只允许动态链接）。
- 架构：数据面是自研 DPDK 程序（C11），每个 NUMA 运行一个独立实例；处理流程拆成统一接口的阶段，同一套代码支持 RTC（默认）和 pipeline 两类调度模式；控制面和 Web 后端用 Go，前端用 Vue3；离线处理（probe-offline）部署在 x86 上。
- 开发方式：按 docs/PROGRESS.md 的顺序逐个串行开发，每个会话完成一个任务或任务分片，通过 docs/HANDOFF.md 和 docs/PROGRESS.md 衔接。Web 暂缓，等待用户恢复；阶段 1 的四个 PR 合入 main 并冻结 T11/T12 后，才启动数据面序列。

【仓库与分支】
代码仓库：https://github.com/dayao307/probe
分支：feature/T50-part1。

必读文档：
- docs/需求文档.md：3.15 数据面与控制面接口；4.10 设备状态与系统管理
- docs/实现方案.md：2.3 进程架构；3.14 配置热更新与数据面接口（DP-IF）；3.15 可靠性与过载保护（DP-REL）
- docs/任务拆解.md：T50 任务卡片、"质量门禁"一章
- 公共接口（只读）：dp/include/*.h、schema/fields.yaml

【任务范围】
配置持久化（PostgreSQL）、下发数据面（Unix Socket + 共享内存大对象）、规则编译调度、特征库/情报/程序升级与回滚、进程看门狗、统计采集（写 Redis）、Prometheus 指标、设备告警

【依赖】
T12；与 T20 联调。依赖的模块未合入时，按公共接口写桩或 mock。

【交付物】
`ctl/`

【验收标准】
配置下发与回滚端到端测试；数据面被杀后 10 s 内恢复

【补充说明】
与数据面的交互严格按 T12 的控制协议；数据面未就绪时用协议级 mock 测试。

【分会话安排】
本任务计划分 3 个会话完成：
1. 配置持久化（PostgreSQL）与版本管理、通过 Unix Socket + 共享内存大对象下发数据面、配置回滚
2. 规则编译调度（调用 ctl/rulecomp）、特征库/情报/程序升级与回滚
3. 进程看门狗（配合 systemd）、统计采集（写 Redis）、Prometheus 指标、设备告警
每个会话只完成一个可独立合并的部分，使用 feature/<TID>-partN 分支；本会话完成第 1 部分后更新 PROGRESS.md 的下一步，PR 合入后再开下一会话。

【Go 约束】
- Go 1.22；golangci-lint 无新增问题；go test 覆盖率 ≥ 70%。
- 数据结构使用 T12 生成的代码（*/gen/），不手写重复定义；SQL 一律参数化，禁止字符串拼接。
- 日志用 log/slog 结构化输出；所有外部调用设置超时，错误带上下文返回。
- PostgreSQL/ClickHouse/Redis/Kafka 的集成测试用 docker 启动；单测通过接口 mock 隔离外部依赖。

【通用规则】
- 先读必读文档和公共接口，再动手。直接执行，不需要等我确认计划；文档没写清的地方按最合理的方式实现，并记录到 README 的"设计决策"一节。
- 每次只做当前任务或分片，不并行开发其他任务。只修改本任务负责的目录。不得修改 dp/include/、schema/ 下的公共接口；接口不够用时，在 docs/interface-change/T50-短说明.md 写变更申请（原因、建议改法、影响的模块），代码里先用本模块内的适配层过渡。
- 依赖的模块还没合入时，按公共接口写桩或 mock，不要去实现别的任务的模块。
- 不得拷贝或链接 GPL 代码（Suricata、Wireshark/tshark、Linux 内核等），只能参考公开协议规范或 RFC 自行实现。新增第三方依赖要在 README 列出名称、版本和许可证，只允许 BSD/MIT/Apache/ISC，LGPL 必须动态链接。
- 代码注释、README、提交信息使用中文。
- 结束前必须做到：
  1. docs/任务拆解.md 中"质量门禁 / CI 必过项"在本地全部通过；
  2. 在 ctl/ 的 README.md 写清设计说明、已知限制、与需求编号的对照，以及进度记录（已完成、未完成、下一步）；
  3. 提交到本任务分支并创建 PR（仓库没有配置远程时只在本地提交）；
  4. 按提示词末尾的“会话收尾”更新 PROGRESS.md、创建 PR 并回复总结。

【会话收尾】
1. x86 与鲲鹏两边都运行 `tools/ci_local.sh`，结果均须为 0 FAIL；把两边汇总贴进 PR 描述。
2. 在同一个 PR 中更新 docs/PROGRESS.md 的状态行，并在“交接记录”顶部写明完成内容、未完成事项、接口变更申请和下一步。
3. 创建目标为 main 的 PR；不得自行合并。等待评审与用户合并后，再开下一个会话。
4. 回复用户 PR 链接、完成与验证摘要，以及下一个任务 ID 和提示词位置。
```

**续接提示词（第 2 个会话）：**

```text
【会话开场】
1. 拉取最新 main：`git fetch origin main`，确认新分支基于 `origin/main`。
2. 阅读 docs/PROGRESS.md 的状态表和最新交接记录；上一个任务或分片的 PR 未合入 main 时，停止并告诉用户。
3. 阅读 docs/HANDOFF.md、docs/interfaces/、与当前任务相关的需求和实现方案章节。
4. 从最新 main 创建分支 `feature/T50-part2`；本任务的下一分片从 PROGRESS.md 的“下一步”继续。

继续探针项目任务 T50（probe-ctl）的第 2 部分：规则编译调度（调用 ctl/rulecomp）、特征库/情报/程序升级与回滚
代码仓库：https://github.com/dayao307/probe。

本会话只做第 2 部分。先从 docs/PROGRESS.md 最新交接记录的“下一步”继续，并阅读 docs/AI开发提示词.md 中 T50 一节、ctl/ 的 README 进度和相关公共接口。

【会话收尾】
1. x86 与鲲鹏两边都运行 `tools/ci_local.sh`，结果均须为 0 FAIL；把两边汇总贴进 PR 描述。
2. 在同一个 PR 中更新 docs/PROGRESS.md 的状态行，并在“交接记录”顶部写明完成内容、未完成事项、接口变更申请和下一步。
3. 创建目标为 main 的 PR；不得自行合并。等待评审与用户合并后，再开下一个会话。
4. 回复用户 PR 链接、完成与验证摘要，以及下一个任务 ID 和提示词位置。
```

**续接提示词（第 3 个会话）：**

```text
【会话开场】
1. 拉取最新 main：`git fetch origin main`，确认新分支基于 `origin/main`。
2. 阅读 docs/PROGRESS.md 的状态表和最新交接记录；上一个任务或分片的 PR 未合入 main 时，停止并告诉用户。
3. 阅读 docs/HANDOFF.md、docs/interfaces/、与当前任务相关的需求和实现方案章节。
4. 从最新 main 创建分支 `feature/T50-part3`；本任务的下一分片从 PROGRESS.md 的“下一步”继续。

继续探针项目任务 T50（probe-ctl）的第 3 部分：进程看门狗（配合 systemd）、统计采集（写 Redis）、Prometheus 指标、设备告警
代码仓库：https://github.com/dayao307/probe。

本会话只做第 3 部分。先从 docs/PROGRESS.md 最新交接记录的“下一步”继续，并阅读 docs/AI开发提示词.md 中 T50 一节、ctl/ 的 README 进度和相关公共接口。

【会话收尾】
1. x86 与鲲鹏两边都运行 `tools/ci_local.sh`，结果均须为 0 FAIL；把两边汇总贴进 PR 描述。
2. 在同一个 PR 中更新 docs/PROGRESS.md 的状态行，并在“交接记录”顶部写明完成内容、未完成事项、接口变更申请和下一步。
3. 创建目标为 main 的 PR；不得自行合并。等待评审与用户合并后，再开下一个会话。
4. 回复用户 PR 链接、完成与验证摘要，以及下一个任务 ID 和提示词位置。
```

## T51 probe-ana 行为分析

| 串行序号 | 前一任务 | 当前任务 | 后一任务 | 依赖 | 会话数 | 分支 |
|---|---|---|---|---|---|---|
| 31 | T50 | T51 | T52 | T12、T27 摘要格式 | 2 | `feature/T51-part1` |

**提示词（第 1 个会话）：**

```text
【会话开场】
1. 拉取最新 main：`git fetch origin main`，确认新分支基于 `origin/main`。
2. 阅读 docs/PROGRESS.md 的状态表和最新交接记录；上一个任务或分片的 PR 未合入 main 时，停止并告诉用户。
3. 阅读 docs/HANDOFF.md、docs/interfaces/、与当前任务相关的需求和实现方案章节。
4. 从最新 main 创建分支 `feature/T51-part1`；本任务的下一分片从 PROGRESS.md 的“下一步”继续。

你负责探针项目的任务 T51：probe-ana 行为分析。

【项目背景】
你在参与"网络安全探针设备"的开发。这是商用闭源产品，旁路接入 100G 链路，完成收包、会话管理、协议解析、威胁检测、报文存储和可视化。
- 硬件：鲲鹏 920（ARM，2×48 核，2 个 NUMA，256GB 内存，openEuler 24.03，hns3 100G 网卡）和 x86 服务器，两种架构都要支持。
- 软件版本：DPDK 24.11 LTS（鲲鹏实装 24.11.3）；nDPI 6.0（LGPLv3，只允许动态链接）。
- 架构：数据面是自研 DPDK 程序（C11），每个 NUMA 运行一个独立实例；处理流程拆成统一接口的阶段，同一套代码支持 RTC（默认）和 pipeline 两类调度模式；控制面和 Web 后端用 Go，前端用 Vue3；离线处理（probe-offline）部署在 x86 上。
- 开发方式：按 docs/PROGRESS.md 的顺序逐个串行开发，每个会话完成一个任务或任务分片，通过 docs/HANDOFF.md 和 docs/PROGRESS.md 衔接。Web 暂缓，等待用户恢复；阶段 1 的四个 PR 合入 main 并冻结 T11/T12 后，才启动数据面序列。

【仓库与分支】
代码仓库：https://github.com/dayao307/probe
分支：feature/T51-part1。

必读文档：
- docs/需求文档.md：3.8.3 异常行为检测
- docs/实现方案.md：3.11 异常行为检测（DP-ANO）；4.1 分层原则
- docs/任务拆解.md：T51 任务卡片、"质量门禁"一章
- 公共接口（只读）：dp/include/*.h、schema/fields.yaml

【任务范围】
扫描（HLL 合并）、Flood 与反射放大、暴力破解、DGA（熵 + n-gram）、DNS 隧道、C2 心跳（间隔变异系数）、流量基线；IP→账号对应表（汇总 auth/dhcp 话单与 RADIUS 记录，每 10 s 增量发布给数据面，写 ClickHouse `ip_user`）

【依赖】
T12、T27 摘要格式。依赖的模块未合入时，按公共接口写桩或 mock。

【交付物】
`ana/`

【验收标准】
每类检测有构造样本的回归用例；阈值可配

【补充说明】
输入是 T27 的摘要格式和数据面的轻量事件；运行在非隔离核。

【分会话安排】
本任务计划分 2 个会话完成：
1. 扫描检测（HLL 合并）、Flood 与反射放大、暴力破解
2. DGA（熵 + n-gram）、DNS 隧道、C2 心跳（间隔变异系数）、流量基线；IP→账号对应表（汇总 auth/dhcp 话单与 RADIUS 记录，每 10 s 增量发布给数据面，写 ClickHouse ip_user 表）
每个会话只完成一个可独立合并的部分，使用 feature/<TID>-partN 分支；本会话完成第 1 部分后更新 PROGRESS.md 的下一步，PR 合入后再开下一会话。

【Go 约束】
- Go 1.22；golangci-lint 无新增问题；go test 覆盖率 ≥ 70%。
- 数据结构使用 T12 生成的代码（*/gen/），不手写重复定义；SQL 一律参数化，禁止字符串拼接。
- 日志用 log/slog 结构化输出；所有外部调用设置超时，错误带上下文返回。
- PostgreSQL/ClickHouse/Redis/Kafka 的集成测试用 docker 启动；单测通过接口 mock 隔离外部依赖。

【通用规则】
- 先读必读文档和公共接口，再动手。直接执行，不需要等我确认计划；文档没写清的地方按最合理的方式实现，并记录到 README 的"设计决策"一节。
- 每次只做当前任务或分片，不并行开发其他任务。只修改本任务负责的目录。不得修改 dp/include/、schema/ 下的公共接口；接口不够用时，在 docs/interface-change/T51-短说明.md 写变更申请（原因、建议改法、影响的模块），代码里先用本模块内的适配层过渡。
- 依赖的模块还没合入时，按公共接口写桩或 mock，不要去实现别的任务的模块。
- 不得拷贝或链接 GPL 代码（Suricata、Wireshark/tshark、Linux 内核等），只能参考公开协议规范或 RFC 自行实现。新增第三方依赖要在 README 列出名称、版本和许可证，只允许 BSD/MIT/Apache/ISC，LGPL 必须动态链接。
- 代码注释、README、提交信息使用中文。
- 结束前必须做到：
  1. docs/任务拆解.md 中"质量门禁 / CI 必过项"在本地全部通过；
  2. 在 ana/ 的 README.md 写清设计说明、已知限制、与需求编号的对照，以及进度记录（已完成、未完成、下一步）；
  3. 提交到本任务分支并创建 PR（仓库没有配置远程时只在本地提交）；
  4. 按提示词末尾的“会话收尾”更新 PROGRESS.md、创建 PR 并回复总结。

【会话收尾】
1. x86 与鲲鹏两边都运行 `tools/ci_local.sh`，结果均须为 0 FAIL；把两边汇总贴进 PR 描述。
2. 在同一个 PR 中更新 docs/PROGRESS.md 的状态行，并在“交接记录”顶部写明完成内容、未完成事项、接口变更申请和下一步。
3. 创建目标为 main 的 PR；不得自行合并。等待评审与用户合并后，再开下一个会话。
4. 回复用户 PR 链接、完成与验证摘要，以及下一个任务 ID 和提示词位置。
```

**续接提示词（第 2 个会话）：**

```text
【会话开场】
1. 拉取最新 main：`git fetch origin main`，确认新分支基于 `origin/main`。
2. 阅读 docs/PROGRESS.md 的状态表和最新交接记录；上一个任务或分片的 PR 未合入 main 时，停止并告诉用户。
3. 阅读 docs/HANDOFF.md、docs/interfaces/、与当前任务相关的需求和实现方案章节。
4. 从最新 main 创建分支 `feature/T51-part2`；本任务的下一分片从 PROGRESS.md 的“下一步”继续。

继续探针项目任务 T51（probe-ana 行为分析）的第 2 部分：DGA（熵 + n-gram）、DNS 隧道、C2 心跳（间隔变异系数）、流量基线；IP→账号对应表（汇总 auth/dhcp 话单与 RADIUS 记录，每 10 s 增量发布给数据面，写 ClickHouse ip_user 表）
代码仓库：https://github.com/dayao307/probe。

本会话只做第 2 部分。先从 docs/PROGRESS.md 最新交接记录的“下一步”继续，并阅读 docs/AI开发提示词.md 中 T51 一节、ana/ 的 README 进度和相关公共接口。

【会话收尾】
1. x86 与鲲鹏两边都运行 `tools/ci_local.sh`，结果均须为 0 FAIL；把两边汇总贴进 PR 描述。
2. 在同一个 PR 中更新 docs/PROGRESS.md 的状态行，并在“交接记录”顶部写明完成内容、未完成事项、接口变更申请和下一步。
3. 创建目标为 main 的 PR；不得自行合并。等待评审与用户合并后，再开下一个会话。
4. 回复用户 PR 链接、完成与验证摘要，以及下一个任务 ID 和提示词位置。
```

## T52 probe-offline

| 串行序号 | 前一任务 | 当前任务 | 后一任务 | 依赖 | 会话数 | 分支 |
|---|---|---|---|---|---|---|
| 32 | T51 | T52 | T53 | T12、T20（net_pcap）、T42 | 2~3 | `feature/T52-part1` |

**提示词（第 1 个会话）：**

```text
【会话开场】
1. 拉取最新 main：`git fetch origin main`，确认新分支基于 `origin/main`。
2. 阅读 docs/PROGRESS.md 的状态表和最新交接记录；上一个任务或分片的 PR 未合入 main 时，停止并告诉用户。
3. 阅读 docs/HANDOFF.md、docs/interfaces/、与当前任务相关的需求和实现方案章节。
4. 从最新 main 创建分支 `feature/T52-part1`；本任务的下一分片从 PROGRESS.md 的“下一步”继续。

你负责探针项目的任务 T52：probe-offline。

【项目背景】
你在参与"网络安全探针设备"的开发。这是商用闭源产品，旁路接入 100G 链路，完成收包、会话管理、协议解析、威胁检测、报文存储和可视化。
- 硬件：鲲鹏 920（ARM，2×48 核，2 个 NUMA，256GB 内存，openEuler 24.03，hns3 100G 网卡）和 x86 服务器，两种架构都要支持。
- 软件版本：DPDK 24.11 LTS（鲲鹏实装 24.11.3）；nDPI 6.0（LGPLv3，只允许动态链接）。
- 架构：数据面是自研 DPDK 程序（C11），每个 NUMA 运行一个独立实例；处理流程拆成统一接口的阶段，同一套代码支持 RTC（默认）和 pipeline 两类调度模式；控制面和 Web 后端用 Go，前端用 Vue3；离线处理（probe-offline）部署在 x86 上。
- 开发方式：按 docs/PROGRESS.md 的顺序逐个串行开发，每个会话完成一个任务或任务分片，通过 docs/HANDOFF.md 和 docs/PROGRESS.md 衔接。Web 暂缓，等待用户恢复；阶段 1 的四个 PR 合入 main 并冻结 T11/T12 后，才启动数据面序列。

【仓库与分支】
代码仓库：https://github.com/dayao307/probe
分支：feature/T52-part1。

必读文档：
- docs/需求文档.md：3.8 威胁检测
- docs/实现方案.md：2.1 技术路线选型（Suricata 用法与 GPL 合规）；4 分层处理：在线 / 近线 / 离线
- docs/任务拆解.md：T52 任务卡片、"质量门禁"一章
- 公共接口（只读）：dp/include/*.h、schema/fields.yaml

【任务范围】
任务调度、T3 规则回扫（复用 dp 代码 + net_pcap）、Suricata 7 兼容引擎封装（独立进程调用，EVE JSON → 告警格式转换，不链接 Suricata 代码）、情报回溯（ClickHouse JOIN）、新规则回扫 PCAP、元数据 SQL 关联规则

【依赖】
T12、T20（net_pcap）、T42。依赖的模块未合入时，按公共接口写桩或 mock。

【交付物】
`offline/`

【验收标准】
回扫结果与在线检测同一 PCAP 的结果一致；含不支持关键字的规则能经 Suricata 回扫产生告警；情报回溯能命中历史元数据

【补充说明】
严禁链接或拷贝 Suricata 代码，只通过命令行、PCAP 文件和 EVE JSON 交互。

【分会话安排】
本任务计划分 3 个会话完成：
1. 任务调度器（Go）、T3 规则回扫：复用 dp 检测代码 + net_pcap 读策略 PCAP
2. Suricata 7 兼容引擎封装（独立进程，-r 读 PCAP，EVE JSON 转换为本产品告警格式）、新规则回扫（规则含未支持关键字时自动改用 Suricata）
3. 情报回溯（新 IOC 写临时表，与历史元数据 JOIN）、元数据 SQL 关联规则模板、结果回写 alert 表并发 Kafka
每个会话只完成一个可独立合并的部分，使用 feature/<TID>-partN 分支；本会话完成第 1 部分后更新 PROGRESS.md 的下一步，PR 合入后再开下一会话。

【Go 约束】
- Go 1.22；golangci-lint 无新增问题；go test 覆盖率 ≥ 70%。
- 数据结构使用 T12 生成的代码（*/gen/），不手写重复定义；SQL 一律参数化，禁止字符串拼接。
- 日志用 log/slog 结构化输出；所有外部调用设置超时，错误带上下文返回。
- PostgreSQL/ClickHouse/Redis/Kafka 的集成测试用 docker 启动；单测通过接口 mock 隔离外部依赖。

【通用规则】
- 先读必读文档和公共接口，再动手。直接执行，不需要等我确认计划；文档没写清的地方按最合理的方式实现，并记录到 README 的"设计决策"一节。
- 每次只做当前任务或分片，不并行开发其他任务。只修改本任务负责的目录。不得修改 dp/include/、schema/ 下的公共接口；接口不够用时，在 docs/interface-change/T52-短说明.md 写变更申请（原因、建议改法、影响的模块），代码里先用本模块内的适配层过渡。
- 依赖的模块还没合入时，按公共接口写桩或 mock，不要去实现别的任务的模块。
- 不得拷贝或链接 GPL 代码（Suricata、Wireshark/tshark、Linux 内核等），只能参考公开协议规范或 RFC 自行实现。新增第三方依赖要在 README 列出名称、版本和许可证，只允许 BSD/MIT/Apache/ISC，LGPL 必须动态链接。
- 代码注释、README、提交信息使用中文。
- 结束前必须做到：
  1. docs/任务拆解.md 中"质量门禁 / CI 必过项"在本地全部通过；
  2. 在 offline/ 的 README.md 写清设计说明、已知限制、与需求编号的对照，以及进度记录（已完成、未完成、下一步）；
  3. 提交到本任务分支并创建 PR（仓库没有配置远程时只在本地提交）；
  4. 按提示词末尾的“会话收尾”更新 PROGRESS.md、创建 PR 并回复总结。

【会话收尾】
1. x86 与鲲鹏两边都运行 `tools/ci_local.sh`，结果均须为 0 FAIL；把两边汇总贴进 PR 描述。
2. 在同一个 PR 中更新 docs/PROGRESS.md 的状态行，并在“交接记录”顶部写明完成内容、未完成事项、接口变更申请和下一步。
3. 创建目标为 main 的 PR；不得自行合并。等待评审与用户合并后，再开下一个会话。
4. 回复用户 PR 链接、完成与验证摘要，以及下一个任务 ID 和提示词位置。
```

**续接提示词（第 2 个会话）：**

```text
【会话开场】
1. 拉取最新 main：`git fetch origin main`，确认新分支基于 `origin/main`。
2. 阅读 docs/PROGRESS.md 的状态表和最新交接记录；上一个任务或分片的 PR 未合入 main 时，停止并告诉用户。
3. 阅读 docs/HANDOFF.md、docs/interfaces/、与当前任务相关的需求和实现方案章节。
4. 从最新 main 创建分支 `feature/T52-part2`；本任务的下一分片从 PROGRESS.md 的“下一步”继续。

继续探针项目任务 T52（probe-offline）的第 2 部分：Suricata 7 兼容引擎封装（独立进程，-r 读 PCAP，EVE JSON 转换为本产品告警格式）、新规则回扫（规则含未支持关键字时自动改用 Suricata）
代码仓库：https://github.com/dayao307/probe。

本会话只做第 2 部分。先从 docs/PROGRESS.md 最新交接记录的“下一步”继续，并阅读 docs/AI开发提示词.md 中 T52 一节、offline/ 的 README 进度和相关公共接口。

【会话收尾】
1. x86 与鲲鹏两边都运行 `tools/ci_local.sh`，结果均须为 0 FAIL；把两边汇总贴进 PR 描述。
2. 在同一个 PR 中更新 docs/PROGRESS.md 的状态行，并在“交接记录”顶部写明完成内容、未完成事项、接口变更申请和下一步。
3. 创建目标为 main 的 PR；不得自行合并。等待评审与用户合并后，再开下一个会话。
4. 回复用户 PR 链接、完成与验证摘要，以及下一个任务 ID 和提示词位置。
```

**续接提示词（第 3 个会话）：**

```text
【会话开场】
1. 拉取最新 main：`git fetch origin main`，确认新分支基于 `origin/main`。
2. 阅读 docs/PROGRESS.md 的状态表和最新交接记录；上一个任务或分片的 PR 未合入 main 时，停止并告诉用户。
3. 阅读 docs/HANDOFF.md、docs/interfaces/、与当前任务相关的需求和实现方案章节。
4. 从最新 main 创建分支 `feature/T52-part3`；本任务的下一分片从 PROGRESS.md 的“下一步”继续。

继续探针项目任务 T52（probe-offline）的第 3 部分：情报回溯（新 IOC 写临时表，与历史元数据 JOIN）、元数据 SQL 关联规则模板、结果回写 alert 表并发 Kafka
代码仓库：https://github.com/dayao307/probe。

本会话只做第 3 部分。先从 docs/PROGRESS.md 最新交接记录的“下一步”继续，并阅读 docs/AI开发提示词.md 中 T52 一节、offline/ 的 README 进度和相关公共接口。

【会话收尾】
1. x86 与鲲鹏两边都运行 `tools/ci_local.sh`，结果均须为 0 FAIL；把两边汇总贴进 PR 描述。
2. 在同一个 PR 中更新 docs/PROGRESS.md 的状态行，并在“交接记录”顶部写明完成内容、未完成事项、接口变更申请和下一步。
3. 创建目标为 main 的 PR；不得自行合并。等待评审与用户合并后，再开下一个会话。
4. 回复用户 PR 链接、完成与验证摘要，以及下一个任务 ID 和提示词位置。
```

## T53 离线模型训练

| 串行序号 | 前一任务 | 当前任务 | 后一任务 | 依赖 | 会话数 | 分支 |
|---|---|---|---|---|---|---|
| 33 | T52 | T53 | T54 | T12、T52 | 1~2 | `feature/T53-part1` |

**提示词（第 1 个会话）：**

```text
【会话开场】
1. 拉取最新 main：`git fetch origin main`，确认新分支基于 `origin/main`。
2. 阅读 docs/PROGRESS.md 的状态表和最新交接记录；上一个任务或分片的 PR 未合入 main 时，停止并告诉用户。
3. 阅读 docs/HANDOFF.md、docs/interfaces/、与当前任务相关的需求和实现方案章节。
4. 从最新 main 创建分支 `feature/T53-part1`；本任务的下一分片从 PROGRESS.md 的“下一步”继续。

你负责探针项目的任务 T53：离线模型训练。

【项目背景】
你在参与"网络安全探针设备"的开发。这是商用闭源产品，旁路接入 100G 链路，完成收包、会话管理、协议解析、威胁检测、报文存储和可视化。
- 硬件：鲲鹏 920（ARM，2×48 核，2 个 NUMA，256GB 内存，openEuler 24.03，hns3 100G 网卡）和 x86 服务器，两种架构都要支持。
- 软件版本：DPDK 24.11 LTS（鲲鹏实装 24.11.3）；nDPI 6.0（LGPLv3，只允许动态链接）。
- 架构：数据面是自研 DPDK 程序（C11），每个 NUMA 运行一个独立实例；处理流程拆成统一接口的阶段，同一套代码支持 RTC（默认）和 pipeline 两类调度模式；控制面和 Web 后端用 Go，前端用 Vue3；离线处理（probe-offline）部署在 x86 上。
- 开发方式：按 docs/PROGRESS.md 的顺序逐个串行开发，每个会话完成一个任务或任务分片，通过 docs/HANDOFF.md 和 docs/PROGRESS.md 衔接。Web 暂缓，等待用户恢复；阶段 1 的四个 PR 合入 main 并冻结 T11/T12 后，才启动数据面序列。

【仓库与分支】
代码仓库：https://github.com/dayao307/probe
分支：feature/T53-part1。

必读文档：
- docs/需求文档.md：3.8.3 异常行为检测
- docs/实现方案.md：4.3 离线处理任务；4.4 部署与资源
- docs/任务拆解.md：T53 任务卡片、"质量门禁"一章
- 公共接口（只读）：dp/include/*.h、schema/fields.yaml

【任务范围】
加密恶意流量模型、DGA 模型、基线与资产画像；模型导出与下发格式

【依赖】
T12、T52。依赖的模块未合入时，按公共接口写桩或 mock。

【交付物】
`offline/ml/`

【验收标准】
公开数据集上给出准确率/召回率报告

【补充说明】
训练数据只用公开数据集（如 CIC-IDS2017、CTU-13、DGA 公开样本），报告中写清数据来源与切分方式。

【分会话安排】
本任务计划分 2 个会话完成：
1. 加密恶意流量模型（基于 TLS 元数据与包长/时序特征）、DGA 模型
2. 流量基线与资产画像、模型导出与下发格式（供 probe-ctl 下发给在线/近线层）
每个会话只完成一个可独立合并的部分，使用 feature/<TID>-partN 分支；本会话完成第 1 部分后更新 PROGRESS.md 的下一步，PR 合入后再开下一会话。

【Python 约束】
- Python 3.11，scikit-learn / LightGBM；requirements.txt 固定版本；固定随机种子，训练脚本可一键重复运行。
- 只使用公开数据集，报告中写清数据来源、特征、训练/测试切分方式和评估指标（准确率、召回率、误报率）。
- 模型导出格式和下发协议写进 README，数据面/近线层加载时不依赖 Python。

【通用规则】
- 先读必读文档和公共接口，再动手。直接执行，不需要等我确认计划；文档没写清的地方按最合理的方式实现，并记录到 README 的"设计决策"一节。
- 每次只做当前任务或分片，不并行开发其他任务。只修改本任务负责的目录。不得修改 dp/include/、schema/ 下的公共接口；接口不够用时，在 docs/interface-change/T53-短说明.md 写变更申请（原因、建议改法、影响的模块），代码里先用本模块内的适配层过渡。
- 依赖的模块还没合入时，按公共接口写桩或 mock，不要去实现别的任务的模块。
- 不得拷贝或链接 GPL 代码（Suricata、Wireshark/tshark、Linux 内核等），只能参考公开协议规范或 RFC 自行实现。新增第三方依赖要在 README 列出名称、版本和许可证，只允许 BSD/MIT/Apache/ISC，LGPL 必须动态链接。
- 代码注释、README、提交信息使用中文。
- 结束前必须做到：
  1. docs/任务拆解.md 中"质量门禁 / CI 必过项"在本地全部通过；
  2. 在 offline/ml/ 的 README.md 写清设计说明、已知限制、与需求编号的对照，以及进度记录（已完成、未完成、下一步）；
  3. 提交到本任务分支并创建 PR（仓库没有配置远程时只在本地提交）；
  4. 按提示词末尾的“会话收尾”更新 PROGRESS.md、创建 PR 并回复总结。

【会话收尾】
1. x86 与鲲鹏两边都运行 `tools/ci_local.sh`，结果均须为 0 FAIL；把两边汇总贴进 PR 描述。
2. 在同一个 PR 中更新 docs/PROGRESS.md 的状态行，并在“交接记录”顶部写明完成内容、未完成事项、接口变更申请和下一步。
3. 创建目标为 main 的 PR；不得自行合并。等待评审与用户合并后，再开下一个会话。
4. 回复用户 PR 链接、完成与验证摘要，以及下一个任务 ID 和提示词位置。
```

**续接提示词（第 2 个会话）：**

```text
【会话开场】
1. 拉取最新 main：`git fetch origin main`，确认新分支基于 `origin/main`。
2. 阅读 docs/PROGRESS.md 的状态表和最新交接记录；上一个任务或分片的 PR 未合入 main 时，停止并告诉用户。
3. 阅读 docs/HANDOFF.md、docs/interfaces/、与当前任务相关的需求和实现方案章节。
4. 从最新 main 创建分支 `feature/T53-part2`；本任务的下一分片从 PROGRESS.md 的“下一步”继续。

继续探针项目任务 T53（离线模型训练）的第 2 部分：流量基线与资产画像、模型导出与下发格式（供 probe-ctl 下发给在线/近线层）
代码仓库：https://github.com/dayao307/probe。

本会话只做第 2 部分。先从 docs/PROGRESS.md 最新交接记录的“下一步”继续，并阅读 docs/AI开发提示词.md 中 T53 一节、offline/ml/ 的 README 进度和相关公共接口。

【会话收尾】
1. x86 与鲲鹏两边都运行 `tools/ci_local.sh`，结果均须为 0 FAIL；把两边汇总贴进 PR 描述。
2. 在同一个 PR 中更新 docs/PROGRESS.md 的状态行，并在“交接记录”顶部写明完成内容、未完成事项、接口变更申请和下一步。
3. 创建目标为 main 的 PR；不得自行合并。等待评审与用户合并后，再开下一个会话。
4. 回复用户 PR 链接、完成与验证摘要，以及下一个任务 ID 和提示词位置。
```

## T54 部署打包

| 串行序号 | 前一任务 | 当前任务 | 后一任务 | 依赖 | 会话数 | 分支 |
|---|---|---|---|---|---|---|
| 34 | T53 | T54 | T70 | T10、T12 | 1~2 | `feature/T54-part1` |

**提示词（第 1 个会话）：**

```text
【会话开场】
1. 拉取最新 main：`git fetch origin main`，确认新分支基于 `origin/main`。
2. 阅读 docs/PROGRESS.md 的状态表和最新交接记录；上一个任务或分片的 PR 未合入 main 时，停止并告诉用户。
3. 阅读 docs/HANDOFF.md、docs/interfaces/、与当前任务相关的需求和实现方案章节。
4. 从最新 main 创建分支 `feature/T54-part1`；本任务的下一分片从 PROGRESS.md 的“下一步”继续。

你负责探针项目的任务 T54：部署打包。

【项目背景】
你在参与"网络安全探针设备"的开发。这是商用闭源产品，旁路接入 100G 链路，完成收包、会话管理、协议解析、威胁检测、报文存储和可视化。
- 硬件：鲲鹏 920（ARM，2×48 核，2 个 NUMA，256GB 内存，openEuler 24.03，hns3 100G 网卡）和 x86 服务器，两种架构都要支持。
- 软件版本：DPDK 24.11 LTS（鲲鹏实装 24.11.3）；nDPI 6.0（LGPLv3，只允许动态链接）。
- 架构：数据面是自研 DPDK 程序（C11），每个 NUMA 运行一个独立实例；处理流程拆成统一接口的阶段，同一套代码支持 RTC（默认）和 pipeline 两类调度模式；控制面和 Web 后端用 Go，前端用 Vue3；离线处理（probe-offline）部署在 x86 上。
- 开发方式：按 docs/PROGRESS.md 的顺序逐个串行开发，每个会话完成一个任务或任务分片，通过 docs/HANDOFF.md 和 docs/PROGRESS.md 衔接。Web 暂缓，等待用户恢复；阶段 1 的四个 PR 合入 main 并冻结 T11/T12 后，才启动数据面序列。

【仓库与分支】
代码仓库：https://github.com/dayao307/probe
分支：feature/T54-part1。

必读文档：
- docs/需求文档.md：5 非功能需求
- docs/实现方案.md：2.4 部署拓扑；3.2 核分配；3.3 内存规划；5.4 资源隔离；7 存储规划；8 x86 与 ARM 双平台适配
- docs/任务拆解.md：T54 任务卡片、"质量门禁"一章
- 公共接口（只读）：dp/include/*.h、schema/fields.yaml

【任务范围】
RPM（openEuler/麒麟，x86 与 ARM）、systemd 单元与 slice（资源隔离）、内核参数与大页脚本、ClickHouse/PostgreSQL 初始化、A/B 升级目录

【依赖】
T10、T12。依赖的模块未合入时，按公共接口写桩或 mock。

【交付物】
`deploy/`

【验收标准】
在干净的 openEuler 上一键安装、启动、卸载；升级失败自动回滚

【补充说明】
不得修改内核启动参数或重启机器；系统级变更脚本仅可在用户明确同意后执行，且必须备份并提供回退。

【分会话安排】
本任务计划分 2 个会话完成：
1. RPM（openEuler/麒麟，x86 与 ARM）、systemd 单元与 slice（资源隔离）、内核参数与大页脚本
2. ClickHouse/PostgreSQL 初始化、A/B 升级目录与失败自动回滚、卸载
每个会话只完成一个可独立合并的部分，使用 feature/<TID>-partN 分支；本会话完成第 1 部分后更新 PROGRESS.md 的下一步，PR 合入后再开下一会话。

【部署约束】
- 目标系统 openEuler 24.03 / 麒麟 V10，x86_64 与 aarch64 各出一套 RPM；依赖库随包放在私有目录。
- 不得修改内核启动参数或重启机器；其他系统级变更须先取得用户明确同意、备份并提供回退；安装、升级、卸载都要幂等。

【通用规则】
- 先读必读文档和公共接口，再动手。直接执行，不需要等我确认计划；文档没写清的地方按最合理的方式实现，并记录到 README 的"设计决策"一节。
- 每次只做当前任务或分片，不并行开发其他任务。只修改本任务负责的目录。不得修改 dp/include/、schema/ 下的公共接口；接口不够用时，在 docs/interface-change/T54-短说明.md 写变更申请（原因、建议改法、影响的模块），代码里先用本模块内的适配层过渡。
- 依赖的模块还没合入时，按公共接口写桩或 mock，不要去实现别的任务的模块。
- 不得拷贝或链接 GPL 代码（Suricata、Wireshark/tshark、Linux 内核等），只能参考公开协议规范或 RFC 自行实现。新增第三方依赖要在 README 列出名称、版本和许可证，只允许 BSD/MIT/Apache/ISC，LGPL 必须动态链接。
- 代码注释、README、提交信息使用中文。
- 结束前必须做到：
  1. docs/任务拆解.md 中"质量门禁 / CI 必过项"在本地全部通过；
  2. 在 deploy/ 的 README.md 写清设计说明、已知限制、与需求编号的对照，以及进度记录（已完成、未完成、下一步）；
  3. 提交到本任务分支并创建 PR（仓库没有配置远程时只在本地提交）；
  4. 按提示词末尾的“会话收尾”更新 PROGRESS.md、创建 PR 并回复总结。

【会话收尾】
1. x86 与鲲鹏两边都运行 `tools/ci_local.sh`，结果均须为 0 FAIL；把两边汇总贴进 PR 描述。
2. 在同一个 PR 中更新 docs/PROGRESS.md 的状态行，并在“交接记录”顶部写明完成内容、未完成事项、接口变更申请和下一步。
3. 创建目标为 main 的 PR；不得自行合并。等待评审与用户合并后，再开下一个会话。
4. 回复用户 PR 链接、完成与验证摘要，以及下一个任务 ID 和提示词位置。
```

**续接提示词（第 2 个会话）：**

```text
【会话开场】
1. 拉取最新 main：`git fetch origin main`，确认新分支基于 `origin/main`。
2. 阅读 docs/PROGRESS.md 的状态表和最新交接记录；上一个任务或分片的 PR 未合入 main 时，停止并告诉用户。
3. 阅读 docs/HANDOFF.md、docs/interfaces/、与当前任务相关的需求和实现方案章节。
4. 从最新 main 创建分支 `feature/T54-part2`；本任务的下一分片从 PROGRESS.md 的“下一步”继续。

继续探针项目任务 T54（部署打包）的第 2 部分：ClickHouse/PostgreSQL 初始化、A/B 升级目录与失败自动回滚、卸载
代码仓库：https://github.com/dayao307/probe。

本会话只做第 2 部分。先从 docs/PROGRESS.md 最新交接记录的“下一步”继续，并阅读 docs/AI开发提示词.md 中 T54 一节、deploy/ 的 README 进度和相关公共接口。

【会话收尾】
1. x86 与鲲鹏两边都运行 `tools/ci_local.sh`，结果均须为 0 FAIL；把两边汇总贴进 PR 描述。
2. 在同一个 PR 中更新 docs/PROGRESS.md 的状态行，并在“交接记录”顶部写明完成内容、未完成事项、接口变更申请和下一步。
3. 创建目标为 main 的 PR；不得自行合并。等待评审与用户合并后，再开下一个会话。
4. 回复用户 PR 链接、完成与验证摘要，以及下一个任务 ID 和提示词位置。
```

# 阶段 6：Web 平台

当前阶段暂缓，优先数据面；恢复时间另定。

## T60 后端框架与安全（暂缓，等待用户恢复）

| 串行序号 | 前一任务 | 当前任务 | 后一任务 | 依赖 | 会话数 | 分支 |
|---|---|---|---|---|---|---|
| 暂缓（等待用户恢复） | — | T60 | — | T12 | 1~2 | `feature/T60-part1` |

**提示词（第 1 个会话）：**

```text
【会话开场】
1. 拉取最新 main：`git fetch origin main`，确认新分支基于 `origin/main`。
2. 阅读 docs/PROGRESS.md 的状态表和最新交接记录；上一个任务或分片的 PR 未合入 main 时，停止并告诉用户。
3. 阅读 docs/HANDOFF.md、docs/interfaces/、与当前任务相关的需求和实现方案章节。
4. 从最新 main 创建分支 `feature/T60-part1`；本任务的下一分片从 PROGRESS.md 的“下一步”继续。

你负责探针项目的任务 T60：后端框架与安全。

【项目背景】
你在参与"网络安全探针设备"的开发。这是商用闭源产品，旁路接入 100G 链路，完成收包、会话管理、协议解析、威胁检测、报文存储和可视化。
- 硬件：鲲鹏 920（ARM，2×48 核，2 个 NUMA，256GB 内存，openEuler 24.03，hns3 100G 网卡）和 x86 服务器，两种架构都要支持。
- 软件版本：DPDK 24.11 LTS（鲲鹏实装 24.11.3）；nDPI 6.0（LGPLv3，只允许动态链接）。
- 架构：数据面是自研 DPDK 程序（C11），每个 NUMA 运行一个独立实例；处理流程拆成统一接口的阶段，同一套代码支持 RTC（默认）和 pipeline 两类调度模式；控制面和 Web 后端用 Go，前端用 Vue3；离线处理（probe-offline）部署在 x86 上。
- 开发方式：按 docs/PROGRESS.md 的顺序逐个串行开发，每个会话完成一个任务或任务分片，通过 docs/HANDOFF.md 和 docs/PROGRESS.md 衔接。Web 暂缓，等待用户恢复；阶段 1 的四个 PR 合入 main 并冻结 T11/T12 后，才启动数据面序列。

【仓库与分支】
代码仓库：https://github.com/dayao307/probe
分支：feature/T60-part1。

必读文档：
- docs/需求文档.md：4.1 总体要求；4.10 设备状态与系统管理；5 非功能需求
- docs/实现方案.md：5.1 架构
- docs/任务拆解.md：T60 任务卡片、"质量门禁"一章
- 公共接口（只读）：dp/include/*.h、schema/fields.yaml

【任务范围】
Gin 框架、JWT、Casbin 三权分立与数据范围、审计中间件、口令策略/登录锁定/会话超时/双因子/IP 白名单

【依赖】
T12。依赖的模块未合入时，按公共接口写桩或 mock。

【交付物】
`web/server` 基础

【验收标准】
越权访问被拒并记录审计；安全单测

【状态提醒】
Web 当前暂缓；仅在用户明确恢复后启动。

【分会话安排】
本任务计划分 2 个会话完成：
1. Gin 框架、配置、统一错误码、JWT、Casbin（三权分立 + 数据范围）、审计中间件
2. 口令策略、登录失败锁定、会话超时、双因子（TOTP）、IP 白名单
每个会话只完成一个可独立合并的部分，使用 feature/<TID>-partN 分支；本会话完成第 1 部分后更新 PROGRESS.md 的下一步，PR 合入后再开下一会话。

【Go 约束】
- Go 1.22；golangci-lint 无新增问题；go test 覆盖率 ≥ 70%。
- 数据结构使用 T12 生成的代码（*/gen/），不手写重复定义；SQL 一律参数化，禁止字符串拼接。
- 日志用 log/slog 结构化输出；所有外部调用设置超时，错误带上下文返回。
- PostgreSQL/ClickHouse/Redis/Kafka 的集成测试用 docker 启动；单测通过接口 mock 隔离外部依赖。
- REST 接口严格按 schema/ 中的 OpenAPI 实现；所有接口经过 T60 提供的鉴权、权限和审计中间件（T60 未合入时用桩）。

【通用规则】
- 先读必读文档和公共接口，再动手。直接执行，不需要等我确认计划；文档没写清的地方按最合理的方式实现，并记录到 README 的"设计决策"一节。
- 每次只做当前任务或分片，不并行开发其他任务。只修改本任务负责的目录。不得修改 dp/include/、schema/ 下的公共接口；接口不够用时，在 docs/interface-change/T60-短说明.md 写变更申请（原因、建议改法、影响的模块），代码里先用本模块内的适配层过渡。
- 依赖的模块还没合入时，按公共接口写桩或 mock，不要去实现别的任务的模块。
- 不得拷贝或链接 GPL 代码（Suricata、Wireshark/tshark、Linux 内核等），只能参考公开协议规范或 RFC 自行实现。新增第三方依赖要在 README 列出名称、版本和许可证，只允许 BSD/MIT/Apache/ISC，LGPL 必须动态链接。
- 代码注释、README、提交信息使用中文。
- 结束前必须做到：
  1. docs/任务拆解.md 中"质量门禁 / CI 必过项"在本地全部通过；
  2. 在 web/server（基础框架） 的 README.md 写清设计说明、已知限制、与需求编号的对照，以及进度记录（已完成、未完成、下一步）；
  3. 提交到本任务分支并创建 PR（仓库没有配置远程时只在本地提交）；
  4. 按提示词末尾的“会话收尾”更新 PROGRESS.md、创建 PR 并回复总结。

【会话收尾】
1. x86 与鲲鹏两边都运行 `tools/ci_local.sh`，结果均须为 0 FAIL；把两边汇总贴进 PR 描述。
2. 在同一个 PR 中更新 docs/PROGRESS.md 的状态行，并在“交接记录”顶部写明完成内容、未完成事项、接口变更申请和下一步。
3. 创建目标为 main 的 PR；不得自行合并。等待评审与用户合并后，再开下一个会话。
4. 回复用户 PR 链接、完成与验证摘要，以及下一个任务 ID 和提示词位置。
```

**续接提示词（第 2 个会话）：**

```text
【会话开场】
1. 拉取最新 main：`git fetch origin main`，确认新分支基于 `origin/main`。
2. 阅读 docs/PROGRESS.md 的状态表和最新交接记录；上一个任务或分片的 PR 未合入 main 时，停止并告诉用户。
3. 阅读 docs/HANDOFF.md、docs/interfaces/、与当前任务相关的需求和实现方案章节。
4. 从最新 main 创建分支 `feature/T60-part2`；本任务的下一分片从 PROGRESS.md 的“下一步”继续。

继续探针项目任务 T60（后端框架与安全）的第 2 部分：口令策略、登录失败锁定、会话超时、双因子（TOTP）、IP 白名单
代码仓库：https://github.com/dayao307/probe。

本会话只做第 2 部分。先从 docs/PROGRESS.md 最新交接记录的“下一步”继续，并阅读 docs/AI开发提示词.md 中 T60 一节、web/server（基础框架） 的 README 进度和相关公共接口。

【会话收尾】
1. x86 与鲲鹏两边都运行 `tools/ci_local.sh`，结果均须为 0 FAIL；把两边汇总贴进 PR 描述。
2. 在同一个 PR 中更新 docs/PROGRESS.md 的状态行，并在“交接记录”顶部写明完成内容、未完成事项、接口变更申请和下一步。
3. 创建目标为 main 的 PR；不得自行合并。等待评审与用户合并后，再开下一个会话。
4. 回复用户 PR 链接、完成与验证摘要，以及下一个任务 ID 和提示词位置。
```

## T61 查询服务（暂缓，等待用户恢复）

| 串行序号 | 前一任务 | 当前任务 | 后一任务 | 依赖 | 会话数 | 分支 |
|---|---|---|---|---|---|---|
| 暂缓（等待用户恢复） | — | T61 | — | T12、T60 | 2 | `feature/T61-part1` |

**提示词（第 1 个会话）：**

```text
【会话开场】
1. 拉取最新 main：`git fetch origin main`，确认新分支基于 `origin/main`。
2. 阅读 docs/PROGRESS.md 的状态表和最新交接记录；上一个任务或分片的 PR 未合入 main 时，停止并告诉用户。
3. 阅读 docs/HANDOFF.md、docs/interfaces/、与当前任务相关的需求和实现方案章节。
4. 从最新 main 创建分支 `feature/T61-part1`；本任务的下一分片从 PROGRESS.md 的“下一步”继续。

你负责探针项目的任务 T61：查询服务。

【项目背景】
你在参与"网络安全探针设备"的开发。这是商用闭源产品，旁路接入 100G 链路，完成收包、会话管理、协议解析、威胁检测、报文存储和可视化。
- 硬件：鲲鹏 920（ARM，2×48 核，2 个 NUMA，256GB 内存，openEuler 24.03，hns3 100G 网卡）和 x86 服务器，两种架构都要支持。
- 软件版本：DPDK 24.11 LTS（鲲鹏实装 24.11.3）；nDPI 6.0（LGPLv3，只允许动态链接）。
- 架构：数据面是自研 DPDK 程序（C11），每个 NUMA 运行一个独立实例；处理流程拆成统一接口的阶段，同一套代码支持 RTC（默认）和 pipeline 两类调度模式；控制面和 Web 后端用 Go，前端用 Vue3；离线处理（probe-offline）部署在 x86 上。
- 开发方式：按 docs/PROGRESS.md 的顺序逐个串行开发，每个会话完成一个任务或任务分片，通过 docs/HANDOFF.md 和 docs/PROGRESS.md 衔接。Web 暂缓，等待用户恢复；阶段 1 的四个 PR 合入 main 并冻结 T11/T12 后，才启动数据面序列。

【仓库与分支】
代码仓库：https://github.com/dayao307/probe
分支：feature/T61-part1。

必读文档：
- docs/需求文档.md：4.6 日志检索
- docs/实现方案.md：5.1 架构；5.2 ClickHouse 表设计
- docs/任务拆解.md：T61 任务卡片、"质量门禁"一章
- 公共接口（只读）：dp/include/*.h、schema/fields.yaml

【任务范围】
检索 DSL 解析 → 参数化 ClickHouse SQL（强制时间范围与 LIMIT）、字段补全接口、直方图与字段 Top、导出（后台任务）

【依赖】
T12、T60。依赖的模块未合入时，按公共接口写桩或 mock。

【交付物】
查询模块

【验收标准】
DSL 语法单测；SQL 注入测试用例全部拦截；1 亿条数据下单条件检索 ≤ 5 s

【状态提醒】
Web 当前暂缓；仅在用户明确恢复后启动。

【补充说明】
严禁字符串拼接 SQL；字段名只允许来自 schema/fields.yaml 白名单。

【分会话安排】
本任务计划分 2 个会话完成：
1. 检索 DSL（字段、比较、AND/OR/NOT、IN、通配、CIDR）解析 → 参数化 ClickHouse SQL（强制时间范围与 LIMIT）
2. 字段补全接口、直方图与字段 Top、导出（后台任务，CSV/JSON）
每个会话只完成一个可独立合并的部分，使用 feature/<TID>-partN 分支；本会话完成第 1 部分后更新 PROGRESS.md 的下一步，PR 合入后再开下一会话。

【Go 约束】
- Go 1.22；golangci-lint 无新增问题；go test 覆盖率 ≥ 70%。
- 数据结构使用 T12 生成的代码（*/gen/），不手写重复定义；SQL 一律参数化，禁止字符串拼接。
- 日志用 log/slog 结构化输出；所有外部调用设置超时，错误带上下文返回。
- PostgreSQL/ClickHouse/Redis/Kafka 的集成测试用 docker 启动；单测通过接口 mock 隔离外部依赖。
- REST 接口严格按 schema/ 中的 OpenAPI 实现；所有接口经过 T60 提供的鉴权、权限和审计中间件（T60 未合入时用桩）。

【通用规则】
- 先读必读文档和公共接口，再动手。直接执行，不需要等我确认计划；文档没写清的地方按最合理的方式实现，并记录到 README 的"设计决策"一节。
- 每次只做当前任务或分片，不并行开发其他任务。只修改本任务负责的目录。不得修改 dp/include/、schema/ 下的公共接口；接口不够用时，在 docs/interface-change/T61-短说明.md 写变更申请（原因、建议改法、影响的模块），代码里先用本模块内的适配层过渡。
- 依赖的模块还没合入时，按公共接口写桩或 mock，不要去实现别的任务的模块。
- 不得拷贝或链接 GPL 代码（Suricata、Wireshark/tshark、Linux 内核等），只能参考公开协议规范或 RFC 自行实现。新增第三方依赖要在 README 列出名称、版本和许可证，只允许 BSD/MIT/Apache/ISC，LGPL 必须动态链接。
- 代码注释、README、提交信息使用中文。
- 结束前必须做到：
  1. docs/任务拆解.md 中"质量门禁 / CI 必过项"在本地全部通过；
  2. 在 web/server/query 的 README.md 写清设计说明、已知限制、与需求编号的对照，以及进度记录（已完成、未完成、下一步）；
  3. 提交到本任务分支并创建 PR（仓库没有配置远程时只在本地提交）；
  4. 按提示词末尾的“会话收尾”更新 PROGRESS.md、创建 PR 并回复总结。

【会话收尾】
1. x86 与鲲鹏两边都运行 `tools/ci_local.sh`，结果均须为 0 FAIL；把两边汇总贴进 PR 描述。
2. 在同一个 PR 中更新 docs/PROGRESS.md 的状态行，并在“交接记录”顶部写明完成内容、未完成事项、接口变更申请和下一步。
3. 创建目标为 main 的 PR；不得自行合并。等待评审与用户合并后，再开下一个会话。
4. 回复用户 PR 链接、完成与验证摘要，以及下一个任务 ID 和提示词位置。
```

**续接提示词（第 2 个会话）：**

```text
【会话开场】
1. 拉取最新 main：`git fetch origin main`，确认新分支基于 `origin/main`。
2. 阅读 docs/PROGRESS.md 的状态表和最新交接记录；上一个任务或分片的 PR 未合入 main 时，停止并告诉用户。
3. 阅读 docs/HANDOFF.md、docs/interfaces/、与当前任务相关的需求和实现方案章节。
4. 从最新 main 创建分支 `feature/T61-part2`；本任务的下一分片从 PROGRESS.md 的“下一步”继续。

继续探针项目任务 T61（查询服务）的第 2 部分：字段补全接口、直方图与字段 Top、导出（后台任务，CSV/JSON）
代码仓库：https://github.com/dayao307/probe。

本会话只做第 2 部分。先从 docs/PROGRESS.md 最新交接记录的“下一步”继续，并阅读 docs/AI开发提示词.md 中 T61 一节、web/server/query 的 README 进度和相关公共接口。

【会话收尾】
1. x86 与鲲鹏两边都运行 `tools/ci_local.sh`，结果均须为 0 FAIL；把两边汇总贴进 PR 描述。
2. 在同一个 PR 中更新 docs/PROGRESS.md 的状态行，并在“交接记录”顶部写明完成内容、未完成事项、接口变更申请和下一步。
3. 创建目标为 main 的 PR；不得自行合并。等待评审与用户合并后，再开下一个会话。
4. 回复用户 PR 链接、完成与验证摘要，以及下一个任务 ID 和提示词位置。
```

## T62 告警与实时服务（暂缓，等待用户恢复）

| 串行序号 | 前一任务 | 当前任务 | 后一任务 | 依赖 | 会话数 | 分支 |
|---|---|---|---|---|---|---|
| 暂缓（等待用户恢复） | — | T62 | — | T60、T50 接口 | 1~2 | `feature/T62-part1` |

**提示词（第 1 个会话）：**

```text
【会话开场】
1. 拉取最新 main：`git fetch origin main`，确认新分支基于 `origin/main`。
2. 阅读 docs/PROGRESS.md 的状态表和最新交接记录；上一个任务或分片的 PR 未合入 main 时，停止并告诉用户。
3. 阅读 docs/HANDOFF.md、docs/interfaces/、与当前任务相关的需求和实现方案章节。
4. 从最新 main 创建分支 `feature/T62-part1`；本任务的下一分片从 PROGRESS.md 的“下一步”继续。

你负责探针项目的任务 T62：告警与实时服务。

【项目背景】
你在参与"网络安全探针设备"的开发。这是商用闭源产品，旁路接入 100G 链路，完成收包、会话管理、协议解析、威胁检测、报文存储和可视化。
- 硬件：鲲鹏 920（ARM，2×48 核，2 个 NUMA，256GB 内存，openEuler 24.03，hns3 100G 网卡）和 x86 服务器，两种架构都要支持。
- 软件版本：DPDK 24.11 LTS（鲲鹏实装 24.11.3）；nDPI 6.0（LGPLv3，只允许动态链接）。
- 架构：数据面是自研 DPDK 程序（C11），每个 NUMA 运行一个独立实例；处理流程拆成统一接口的阶段，同一套代码支持 RTC（默认）和 pipeline 两类调度模式；控制面和 Web 后端用 Go，前端用 Vue3；离线处理（probe-offline）部署在 x86 上。
- 开发方式：按 docs/PROGRESS.md 的顺序逐个串行开发，每个会话完成一个任务或任务分片，通过 docs/HANDOFF.md 和 docs/PROGRESS.md 衔接。Web 暂缓，等待用户恢复；阶段 1 的四个 PR 合入 main 并冻结 T11/T12 后，才启动数据面序列。

【仓库与分支】
代码仓库：https://github.com/dayao307/probe
分支：feature/T62-part1。

必读文档：
- docs/需求文档.md：4.5 威胁告警
- docs/实现方案.md：5.1 架构；4.5 结果展示
- docs/任务拆解.md：T62 任务卡片、"质量门禁"一章
- 公共接口（只读）：dp/include/*.h、schema/fields.yaml

【任务范围】
告警聚合查询、处置流转、白名单/抑制一键下发、WebSocket 实时推送、通知（邮件/短信/企业微信/钉钉/飞书 Webhook）

【依赖】
T60、T50 接口。依赖的模块未合入时，按公共接口写桩或 mock。

【交付物】
告警与实时模块

【验收标准】
处置状态流转单测；通知按级别与频率限流

【状态提醒】
Web 当前暂缓；仅在用户明确恢复后启动。

【分会话安排】
本任务计划分 2 个会话完成：
1. 告警聚合查询、处置流转（状态机）、白名单/抑制一键下发（调用 probe-ctl）
2. WebSocket 实时推送、通知（邮件/短信/企业微信/钉钉/飞书 Webhook，按级别与频率限流）
每个会话只完成一个可独立合并的部分，使用 feature/<TID>-partN 分支；本会话完成第 1 部分后更新 PROGRESS.md 的下一步，PR 合入后再开下一会话。

【Go 约束】
- Go 1.22；golangci-lint 无新增问题；go test 覆盖率 ≥ 70%。
- 数据结构使用 T12 生成的代码（*/gen/），不手写重复定义；SQL 一律参数化，禁止字符串拼接。
- 日志用 log/slog 结构化输出；所有外部调用设置超时，错误带上下文返回。
- PostgreSQL/ClickHouse/Redis/Kafka 的集成测试用 docker 启动；单测通过接口 mock 隔离外部依赖。
- REST 接口严格按 schema/ 中的 OpenAPI 实现；所有接口经过 T60 提供的鉴权、权限和审计中间件（T60 未合入时用桩）。

【通用规则】
- 先读必读文档和公共接口，再动手。直接执行，不需要等我确认计划；文档没写清的地方按最合理的方式实现，并记录到 README 的"设计决策"一节。
- 每次只做当前任务或分片，不并行开发其他任务。只修改本任务负责的目录。不得修改 dp/include/、schema/ 下的公共接口；接口不够用时，在 docs/interface-change/T62-短说明.md 写变更申请（原因、建议改法、影响的模块），代码里先用本模块内的适配层过渡。
- 依赖的模块还没合入时，按公共接口写桩或 mock，不要去实现别的任务的模块。
- 不得拷贝或链接 GPL 代码（Suricata、Wireshark/tshark、Linux 内核等），只能参考公开协议规范或 RFC 自行实现。新增第三方依赖要在 README 列出名称、版本和许可证，只允许 BSD/MIT/Apache/ISC，LGPL 必须动态链接。
- 代码注释、README、提交信息使用中文。
- 结束前必须做到：
  1. docs/任务拆解.md 中"质量门禁 / CI 必过项"在本地全部通过；
  2. 在 web/server/alert、web/server/realtime 的 README.md 写清设计说明、已知限制、与需求编号的对照，以及进度记录（已完成、未完成、下一步）；
  3. 提交到本任务分支并创建 PR（仓库没有配置远程时只在本地提交）；
  4. 按提示词末尾的“会话收尾”更新 PROGRESS.md、创建 PR 并回复总结。

【会话收尾】
1. x86 与鲲鹏两边都运行 `tools/ci_local.sh`，结果均须为 0 FAIL；把两边汇总贴进 PR 描述。
2. 在同一个 PR 中更新 docs/PROGRESS.md 的状态行，并在“交接记录”顶部写明完成内容、未完成事项、接口变更申请和下一步。
3. 创建目标为 main 的 PR；不得自行合并。等待评审与用户合并后，再开下一个会话。
4. 回复用户 PR 链接、完成与验证摘要，以及下一个任务 ID 和提示词位置。
```

**续接提示词（第 2 个会话）：**

```text
【会话开场】
1. 拉取最新 main：`git fetch origin main`，确认新分支基于 `origin/main`。
2. 阅读 docs/PROGRESS.md 的状态表和最新交接记录；上一个任务或分片的 PR 未合入 main 时，停止并告诉用户。
3. 阅读 docs/HANDOFF.md、docs/interfaces/、与当前任务相关的需求和实现方案章节。
4. 从最新 main 创建分支 `feature/T62-part2`；本任务的下一分片从 PROGRESS.md 的“下一步”继续。

继续探针项目任务 T62（告警与实时服务）的第 2 部分：WebSocket 实时推送、通知（邮件/短信/企业微信/钉钉/飞书 Webhook，按级别与频率限流）
代码仓库：https://github.com/dayao307/probe。

本会话只做第 2 部分。先从 docs/PROGRESS.md 最新交接记录的“下一步”继续，并阅读 docs/AI开发提示词.md 中 T62 一节、web/server/alert、web/server/realtime 的 README 进度和相关公共接口。

【会话收尾】
1. x86 与鲲鹏两边都运行 `tools/ci_local.sh`，结果均须为 0 FAIL；把两边汇总贴进 PR 描述。
2. 在同一个 PR 中更新 docs/PROGRESS.md 的状态行，并在“交接记录”顶部写明完成内容、未完成事项、接口变更申请和下一步。
3. 创建目标为 main 的 PR；不得自行合并。等待评审与用户合并后，再开下一个会话。
4. 回复用户 PR 链接、完成与验证摘要，以及下一个任务 ID 和提示词位置。
```

## T63 配置、PCAP 与报表服务（暂缓，等待用户恢复）

| 串行序号 | 前一任务 | 当前任务 | 后一任务 | 依赖 | 会话数 | 分支 |
|---|---|---|---|---|---|---|
| 暂缓（等待用户恢复） | — | T63 | — | T60、T50、T26 | 2 | `feature/T63-part1` |

**提示词（第 1 个会话）：**

```text
【会话开场】
1. 拉取最新 main：`git fetch origin main`，确认新分支基于 `origin/main`。
2. 阅读 docs/PROGRESS.md 的状态表和最新交接记录；上一个任务或分片的 PR 未合入 main 时，停止并告诉用户。
3. 阅读 docs/HANDOFF.md、docs/interfaces/、与当前任务相关的需求和实现方案章节。
4. 从最新 main 创建分支 `feature/T63-part1`；本任务的下一分片从 PROGRESS.md 的“下一步”继续。

你负责探针项目的任务 T63：配置、PCAP 与报表服务。

【项目背景】
你在参与"网络安全探针设备"的开发。这是商用闭源产品，旁路接入 100G 链路，完成收包、会话管理、协议解析、威胁检测、报文存储和可视化。
- 硬件：鲲鹏 920（ARM，2×48 核，2 个 NUMA，256GB 内存，openEuler 24.03，hns3 100G 网卡）和 x86 服务器，两种架构都要支持。
- 软件版本：DPDK 24.11 LTS（鲲鹏实装 24.11.3）；nDPI 6.0（LGPLv3，只允许动态链接）。
- 架构：数据面是自研 DPDK 程序（C11），每个 NUMA 运行一个独立实例；处理流程拆成统一接口的阶段，同一套代码支持 RTC（默认）和 pipeline 两类调度模式；控制面和 Web 后端用 Go，前端用 Vue3；离线处理（probe-offline）部署在 x86 上。
- 开发方式：按 docs/PROGRESS.md 的顺序逐个串行开发，每个会话完成一个任务或任务分片，通过 docs/HANDOFF.md 和 docs/PROGRESS.md 衔接。Web 暂缓，等待用户恢复；阶段 1 的四个 PR 合入 main 并冻结 T11/T12 后，才启动数据面序列。

【仓库与分支】
代码仓库：https://github.com/dayao307/probe
分支：feature/T63-part1。

必读文档：
- docs/需求文档.md：4.7 全流量回溯；4.9 报表中心；4.10 设备状态与系统管理
- docs/实现方案.md：5.1 架构；4.5 结果展示（回溯任务）
- docs/任务拆解.md：T63 任务卡片、"质量门禁"一章
- 公共接口（只读）：dp/include/*.h、schema/fields.yaml

【任务范围】
策略配置 API（调用 probe-ctl）、PCAP 检索与 tshark 解码（进程隔离）、回溯任务 API、报表模板渲染与 Chromium PDF、定时任务

【依赖】
T60、T50、T26。依赖的模块未合入时，按公共接口写桩或 mock。

【交付物】
对应模块

【验收标准】
PCAP 检索结果与原始报文一致；报表 PDF 生成成功

【状态提醒】
Web 当前暂缓；仅在用户明确恢复后启动。

【补充说明】
tshark 是 GPL 程序，只能作为独立进程调用。

【分会话安排】
本任务计划分 2 个会话完成：
1. 策略配置 API（调用 probe-ctl）、PCAP 检索与下载、tshark 解码（独立进程、超时与资源限制）
2. 回溯任务 API（对接 probe-offline）、报表模板渲染与 Chromium Headless 生成 PDF、定时任务
每个会话只完成一个可独立合并的部分，使用 feature/<TID>-partN 分支；本会话完成第 1 部分后更新 PROGRESS.md 的下一步，PR 合入后再开下一会话。

【Go 约束】
- Go 1.22；golangci-lint 无新增问题；go test 覆盖率 ≥ 70%。
- 数据结构使用 T12 生成的代码（*/gen/），不手写重复定义；SQL 一律参数化，禁止字符串拼接。
- 日志用 log/slog 结构化输出；所有外部调用设置超时，错误带上下文返回。
- PostgreSQL/ClickHouse/Redis/Kafka 的集成测试用 docker 启动；单测通过接口 mock 隔离外部依赖。
- REST 接口严格按 schema/ 中的 OpenAPI 实现；所有接口经过 T60 提供的鉴权、权限和审计中间件（T60 未合入时用桩）。

【通用规则】
- 先读必读文档和公共接口，再动手。直接执行，不需要等我确认计划；文档没写清的地方按最合理的方式实现，并记录到 README 的"设计决策"一节。
- 每次只做当前任务或分片，不并行开发其他任务。只修改本任务负责的目录。不得修改 dp/include/、schema/ 下的公共接口；接口不够用时，在 docs/interface-change/T63-短说明.md 写变更申请（原因、建议改法、影响的模块），代码里先用本模块内的适配层过渡。
- 依赖的模块还没合入时，按公共接口写桩或 mock，不要去实现别的任务的模块。
- 不得拷贝或链接 GPL 代码（Suricata、Wireshark/tshark、Linux 内核等），只能参考公开协议规范或 RFC 自行实现。新增第三方依赖要在 README 列出名称、版本和许可证，只允许 BSD/MIT/Apache/ISC，LGPL 必须动态链接。
- 代码注释、README、提交信息使用中文。
- 结束前必须做到：
  1. docs/任务拆解.md 中"质量门禁 / CI 必过项"在本地全部通过；
  2. 在 web/server/config、pcap、report 的 README.md 写清设计说明、已知限制、与需求编号的对照，以及进度记录（已完成、未完成、下一步）；
  3. 提交到本任务分支并创建 PR（仓库没有配置远程时只在本地提交）；
  4. 按提示词末尾的“会话收尾”更新 PROGRESS.md、创建 PR 并回复总结。

【会话收尾】
1. x86 与鲲鹏两边都运行 `tools/ci_local.sh`，结果均须为 0 FAIL；把两边汇总贴进 PR 描述。
2. 在同一个 PR 中更新 docs/PROGRESS.md 的状态行，并在“交接记录”顶部写明完成内容、未完成事项、接口变更申请和下一步。
3. 创建目标为 main 的 PR；不得自行合并。等待评审与用户合并后，再开下一个会话。
4. 回复用户 PR 链接、完成与验证摘要，以及下一个任务 ID 和提示词位置。
```

**续接提示词（第 2 个会话）：**

```text
【会话开场】
1. 拉取最新 main：`git fetch origin main`，确认新分支基于 `origin/main`。
2. 阅读 docs/PROGRESS.md 的状态表和最新交接记录；上一个任务或分片的 PR 未合入 main 时，停止并告诉用户。
3. 阅读 docs/HANDOFF.md、docs/interfaces/、与当前任务相关的需求和实现方案章节。
4. 从最新 main 创建分支 `feature/T63-part2`；本任务的下一分片从 PROGRESS.md 的“下一步”继续。

继续探针项目任务 T63（配置、PCAP 与报表服务）的第 2 部分：回溯任务 API（对接 probe-offline）、报表模板渲染与 Chromium Headless 生成 PDF、定时任务
代码仓库：https://github.com/dayao307/probe。

本会话只做第 2 部分。先从 docs/PROGRESS.md 最新交接记录的“下一步”继续，并阅读 docs/AI开发提示词.md 中 T63 一节、web/server/config、pcap、report 的 README 进度和相关公共接口。

【会话收尾】
1. x86 与鲲鹏两边都运行 `tools/ci_local.sh`，结果均须为 0 FAIL；把两边汇总贴进 PR 描述。
2. 在同一个 PR 中更新 docs/PROGRESS.md 的状态行，并在“交接记录”顶部写明完成内容、未完成事项、接口变更申请和下一步。
3. 创建目标为 main 的 PR；不得自行合并。等待评审与用户合并后，再开下一个会话。
4. 回复用户 PR 链接、完成与验证摘要，以及下一个任务 ID 和提示词位置。
```

## T64 前端框架（暂缓，等待用户恢复）

| 串行序号 | 前一任务 | 当前任务 | 后一任务 | 依赖 | 会话数 | 分支 |
|---|---|---|---|---|---|---|
| 暂缓（等待用户恢复） | — | T64 | — | T12 | 2 | `feature/T64-part1` |

**提示词（第 1 个会话）：**

```text
【会话开场】
1. 拉取最新 main：`git fetch origin main`，确认新分支基于 `origin/main`。
2. 阅读 docs/PROGRESS.md 的状态表和最新交接记录；上一个任务或分片的 PR 未合入 main 时，停止并告诉用户。
3. 阅读 docs/HANDOFF.md、docs/interfaces/、与当前任务相关的需求和实现方案章节。
4. 从最新 main 创建分支 `feature/T64-part1`；本任务的下一分片从 PROGRESS.md 的“下一步”继续。

你负责探针项目的任务 T64：前端框架。

【项目背景】
你在参与"网络安全探针设备"的开发。这是商用闭源产品，旁路接入 100G 链路，完成收包、会话管理、协议解析、威胁检测、报文存储和可视化。
- 硬件：鲲鹏 920（ARM，2×48 核，2 个 NUMA，256GB 内存，openEuler 24.03，hns3 100G 网卡）和 x86 服务器，两种架构都要支持。
- 软件版本：DPDK 24.11 LTS（鲲鹏实装 24.11.3）；nDPI 6.0（LGPLv3，只允许动态链接）。
- 架构：数据面是自研 DPDK 程序（C11），每个 NUMA 运行一个独立实例；处理流程拆成统一接口的阶段，同一套代码支持 RTC（默认）和 pipeline 两类调度模式；控制面和 Web 后端用 Go，前端用 Vue3；离线处理（probe-offline）部署在 x86 上。
- 开发方式：按 docs/PROGRESS.md 的顺序逐个串行开发，每个会话完成一个任务或任务分片，通过 docs/HANDOFF.md 和 docs/PROGRESS.md 衔接。Web 暂缓，等待用户恢复；阶段 1 的四个 PR 合入 main 并冻结 T11/T12 后，才启动数据面序列。

【仓库与分支】
代码仓库：https://github.com/dayao307/probe
分支：feature/T64-part1。

必读文档：
- docs/需求文档.md：4.1 总体要求；4.2 菜单结构；4.11 可视化性能与体验要求
- docs/实现方案.md：5.1 架构；5.3 页面与需求对应
- docs/任务拆解.md：T64 任务卡片、"质量门禁"一章
- 公共接口（只读）：dp/include/*.h、schema/fields.yaml

【任务范围】
Vue3 + TS 工程、布局与菜单、深色/浅色主题、中英文、全局时间与筛选（联动）、图表组件封装（ECharts）、表格组件（排序/分页/列自定义/导出/虚拟滚动）、OpenAPI 生成的请求层

【依赖】
T12。依赖的模块未合入时，按公共接口写桩或 mock。

【交付物】
`web/ui` 基础

【验收标准】
组件单测；Lighthouse 首屏 ≤ 3 s（局域网）

【状态提醒】
Web 当前暂缓；仅在用户明确恢复后启动。

【分会话安排】
本任务计划分 2 个会话完成：
1. Vue3 + TS 工程、路由与菜单（按需求文档 4.2）、布局、深色/浅色主题、中英文、OpenAPI 生成的请求层与 mock
2. 全局时间与筛选（联动）、ECharts 图表组件封装、表格组件（排序/分页/列自定义/导出/虚拟滚动）
每个会话只完成一个可独立合并的部分，使用 feature/<TID>-partN 分支；本会话完成第 1 部分后更新 PROGRESS.md 的下一步，PR 合入后再开下一会话。

【前端约束】
- Vue 3 + TypeScript（strict）+ Vite + Element Plus + ECharts 5，关系图用 AntV G6，代码编辑器用 Monaco。
- 复用 T64 提供的布局、主题、全局时间与筛选、图表组件和表格组件，不重复造组件（T64 本身除外）。
- 请求层使用 OpenAPI 生成的代码；后端接口未就绪时用 MSW mock，mock 数据放在 src/mocks/，字段与 schema/fields.yaml 一致。
- 界面文字全部走 i18n（中文、英文）；深色和浅色主题都要正常显示；表格超过 1 万行使用虚拟滚动。
- Vitest 组件测试、ESLint、pnpm build 全部通过。
- README 中列出与需求文档 UI-* 编号的逐条对照表，并附每个页面深色、浅色两张截图。

【通用规则】
- 先读必读文档和公共接口，再动手。直接执行，不需要等我确认计划；文档没写清的地方按最合理的方式实现，并记录到 README 的"设计决策"一节。
- 每次只做当前任务或分片，不并行开发其他任务。只修改本任务负责的目录。不得修改 dp/include/、schema/ 下的公共接口；接口不够用时，在 docs/interface-change/T64-短说明.md 写变更申请（原因、建议改法、影响的模块），代码里先用本模块内的适配层过渡。
- 依赖的模块还没合入时，按公共接口写桩或 mock，不要去实现别的任务的模块。
- 不得拷贝或链接 GPL 代码（Suricata、Wireshark/tshark、Linux 内核等），只能参考公开协议规范或 RFC 自行实现。新增第三方依赖要在 README 列出名称、版本和许可证，只允许 BSD/MIT/Apache/ISC，LGPL 必须动态链接。
- 代码注释、README、提交信息使用中文。
- 结束前必须做到：
  1. docs/任务拆解.md 中"质量门禁 / CI 必过项"在本地全部通过；
  2. 在 web/ui（基础框架） 的 README.md 写清设计说明、已知限制、与需求编号的对照，以及进度记录（已完成、未完成、下一步）；
  3. 提交到本任务分支并创建 PR（仓库没有配置远程时只在本地提交）；
  4. 按提示词末尾的“会话收尾”更新 PROGRESS.md、创建 PR 并回复总结。

【会话收尾】
1. x86 与鲲鹏两边都运行 `tools/ci_local.sh`，结果均须为 0 FAIL；把两边汇总贴进 PR 描述。
2. 在同一个 PR 中更新 docs/PROGRESS.md 的状态行，并在“交接记录”顶部写明完成内容、未完成事项、接口变更申请和下一步。
3. 创建目标为 main 的 PR；不得自行合并。等待评审与用户合并后，再开下一个会话。
4. 回复用户 PR 链接、完成与验证摘要，以及下一个任务 ID 和提示词位置。
```

**续接提示词（第 2 个会话）：**

```text
【会话开场】
1. 拉取最新 main：`git fetch origin main`，确认新分支基于 `origin/main`。
2. 阅读 docs/PROGRESS.md 的状态表和最新交接记录；上一个任务或分片的 PR 未合入 main 时，停止并告诉用户。
3. 阅读 docs/HANDOFF.md、docs/interfaces/、与当前任务相关的需求和实现方案章节。
4. 从最新 main 创建分支 `feature/T64-part2`；本任务的下一分片从 PROGRESS.md 的“下一步”继续。

继续探针项目任务 T64（前端框架）的第 2 部分：全局时间与筛选（联动）、ECharts 图表组件封装、表格组件（排序/分页/列自定义/导出/虚拟滚动）
代码仓库：https://github.com/dayao307/probe。

本会话只做第 2 部分。先从 docs/PROGRESS.md 最新交接记录的“下一步”继续，并阅读 docs/AI开发提示词.md 中 T64 一节、web/ui（基础框架） 的 README 进度和相关公共接口。

【会话收尾】
1. x86 与鲲鹏两边都运行 `tools/ci_local.sh`，结果均须为 0 FAIL；把两边汇总贴进 PR 描述。
2. 在同一个 PR 中更新 docs/PROGRESS.md 的状态行，并在“交接记录”顶部写明完成内容、未完成事项、接口变更申请和下一步。
3. 创建目标为 main 的 PR；不得自行合并。等待评审与用户合并后，再开下一个会话。
4. 回复用户 PR 链接、完成与验证摘要，以及下一个任务 ID 和提示词位置。
```

## T65 总览与大屏（暂缓，等待用户恢复）

| 串行序号 | 前一任务 | 当前任务 | 后一任务 | 依赖 | 会话数 | 分支 |
|---|---|---|---|---|---|---|
| 暂缓（等待用户恢复） | — | T65 | — | T64、T61/T62 接口 | 1~2 | `feature/T65-part1` |

**提示词（第 1 个会话）：**

```text
【会话开场】
1. 拉取最新 main：`git fetch origin main`，确认新分支基于 `origin/main`。
2. 阅读 docs/PROGRESS.md 的状态表和最新交接记录；上一个任务或分片的 PR 未合入 main 时，停止并告诉用户。
3. 阅读 docs/HANDOFF.md、docs/interfaces/、与当前任务相关的需求和实现方案章节。
4. 从最新 main 创建分支 `feature/T65-part1`；本任务的下一分片从 PROGRESS.md 的“下一步”继续。

你负责探针项目的任务 T65：总览与大屏。

【项目背景】
你在参与"网络安全探针设备"的开发。这是商用闭源产品，旁路接入 100G 链路，完成收包、会话管理、协议解析、威胁检测、报文存储和可视化。
- 硬件：鲲鹏 920（ARM，2×48 核，2 个 NUMA，256GB 内存，openEuler 24.03，hns3 100G 网卡）和 x86 服务器，两种架构都要支持。
- 软件版本：DPDK 24.11 LTS（鲲鹏实装 24.11.3）；nDPI 6.0（LGPLv3，只允许动态链接）。
- 架构：数据面是自研 DPDK 程序（C11），每个 NUMA 运行一个独立实例；处理流程拆成统一接口的阶段，同一套代码支持 RTC（默认）和 pipeline 两类调度模式；控制面和 Web 后端用 Go，前端用 Vue3；离线处理（probe-offline）部署在 x86 上。
- 开发方式：按 docs/PROGRESS.md 的顺序逐个串行开发，每个会话完成一个任务或任务分片，通过 docs/HANDOFF.md 和 docs/PROGRESS.md 衔接。Web 暂缓，等待用户恢复；阶段 1 的四个 PR 合入 main 并冻结 T11/T12 后，才启动数据面序列。

【仓库与分支】
代码仓库：https://github.com/dayao307/probe
分支：feature/T65-part1。

必读文档：
- docs/需求文档.md：4.3 安全态势总览
- docs/实现方案.md：5.3 页面与需求对应
- docs/任务拆解.md：T65 任务卡片、"质量门禁"一章
- 公共接口（只读）：dp/include/*.h、schema/fields.yaml

【任务范围】
指标卡、流量与告警趋势、分布图、TopN、地图飞线、最新告警滚动；大屏拖拽布局、轮播、只读分享

【依赖】
T64、T61/T62 接口。依赖的模块未合入时，按公共接口写桩或 mock。

【交付物】
页面

【验收标准】
对照需求 UI-OV-01~08 逐项验收

【状态提醒】
Web 当前暂缓；仅在用户明确恢复后启动。

【分会话安排】
本任务计划分 2 个会话完成：
1. 态势总览：指标卡、流量与告警趋势、分布图、TopN、地图飞线、最新告警滚动
2. 大屏：拖拽布局、轮播、只读分享链接
每个会话只完成一个可独立合并的部分，使用 feature/<TID>-partN 分支；本会话完成第 1 部分后更新 PROGRESS.md 的下一步，PR 合入后再开下一会话。

【前端约束】
- Vue 3 + TypeScript（strict）+ Vite + Element Plus + ECharts 5，关系图用 AntV G6，代码编辑器用 Monaco。
- 复用 T64 提供的布局、主题、全局时间与筛选、图表组件和表格组件，不重复造组件（T64 本身除外）。
- 请求层使用 OpenAPI 生成的代码；后端接口未就绪时用 MSW mock，mock 数据放在 src/mocks/，字段与 schema/fields.yaml 一致。
- 界面文字全部走 i18n（中文、英文）；深色和浅色主题都要正常显示；表格超过 1 万行使用虚拟滚动。
- Vitest 组件测试、ESLint、pnpm build 全部通过。
- README 中列出与需求文档 UI-* 编号的逐条对照表，并附每个页面深色、浅色两张截图。

【通用规则】
- 先读必读文档和公共接口，再动手。直接执行，不需要等我确认计划；文档没写清的地方按最合理的方式实现，并记录到 README 的"设计决策"一节。
- 每次只做当前任务或分片，不并行开发其他任务。只修改本任务负责的目录。不得修改 dp/include/、schema/ 下的公共接口；接口不够用时，在 docs/interface-change/T65-短说明.md 写变更申请（原因、建议改法、影响的模块），代码里先用本模块内的适配层过渡。
- 依赖的模块还没合入时，按公共接口写桩或 mock，不要去实现别的任务的模块。
- 不得拷贝或链接 GPL 代码（Suricata、Wireshark/tshark、Linux 内核等），只能参考公开协议规范或 RFC 自行实现。新增第三方依赖要在 README 列出名称、版本和许可证，只允许 BSD/MIT/Apache/ISC，LGPL 必须动态链接。
- 代码注释、README、提交信息使用中文。
- 结束前必须做到：
  1. docs/任务拆解.md 中"质量门禁 / CI 必过项"在本地全部通过；
  2. 在 web/ui/src/views/overview、bigscreen 的 README.md 写清设计说明、已知限制、与需求编号的对照，以及进度记录（已完成、未完成、下一步）；
  3. 提交到本任务分支并创建 PR（仓库没有配置远程时只在本地提交）；
  4. 按提示词末尾的“会话收尾”更新 PROGRESS.md、创建 PR 并回复总结。

【会话收尾】
1. x86 与鲲鹏两边都运行 `tools/ci_local.sh`，结果均须为 0 FAIL；把两边汇总贴进 PR 描述。
2. 在同一个 PR 中更新 docs/PROGRESS.md 的状态行，并在“交接记录”顶部写明完成内容、未完成事项、接口变更申请和下一步。
3. 创建目标为 main 的 PR；不得自行合并。等待评审与用户合并后，再开下一个会话。
4. 回复用户 PR 链接、完成与验证摘要，以及下一个任务 ID 和提示词位置。
```

**续接提示词（第 2 个会话）：**

```text
【会话开场】
1. 拉取最新 main：`git fetch origin main`，确认新分支基于 `origin/main`。
2. 阅读 docs/PROGRESS.md 的状态表和最新交接记录；上一个任务或分片的 PR 未合入 main 时，停止并告诉用户。
3. 阅读 docs/HANDOFF.md、docs/interfaces/、与当前任务相关的需求和实现方案章节。
4. 从最新 main 创建分支 `feature/T65-part2`；本任务的下一分片从 PROGRESS.md 的“下一步”继续。

继续探针项目任务 T65（总览与大屏）的第 2 部分：大屏：拖拽布局、轮播、只读分享链接
代码仓库：https://github.com/dayao307/probe。

本会话只做第 2 部分。先从 docs/PROGRESS.md 最新交接记录的“下一步”继续，并阅读 docs/AI开发提示词.md 中 T65 一节、web/ui/src/views/overview、bigscreen 的 README 进度和相关公共接口。

【会话收尾】
1. x86 与鲲鹏两边都运行 `tools/ci_local.sh`，结果均须为 0 FAIL；把两边汇总贴进 PR 描述。
2. 在同一个 PR 中更新 docs/PROGRESS.md 的状态行，并在“交接记录”顶部写明完成内容、未完成事项、接口变更申请和下一步。
3. 创建目标为 main 的 PR；不得自行合并。等待评审与用户合并后，再开下一个会话。
4. 回复用户 PR 链接、完成与验证摘要，以及下一个任务 ID 和提示词位置。
```

## T66 流量分析（暂缓，等待用户恢复）

| 串行序号 | 前一任务 | 当前任务 | 后一任务 | 依赖 | 会话数 | 分支 |
|---|---|---|---|---|---|---|
| 暂缓（等待用户恢复） | — | T66 | — | T64 | 1 | `feature/T66-ui-traffic` |

**提示词（第 1 个会话）：**

```text
【会话开场】
1. 拉取最新 main：`git fetch origin main`，确认新分支基于 `origin/main`。
2. 阅读 docs/PROGRESS.md 的状态表和最新交接记录；上一个任务或分片的 PR 未合入 main 时，停止并告诉用户。
3. 阅读 docs/HANDOFF.md、docs/interfaces/、与当前任务相关的需求和实现方案章节。
4. 从最新 main 创建分支 `feature/T66-ui-traffic`；本任务的下一分片从 PROGRESS.md 的“下一步”继续。

你负责探针项目的任务 T66：流量分析。

【项目背景】
你在参与"网络安全探针设备"的开发。这是商用闭源产品，旁路接入 100G 链路，完成收包、会话管理、协议解析、威胁检测、报文存储和可视化。
- 硬件：鲲鹏 920（ARM，2×48 核，2 个 NUMA，256GB 内存，openEuler 24.03，hns3 100G 网卡）和 x86 服务器，两种架构都要支持。
- 软件版本：DPDK 24.11 LTS（鲲鹏实装 24.11.3）；nDPI 6.0（LGPLv3，只允许动态链接）。
- 架构：数据面是自研 DPDK 程序（C11），每个 NUMA 运行一个独立实例；处理流程拆成统一接口的阶段，同一套代码支持 RTC（默认）和 pipeline 两类调度模式；控制面和 Web 后端用 Go，前端用 Vue3；离线处理（probe-offline）部署在 x86 上。
- 开发方式：按 docs/PROGRESS.md 的顺序逐个串行开发，每个会话完成一个任务或任务分片，通过 docs/HANDOFF.md 和 docs/PROGRESS.md 衔接。Web 暂缓，等待用户恢复；阶段 1 的四个 PR 合入 main 并冻结 T11/T12 后，才启动数据面序列。

【仓库与分支】
代码仓库：https://github.com/dayao307/probe
分支：feature/T66-ui-traffic。

必读文档：
- docs/需求文档.md：4.4 流量分析
- docs/实现方案.md：5.3 页面与需求对应
- docs/任务拆解.md：T66 任务卡片、"质量门禁"一章
- 公共接口（只读）：dp/include/*.h、schema/fields.yaml

【任务范围】
链路流量、协议/应用分布与桑基图、TopN、包长分布、网络性能（RTT 热力图等）

【依赖】
T64。依赖的模块未合入时，按公共接口写桩或 mock。

【交付物】
页面

【验收标准】
对照 UI-TR-01~06

【状态提醒】
Web 当前暂缓；仅在用户明确恢复后启动。

【前端约束】
- Vue 3 + TypeScript（strict）+ Vite + Element Plus + ECharts 5，关系图用 AntV G6，代码编辑器用 Monaco。
- 复用 T64 提供的布局、主题、全局时间与筛选、图表组件和表格组件，不重复造组件（T64 本身除外）。
- 请求层使用 OpenAPI 生成的代码；后端接口未就绪时用 MSW mock，mock 数据放在 src/mocks/，字段与 schema/fields.yaml 一致。
- 界面文字全部走 i18n（中文、英文）；深色和浅色主题都要正常显示；表格超过 1 万行使用虚拟滚动。
- Vitest 组件测试、ESLint、pnpm build 全部通过。
- README 中列出与需求文档 UI-* 编号的逐条对照表，并附每个页面深色、浅色两张截图。

【通用规则】
- 先读必读文档和公共接口，再动手。直接执行，不需要等我确认计划；文档没写清的地方按最合理的方式实现，并记录到 README 的"设计决策"一节。
- 每次只做当前任务或分片，不并行开发其他任务。只修改本任务负责的目录。不得修改 dp/include/、schema/ 下的公共接口；接口不够用时，在 docs/interface-change/T66-短说明.md 写变更申请（原因、建议改法、影响的模块），代码里先用本模块内的适配层过渡。
- 依赖的模块还没合入时，按公共接口写桩或 mock，不要去实现别的任务的模块。
- 不得拷贝或链接 GPL 代码（Suricata、Wireshark/tshark、Linux 内核等），只能参考公开协议规范或 RFC 自行实现。新增第三方依赖要在 README 列出名称、版本和许可证，只允许 BSD/MIT/Apache/ISC，LGPL 必须动态链接。
- 代码注释、README、提交信息使用中文。
- 结束前必须做到：
  1. docs/任务拆解.md 中"质量门禁 / CI 必过项"在本地全部通过；
  2. 在 web/ui/src/views/traffic 的 README.md 写清设计说明、已知限制、与需求编号的对照，以及进度记录（已完成、未完成、下一步）；
  3. 提交到本任务分支并创建 PR（仓库没有配置远程时只在本地提交）；
  4. 按提示词末尾的“会话收尾”更新 PROGRESS.md、创建 PR 并回复总结。

【会话收尾】
1. x86 与鲲鹏两边都运行 `tools/ci_local.sh`，结果均须为 0 FAIL；把两边汇总贴进 PR 描述。
2. 在同一个 PR 中更新 docs/PROGRESS.md 的状态行，并在“交接记录”顶部写明完成内容、未完成事项、接口变更申请和下一步。
3. 创建目标为 main 的 PR；不得自行合并。等待评审与用户合并后，再开下一个会话。
4. 回复用户 PR 链接、完成与验证摘要，以及下一个任务 ID 和提示词位置。
```

## T67 告警相关页面（暂缓，等待用户恢复）

| 串行序号 | 前一任务 | 当前任务 | 后一任务 | 依赖 | 会话数 | 分支 |
|---|---|---|---|---|---|---|
| 暂缓（等待用户恢复） | — | T67 | — | T64、T62、T63 | 2 | `feature/T67-part1` |

**提示词（第 1 个会话）：**

```text
【会话开场】
1. 拉取最新 main：`git fetch origin main`，确认新分支基于 `origin/main`。
2. 阅读 docs/PROGRESS.md 的状态表和最新交接记录；上一个任务或分片的 PR 未合入 main 时，停止并告诉用户。
3. 阅读 docs/HANDOFF.md、docs/interfaces/、与当前任务相关的需求和实现方案章节。
4. 从最新 main 创建分支 `feature/T67-part1`；本任务的下一分片从 PROGRESS.md 的“下一步”继续。

你负责探针项目的任务 T67：告警相关页面。

【项目背景】
你在参与"网络安全探针设备"的开发。这是商用闭源产品，旁路接入 100G 链路，完成收包、会话管理、协议解析、威胁检测、报文存储和可视化。
- 硬件：鲲鹏 920（ARM，2×48 核，2 个 NUMA，256GB 内存，openEuler 24.03，hns3 100G 网卡）和 x86 服务器，两种架构都要支持。
- 软件版本：DPDK 24.11 LTS（鲲鹏实装 24.11.3）；nDPI 6.0（LGPLv3，只允许动态链接）。
- 架构：数据面是自研 DPDK 程序（C11），每个 NUMA 运行一个独立实例；处理流程拆成统一接口的阶段，同一套代码支持 RTC（默认）和 pipeline 两类调度模式；控制面和 Web 后端用 Go，前端用 Vue3；离线处理（probe-offline）部署在 x86 上。
- 开发方式：按 docs/PROGRESS.md 的顺序逐个串行开发，每个会话完成一个任务或任务分片，通过 docs/HANDOFF.md 和 docs/PROGRESS.md 衔接。Web 暂缓，等待用户恢复；阶段 1 的四个 PR 合入 main 并冻结 T11/T12 后，才启动数据面序列。

【仓库与分支】
代码仓库：https://github.com/dayao307/probe
分支：feature/T67-part1。

必读文档：
- docs/需求文档.md：4.5 威胁告警
- docs/实现方案.md：5.3 页面与需求对应；4.5 结果展示
- docs/任务拆解.md：T67 任务卡片、"质量门禁"一章
- 公共接口（只读）：dp/include/*.h、schema/fields.yaml

【任务范围】
告警列表（聚合/筛选）、详情（载荷高亮、关联会话）、报文解码三栏视图、攻击者/受害者画像、ATT&CK 矩阵、攻击链

【依赖】
T64、T62、T63。依赖的模块未合入时，按公共接口写桩或 mock。

【交付物】
页面

【验收标准】
对照 UI-AL-01~11

【状态提醒】
Web 当前暂缓；仅在用户明确恢复后启动。

【分会话安排】
本任务计划分 2 个会话完成：
1. 告警列表（聚合/筛选/检测来源 detect_mode）、告警详情（载荷高亮、关联会话）、报文解码三栏视图
2. 攻击者/受害者画像、ATT&CK 矩阵、攻击链
每个会话只完成一个可独立合并的部分，使用 feature/<TID>-partN 分支；本会话完成第 1 部分后更新 PROGRESS.md 的下一步，PR 合入后再开下一会话。

【前端约束】
- Vue 3 + TypeScript（strict）+ Vite + Element Plus + ECharts 5，关系图用 AntV G6，代码编辑器用 Monaco。
- 复用 T64 提供的布局、主题、全局时间与筛选、图表组件和表格组件，不重复造组件（T64 本身除外）。
- 请求层使用 OpenAPI 生成的代码；后端接口未就绪时用 MSW mock，mock 数据放在 src/mocks/，字段与 schema/fields.yaml 一致。
- 界面文字全部走 i18n（中文、英文）；深色和浅色主题都要正常显示；表格超过 1 万行使用虚拟滚动。
- Vitest 组件测试、ESLint、pnpm build 全部通过。
- README 中列出与需求文档 UI-* 编号的逐条对照表，并附每个页面深色、浅色两张截图。

【通用规则】
- 先读必读文档和公共接口，再动手。直接执行，不需要等我确认计划；文档没写清的地方按最合理的方式实现，并记录到 README 的"设计决策"一节。
- 每次只做当前任务或分片，不并行开发其他任务。只修改本任务负责的目录。不得修改 dp/include/、schema/ 下的公共接口；接口不够用时，在 docs/interface-change/T67-短说明.md 写变更申请（原因、建议改法、影响的模块），代码里先用本模块内的适配层过渡。
- 依赖的模块还没合入时，按公共接口写桩或 mock，不要去实现别的任务的模块。
- 不得拷贝或链接 GPL 代码（Suricata、Wireshark/tshark、Linux 内核等），只能参考公开协议规范或 RFC 自行实现。新增第三方依赖要在 README 列出名称、版本和许可证，只允许 BSD/MIT/Apache/ISC，LGPL 必须动态链接。
- 代码注释、README、提交信息使用中文。
- 结束前必须做到：
  1. docs/任务拆解.md 中"质量门禁 / CI 必过项"在本地全部通过；
  2. 在 web/ui/src/views/alert 的 README.md 写清设计说明、已知限制、与需求编号的对照，以及进度记录（已完成、未完成、下一步）；
  3. 提交到本任务分支并创建 PR（仓库没有配置远程时只在本地提交）；
  4. 按提示词末尾的“会话收尾”更新 PROGRESS.md、创建 PR 并回复总结。

【会话收尾】
1. x86 与鲲鹏两边都运行 `tools/ci_local.sh`，结果均须为 0 FAIL；把两边汇总贴进 PR 描述。
2. 在同一个 PR 中更新 docs/PROGRESS.md 的状态行，并在“交接记录”顶部写明完成内容、未完成事项、接口变更申请和下一步。
3. 创建目标为 main 的 PR；不得自行合并。等待评审与用户合并后，再开下一个会话。
4. 回复用户 PR 链接、完成与验证摘要，以及下一个任务 ID 和提示词位置。
```

**续接提示词（第 2 个会话）：**

```text
【会话开场】
1. 拉取最新 main：`git fetch origin main`，确认新分支基于 `origin/main`。
2. 阅读 docs/PROGRESS.md 的状态表和最新交接记录；上一个任务或分片的 PR 未合入 main 时，停止并告诉用户。
3. 阅读 docs/HANDOFF.md、docs/interfaces/、与当前任务相关的需求和实现方案章节。
4. 从最新 main 创建分支 `feature/T67-part2`；本任务的下一分片从 PROGRESS.md 的“下一步”继续。

继续探针项目任务 T67（告警相关页面）的第 2 部分：攻击者/受害者画像、ATT&CK 矩阵、攻击链
代码仓库：https://github.com/dayao307/probe。

本会话只做第 2 部分。先从 docs/PROGRESS.md 最新交接记录的“下一步”继续，并阅读 docs/AI开发提示词.md 中 T67 一节、web/ui/src/views/alert 的 README 进度和相关公共接口。

【会话收尾】
1. x86 与鲲鹏两边都运行 `tools/ci_local.sh`，结果均须为 0 FAIL；把两边汇总贴进 PR 描述。
2. 在同一个 PR 中更新 docs/PROGRESS.md 的状态行，并在“交接记录”顶部写明完成内容、未完成事项、接口变更申请和下一步。
3. 创建目标为 main 的 PR；不得自行合并。等待评审与用户合并后，再开下一个会话。
4. 回复用户 PR 链接、完成与验证摘要，以及下一个任务 ID 和提示词位置。
```

## T68 检索与回溯（暂缓，等待用户恢复）

| 串行序号 | 前一任务 | 当前任务 | 后一任务 | 依赖 | 会话数 | 分支 |
|---|---|---|---|---|---|---|
| 暂缓（等待用户恢复） | — | T68 | — | T64、T61、T63 | 1~2 | `feature/T68-part1` |

**提示词（第 1 个会话）：**

```text
【会话开场】
1. 拉取最新 main：`git fetch origin main`，确认新分支基于 `origin/main`。
2. 阅读 docs/PROGRESS.md 的状态表和最新交接记录；上一个任务或分片的 PR 未合入 main 时，停止并告诉用户。
3. 阅读 docs/HANDOFF.md、docs/interfaces/、与当前任务相关的需求和实现方案章节。
4. 从最新 main 创建分支 `feature/T68-part1`；本任务的下一分片从 PROGRESS.md 的“下一步”继续。

你负责探针项目的任务 T68：检索与回溯。

【项目背景】
你在参与"网络安全探针设备"的开发。这是商用闭源产品，旁路接入 100G 链路，完成收包、会话管理、协议解析、威胁检测、报文存储和可视化。
- 硬件：鲲鹏 920（ARM，2×48 核，2 个 NUMA，256GB 内存，openEuler 24.03，hns3 100G 网卡）和 x86 服务器，两种架构都要支持。
- 软件版本：DPDK 24.11 LTS（鲲鹏实装 24.11.3）；nDPI 6.0（LGPLv3，只允许动态链接）。
- 架构：数据面是自研 DPDK 程序（C11），每个 NUMA 运行一个独立实例；处理流程拆成统一接口的阶段，同一套代码支持 RTC（默认）和 pipeline 两类调度模式；控制面和 Web 后端用 Go，前端用 Vue3；离线处理（probe-offline）部署在 x86 上。
- 开发方式：按 docs/PROGRESS.md 的顺序逐个串行开发，每个会话完成一个任务或任务分片，通过 docs/HANDOFF.md 和 docs/PROGRESS.md 衔接。Web 暂缓，等待用户恢复；阶段 1 的四个 PR 合入 main 并冻结 T11/T12 后，才启动数据面序列。

【仓库与分支】
代码仓库：https://github.com/dayao307/probe
分支：feature/T68-part1。

必读文档：
- docs/需求文档.md：4.6 日志检索；4.7 全流量回溯
- docs/实现方案.md：5.3 页面与需求对应；4.5 结果展示（回溯任务页面）
- docs/任务拆解.md：T68 任务卡片、"质量门禁"一章
- 公共接口（只读）：dp/include/*.h、schema/fields.yaml

【任务范围】
会话/话单检索（按记录类型分 Tab，DSL 编辑器 + 可视化构造器）、会话详情（中间话单曲线、按事务列出协议话单）、PCAP 回溯任务与在线解码

【依赖】
T64、T61、T63。依赖的模块未合入时，按公共接口写桩或 mock。

【交付物】
页面

【验收标准】
对照 UI-LOG、UI-PCAP

【状态提醒】
Web 当前暂缓；仅在用户明确恢复后启动。

【分会话安排】
本任务计划分 2 个会话完成：
1. 会话/话单检索（按记录类型分 Tab）：DSL 编辑器（补全、语法高亮）+ 可视化条件构造器、结果表格与直方图
2. 会话详情（中间话单变化曲线、按事务列出协议话单、关联告警与文件）、PCAP 回溯任务页面与在线解码
每个会话只完成一个可独立合并的部分，使用 feature/<TID>-partN 分支；本会话完成第 1 部分后更新 PROGRESS.md 的下一步，PR 合入后再开下一会话。

【前端约束】
- Vue 3 + TypeScript（strict）+ Vite + Element Plus + ECharts 5，关系图用 AntV G6，代码编辑器用 Monaco。
- 复用 T64 提供的布局、主题、全局时间与筛选、图表组件和表格组件，不重复造组件（T64 本身除外）。
- 请求层使用 OpenAPI 生成的代码；后端接口未就绪时用 MSW mock，mock 数据放在 src/mocks/，字段与 schema/fields.yaml 一致。
- 界面文字全部走 i18n（中文、英文）；深色和浅色主题都要正常显示；表格超过 1 万行使用虚拟滚动。
- Vitest 组件测试、ESLint、pnpm build 全部通过。
- README 中列出与需求文档 UI-* 编号的逐条对照表，并附每个页面深色、浅色两张截图。

【通用规则】
- 先读必读文档和公共接口，再动手。直接执行，不需要等我确认计划；文档没写清的地方按最合理的方式实现，并记录到 README 的"设计决策"一节。
- 每次只做当前任务或分片，不并行开发其他任务。只修改本任务负责的目录。不得修改 dp/include/、schema/ 下的公共接口；接口不够用时，在 docs/interface-change/T68-短说明.md 写变更申请（原因、建议改法、影响的模块），代码里先用本模块内的适配层过渡。
- 依赖的模块还没合入时，按公共接口写桩或 mock，不要去实现别的任务的模块。
- 不得拷贝或链接 GPL 代码（Suricata、Wireshark/tshark、Linux 内核等），只能参考公开协议规范或 RFC 自行实现。新增第三方依赖要在 README 列出名称、版本和许可证，只允许 BSD/MIT/Apache/ISC，LGPL 必须动态链接。
- 代码注释、README、提交信息使用中文。
- 结束前必须做到：
  1. docs/任务拆解.md 中"质量门禁 / CI 必过项"在本地全部通过；
  2. 在 web/ui/src/views/search、pcap 的 README.md 写清设计说明、已知限制、与需求编号的对照，以及进度记录（已完成、未完成、下一步）；
  3. 提交到本任务分支并创建 PR（仓库没有配置远程时只在本地提交）；
  4. 按提示词末尾的“会话收尾”更新 PROGRESS.md、创建 PR 并回复总结。

【会话收尾】
1. x86 与鲲鹏两边都运行 `tools/ci_local.sh`，结果均须为 0 FAIL；把两边汇总贴进 PR 描述。
2. 在同一个 PR 中更新 docs/PROGRESS.md 的状态行，并在“交接记录”顶部写明完成内容、未完成事项、接口变更申请和下一步。
3. 创建目标为 main 的 PR；不得自行合并。等待评审与用户合并后，再开下一个会话。
4. 回复用户 PR 链接、完成与验证摘要，以及下一个任务 ID 和提示词位置。
```

**续接提示词（第 2 个会话）：**

```text
【会话开场】
1. 拉取最新 main：`git fetch origin main`，确认新分支基于 `origin/main`。
2. 阅读 docs/PROGRESS.md 的状态表和最新交接记录；上一个任务或分片的 PR 未合入 main 时，停止并告诉用户。
3. 阅读 docs/HANDOFF.md、docs/interfaces/、与当前任务相关的需求和实现方案章节。
4. 从最新 main 创建分支 `feature/T68-part2`；本任务的下一分片从 PROGRESS.md 的“下一步”继续。

继续探针项目任务 T68（检索与回溯）的第 2 部分：会话详情（中间话单变化曲线、按事务列出协议话单、关联告警与文件）、PCAP 回溯任务页面与在线解码
代码仓库：https://github.com/dayao307/probe。

本会话只做第 2 部分。先从 docs/PROGRESS.md 最新交接记录的“下一步”继续，并阅读 docs/AI开发提示词.md 中 T68 一节、web/ui/src/views/search、pcap 的 README 进度和相关公共接口。

【会话收尾】
1. x86 与鲲鹏两边都运行 `tools/ci_local.sh`，结果均须为 0 FAIL；把两边汇总贴进 PR 描述。
2. 在同一个 PR 中更新 docs/PROGRESS.md 的状态行，并在“交接记录”顶部写明完成内容、未完成事项、接口变更申请和下一步。
3. 创建目标为 main 的 PR；不得自行合并。等待评审与用户合并后，再开下一个会话。
4. 回复用户 PR 链接、完成与验证摘要，以及下一个任务 ID 和提示词位置。
```

## T69 资产（暂缓，等待用户恢复）

| 串行序号 | 前一任务 | 当前任务 | 后一任务 | 依赖 | 会话数 | 分支 |
|---|---|---|---|---|---|---|
| 暂缓（等待用户恢复） | — | T69 | — | T64 | 1 | `feature/T69-ui-asset` |

**提示词（第 1 个会话）：**

```text
【会话开场】
1. 拉取最新 main：`git fetch origin main`，确认新分支基于 `origin/main`。
2. 阅读 docs/PROGRESS.md 的状态表和最新交接记录；上一个任务或分片的 PR 未合入 main 时，停止并告诉用户。
3. 阅读 docs/HANDOFF.md、docs/interfaces/、与当前任务相关的需求和实现方案章节。
4. 从最新 main 创建分支 `feature/T69-ui-asset`；本任务的下一分片从 PROGRESS.md 的“下一步”继续。

你负责探针项目的任务 T69：资产。

【项目背景】
你在参与"网络安全探针设备"的开发。这是商用闭源产品，旁路接入 100G 链路，完成收包、会话管理、协议解析、威胁检测、报文存储和可视化。
- 硬件：鲲鹏 920（ARM，2×48 核，2 个 NUMA，256GB 内存，openEuler 24.03，hns3 100G 网卡）和 x86 服务器，两种架构都要支持。
- 软件版本：DPDK 24.11 LTS（鲲鹏实装 24.11.3）；nDPI 6.0（LGPLv3，只允许动态链接）。
- 架构：数据面是自研 DPDK 程序（C11），每个 NUMA 运行一个独立实例；处理流程拆成统一接口的阶段，同一套代码支持 RTC（默认）和 pipeline 两类调度模式；控制面和 Web 后端用 Go，前端用 Vue3；离线处理（probe-offline）部署在 x86 上。
- 开发方式：按 docs/PROGRESS.md 的顺序逐个串行开发，每个会话完成一个任务或任务分片，通过 docs/HANDOFF.md 和 docs/PROGRESS.md 衔接。Web 暂缓，等待用户恢复；阶段 1 的四个 PR 合入 main 并冻结 T11/T12 后，才启动数据面序列。

【仓库与分支】
代码仓库：https://github.com/dayao307/probe
分支：feature/T69-ui-asset。

必读文档：
- docs/需求文档.md：4.8 资产视图
- docs/实现方案.md：5.3 页面与需求对应
- docs/任务拆解.md：T69 任务卡片、"质量门禁"一章
- 公共接口（只读）：dp/include/*.h、schema/fields.yaml

【任务范围】
资产列表/导入/分组、资产详情、访问关系图（AntV G6 WebGL，≥ 2000 节点）

【依赖】
T64。依赖的模块未合入时，按公共接口写桩或 mock。

【交付物】
页面

【验收标准】
对照 UI-AS-01~05；2000 节点 ≥ 30 FPS

【状态提醒】
Web 当前暂缓；仅在用户明确恢复后启动。

【前端约束】
- Vue 3 + TypeScript（strict）+ Vite + Element Plus + ECharts 5，关系图用 AntV G6，代码编辑器用 Monaco。
- 复用 T64 提供的布局、主题、全局时间与筛选、图表组件和表格组件，不重复造组件（T64 本身除外）。
- 请求层使用 OpenAPI 生成的代码；后端接口未就绪时用 MSW mock，mock 数据放在 src/mocks/，字段与 schema/fields.yaml 一致。
- 界面文字全部走 i18n（中文、英文）；深色和浅色主题都要正常显示；表格超过 1 万行使用虚拟滚动。
- Vitest 组件测试、ESLint、pnpm build 全部通过。
- README 中列出与需求文档 UI-* 编号的逐条对照表，并附每个页面深色、浅色两张截图。

【通用规则】
- 先读必读文档和公共接口，再动手。直接执行，不需要等我确认计划；文档没写清的地方按最合理的方式实现，并记录到 README 的"设计决策"一节。
- 每次只做当前任务或分片，不并行开发其他任务。只修改本任务负责的目录。不得修改 dp/include/、schema/ 下的公共接口；接口不够用时，在 docs/interface-change/T69-短说明.md 写变更申请（原因、建议改法、影响的模块），代码里先用本模块内的适配层过渡。
- 依赖的模块还没合入时，按公共接口写桩或 mock，不要去实现别的任务的模块。
- 不得拷贝或链接 GPL 代码（Suricata、Wireshark/tshark、Linux 内核等），只能参考公开协议规范或 RFC 自行实现。新增第三方依赖要在 README 列出名称、版本和许可证，只允许 BSD/MIT/Apache/ISC，LGPL 必须动态链接。
- 代码注释、README、提交信息使用中文。
- 结束前必须做到：
  1. docs/任务拆解.md 中"质量门禁 / CI 必过项"在本地全部通过；
  2. 在 web/ui/src/views/asset 的 README.md 写清设计说明、已知限制、与需求编号的对照，以及进度记录（已完成、未完成、下一步）；
  3. 提交到本任务分支并创建 PR（仓库没有配置远程时只在本地提交）；
  4. 按提示词末尾的“会话收尾”更新 PROGRESS.md、创建 PR 并回复总结。

【会话收尾】
1. x86 与鲲鹏两边都运行 `tools/ci_local.sh`，结果均须为 0 FAIL；把两边汇总贴进 PR 描述。
2. 在同一个 PR 中更新 docs/PROGRESS.md 的状态行，并在“交接记录”顶部写明完成内容、未完成事项、接口变更申请和下一步。
3. 创建目标为 main 的 PR；不得自行合并。等待评审与用户合并后，再开下一个会话。
4. 回复用户 PR 链接、完成与验证摘要，以及下一个任务 ID 和提示词位置。
```

## T6A 配置与系统管理（暂缓，等待用户恢复）

| 串行序号 | 前一任务 | 当前任务 | 后一任务 | 依赖 | 会话数 | 分支 |
|---|---|---|---|---|---|---|
| 暂缓（等待用户恢复） | — | T6A | — | T64、T50 接口 | 2 | `feature/T6A-part1` |

**提示词（第 1 个会话）：**

```text
【会话开场】
1. 拉取最新 main：`git fetch origin main`，确认新分支基于 `origin/main`。
2. 阅读 docs/PROGRESS.md 的状态表和最新交接记录；上一个任务或分片的 PR 未合入 main 时，停止并告诉用户。
3. 阅读 docs/HANDOFF.md、docs/interfaces/、与当前任务相关的需求和实现方案章节。
4. 从最新 main 创建分支 `feature/T6A-part1`；本任务的下一分片从 PROGRESS.md 的“下一步”继续。

你负责探针项目的任务 T6A：配置与系统管理。

【项目背景】
你在参与"网络安全探针设备"的开发。这是商用闭源产品，旁路接入 100G 链路，完成收包、会话管理、协议解析、威胁检测、报文存储和可视化。
- 硬件：鲲鹏 920（ARM，2×48 核，2 个 NUMA，256GB 内存，openEuler 24.03，hns3 100G 网卡）和 x86 服务器，两种架构都要支持。
- 软件版本：DPDK 24.11 LTS（鲲鹏实装 24.11.3）；nDPI 6.0（LGPLv3，只允许动态链接）。
- 架构：数据面是自研 DPDK 程序（C11），每个 NUMA 运行一个独立实例；处理流程拆成统一接口的阶段，同一套代码支持 RTC（默认）和 pipeline 两类调度模式；控制面和 Web 后端用 Go，前端用 Vue3；离线处理（probe-offline）部署在 x86 上。
- 开发方式：按 docs/PROGRESS.md 的顺序逐个串行开发，每个会话完成一个任务或任务分片，通过 docs/HANDOFF.md 和 docs/PROGRESS.md 衔接。Web 暂缓，等待用户恢复；阶段 1 的四个 PR 合入 main 并冻结 T11/T12 后，才启动数据面序列。

【仓库与分支】
代码仓库：https://github.com/dayao307/probe
分支：feature/T6A-part1。

必读文档：
- docs/需求文档.md：4.10 设备状态与系统管理
- docs/实现方案.md：5.3 页面与需求对应；4.5 结果展示（规则分级管理页面）
- docs/任务拆解.md：T6A 任务卡片、"质量门禁"一章
- 公共接口（只读）：dp/include/*.h、schema/fields.yaml

【任务范围】
采集与过滤、检测规则（Monaco 编辑器 + 校验）、规则分级与性能画像、情报、输出目的地（连通性测试）、设备状态与数据面监控、话单输出监控与话单策略/文件模板配置、接口管理、用户权限、升级许可、审计日志

【依赖】
T64、T50 接口。依赖的模块未合入时，按公共接口写桩或 mock。

【交付物】
页面

【验收标准】
对照 UI-SYS-01~10

【状态提醒】
Web 当前暂缓；仅在用户明确恢复后启动。

【分会话安排】
本任务计划分 2 个会话完成：
1. 采集与过滤、检测规则（Monaco 编辑器 + 校验）、规则分级与性能画像、情报、输出目的地（连通性测试）
2. 设备状态与数据面监控、话单输出监控（UI-SYS-10）与话单策略/文件模板配置、接口管理、用户与权限、升级与许可、审计日志
每个会话只完成一个可独立合并的部分，使用 feature/<TID>-partN 分支；本会话完成第 1 部分后更新 PROGRESS.md 的下一步，PR 合入后再开下一会话。

【前端约束】
- Vue 3 + TypeScript（strict）+ Vite + Element Plus + ECharts 5，关系图用 AntV G6，代码编辑器用 Monaco。
- 复用 T64 提供的布局、主题、全局时间与筛选、图表组件和表格组件，不重复造组件（T64 本身除外）。
- 请求层使用 OpenAPI 生成的代码；后端接口未就绪时用 MSW mock，mock 数据放在 src/mocks/，字段与 schema/fields.yaml 一致。
- 界面文字全部走 i18n（中文、英文）；深色和浅色主题都要正常显示；表格超过 1 万行使用虚拟滚动。
- Vitest 组件测试、ESLint、pnpm build 全部通过。
- README 中列出与需求文档 UI-* 编号的逐条对照表，并附每个页面深色、浅色两张截图。

【通用规则】
- 先读必读文档和公共接口，再动手。直接执行，不需要等我确认计划；文档没写清的地方按最合理的方式实现，并记录到 README 的"设计决策"一节。
- 每次只做当前任务或分片，不并行开发其他任务。只修改本任务负责的目录。不得修改 dp/include/、schema/ 下的公共接口；接口不够用时，在 docs/interface-change/T6A-短说明.md 写变更申请（原因、建议改法、影响的模块），代码里先用本模块内的适配层过渡。
- 依赖的模块还没合入时，按公共接口写桩或 mock，不要去实现别的任务的模块。
- 不得拷贝或链接 GPL 代码（Suricata、Wireshark/tshark、Linux 内核等），只能参考公开协议规范或 RFC 自行实现。新增第三方依赖要在 README 列出名称、版本和许可证，只允许 BSD/MIT/Apache/ISC，LGPL 必须动态链接。
- 代码注释、README、提交信息使用中文。
- 结束前必须做到：
  1. docs/任务拆解.md 中"质量门禁 / CI 必过项"在本地全部通过；
  2. 在 web/ui/src/views/system 的 README.md 写清设计说明、已知限制、与需求编号的对照，以及进度记录（已完成、未完成、下一步）；
  3. 提交到本任务分支并创建 PR（仓库没有配置远程时只在本地提交）；
  4. 按提示词末尾的“会话收尾”更新 PROGRESS.md、创建 PR 并回复总结。

【会话收尾】
1. x86 与鲲鹏两边都运行 `tools/ci_local.sh`，结果均须为 0 FAIL；把两边汇总贴进 PR 描述。
2. 在同一个 PR 中更新 docs/PROGRESS.md 的状态行，并在“交接记录”顶部写明完成内容、未完成事项、接口变更申请和下一步。
3. 创建目标为 main 的 PR；不得自行合并。等待评审与用户合并后，再开下一个会话。
4. 回复用户 PR 链接、完成与验证摘要，以及下一个任务 ID 和提示词位置。
```

**续接提示词（第 2 个会话）：**

```text
【会话开场】
1. 拉取最新 main：`git fetch origin main`，确认新分支基于 `origin/main`。
2. 阅读 docs/PROGRESS.md 的状态表和最新交接记录；上一个任务或分片的 PR 未合入 main 时，停止并告诉用户。
3. 阅读 docs/HANDOFF.md、docs/interfaces/、与当前任务相关的需求和实现方案章节。
4. 从最新 main 创建分支 `feature/T6A-part2`；本任务的下一分片从 PROGRESS.md 的“下一步”继续。

继续探针项目任务 T6A（配置与系统管理）的第 2 部分：设备状态与数据面监控、话单输出监控（UI-SYS-10）与话单策略/文件模板配置、接口管理、用户与权限、升级与许可、审计日志
代码仓库：https://github.com/dayao307/probe。

本会话只做第 2 部分。先从 docs/PROGRESS.md 最新交接记录的“下一步”继续，并阅读 docs/AI开发提示词.md 中 T6A 一节、web/ui/src/views/system 的 README 进度和相关公共接口。

【会话收尾】
1. x86 与鲲鹏两边都运行 `tools/ci_local.sh`，结果均须为 0 FAIL；把两边汇总贴进 PR 描述。
2. 在同一个 PR 中更新 docs/PROGRESS.md 的状态行，并在“交接记录”顶部写明完成内容、未完成事项、接口变更申请和下一步。
3. 创建目标为 main 的 PR；不得自行合并。等待评审与用户合并后，再开下一个会话。
4. 回复用户 PR 链接、完成与验证摘要，以及下一个任务 ID 和提示词位置。
```

## T6B 报表中心（暂缓，等待用户恢复）

| 串行序号 | 前一任务 | 当前任务 | 后一任务 | 依赖 | 会话数 | 分支 |
|---|---|---|---|---|---|---|
| 暂缓（等待用户恢复） | — | T6B | — | T64、T63 | 1 | `feature/T6B-ui-report` |

**提示词（第 1 个会话）：**

```text
【会话开场】
1. 拉取最新 main：`git fetch origin main`，确认新分支基于 `origin/main`。
2. 阅读 docs/PROGRESS.md 的状态表和最新交接记录；上一个任务或分片的 PR 未合入 main 时，停止并告诉用户。
3. 阅读 docs/HANDOFF.md、docs/interfaces/、与当前任务相关的需求和实现方案章节。
4. 从最新 main 创建分支 `feature/T6B-ui-report`；本任务的下一分片从 PROGRESS.md 的“下一步”继续。

你负责探针项目的任务 T6B：报表中心。

【项目背景】
你在参与"网络安全探针设备"的开发。这是商用闭源产品，旁路接入 100G 链路，完成收包、会话管理、协议解析、威胁检测、报文存储和可视化。
- 硬件：鲲鹏 920（ARM，2×48 核，2 个 NUMA，256GB 内存，openEuler 24.03，hns3 100G 网卡）和 x86 服务器，两种架构都要支持。
- 软件版本：DPDK 24.11 LTS（鲲鹏实装 24.11.3）；nDPI 6.0（LGPLv3，只允许动态链接）。
- 架构：数据面是自研 DPDK 程序（C11），每个 NUMA 运行一个独立实例；处理流程拆成统一接口的阶段，同一套代码支持 RTC（默认）和 pipeline 两类调度模式；控制面和 Web 后端用 Go，前端用 Vue3；离线处理（probe-offline）部署在 x86 上。
- 开发方式：按 docs/PROGRESS.md 的顺序逐个串行开发，每个会话完成一个任务或任务分片，通过 docs/HANDOFF.md 和 docs/PROGRESS.md 衔接。Web 暂缓，等待用户恢复；阶段 1 的四个 PR 合入 main 并冻结 T11/T12 后，才启动数据面序列。

【仓库与分支】
代码仓库：https://github.com/dayao307/probe
分支：feature/T6B-ui-report。

必读文档：
- docs/需求文档.md：4.9 报表中心
- docs/实现方案.md：5.3 页面与需求对应
- docs/任务拆解.md：T6B 任务卡片、"质量门禁"一章
- 公共接口（只读）：dp/include/*.h、schema/fields.yaml

【任务范围】
内置模板、自定义报表、定时发送配置

【依赖】
T64、T63。依赖的模块未合入时，按公共接口写桩或 mock。

【交付物】
页面

【验收标准】
对照 UI-RPT-01~03

【状态提醒】
Web 当前暂缓；仅在用户明确恢复后启动。

【前端约束】
- Vue 3 + TypeScript（strict）+ Vite + Element Plus + ECharts 5，关系图用 AntV G6，代码编辑器用 Monaco。
- 复用 T64 提供的布局、主题、全局时间与筛选、图表组件和表格组件，不重复造组件（T64 本身除外）。
- 请求层使用 OpenAPI 生成的代码；后端接口未就绪时用 MSW mock，mock 数据放在 src/mocks/，字段与 schema/fields.yaml 一致。
- 界面文字全部走 i18n（中文、英文）；深色和浅色主题都要正常显示；表格超过 1 万行使用虚拟滚动。
- Vitest 组件测试、ESLint、pnpm build 全部通过。
- README 中列出与需求文档 UI-* 编号的逐条对照表，并附每个页面深色、浅色两张截图。

【通用规则】
- 先读必读文档和公共接口，再动手。直接执行，不需要等我确认计划；文档没写清的地方按最合理的方式实现，并记录到 README 的"设计决策"一节。
- 每次只做当前任务或分片，不并行开发其他任务。只修改本任务负责的目录。不得修改 dp/include/、schema/ 下的公共接口；接口不够用时，在 docs/interface-change/T6B-短说明.md 写变更申请（原因、建议改法、影响的模块），代码里先用本模块内的适配层过渡。
- 依赖的模块还没合入时，按公共接口写桩或 mock，不要去实现别的任务的模块。
- 不得拷贝或链接 GPL 代码（Suricata、Wireshark/tshark、Linux 内核等），只能参考公开协议规范或 RFC 自行实现。新增第三方依赖要在 README 列出名称、版本和许可证，只允许 BSD/MIT/Apache/ISC，LGPL 必须动态链接。
- 代码注释、README、提交信息使用中文。
- 结束前必须做到：
  1. docs/任务拆解.md 中"质量门禁 / CI 必过项"在本地全部通过；
  2. 在 web/ui/src/views/report 的 README.md 写清设计说明、已知限制、与需求编号的对照，以及进度记录（已完成、未完成、下一步）；
  3. 提交到本任务分支并创建 PR（仓库没有配置远程时只在本地提交）；
  4. 按提示词末尾的“会话收尾”更新 PROGRESS.md、创建 PR 并回复总结。

【会话收尾】
1. x86 与鲲鹏两边都运行 `tools/ci_local.sh`，结果均须为 0 FAIL；把两边汇总贴进 PR 描述。
2. 在同一个 PR 中更新 docs/PROGRESS.md 的状态行，并在“交接记录”顶部写明完成内容、未完成事项、接口变更申请和下一步。
3. 创建目标为 main 的 PR；不得自行合并。等待评审与用户合并后，再开下一个会话。
4. 回复用户 PR 链接、完成与验证摘要，以及下一个任务 ID 和提示词位置。
```

# 阶段 7：集成、调优与加固（串行）

## T70 端到端集成

| 串行序号 | 前一任务 | 当前任务 | 后一任务 | 依赖 | 会话数 | 分支 |
|---|---|---|---|---|---|---|
| 35 | T54 | T70 | T72 | T13、T20~T54 | 1~2 周 | `feature/T70-e2e` |

**提示词（第 1 个会话）：**

```text
【会话开场】
1. 拉取最新 main：`git fetch origin main`，确认新分支基于 `origin/main`。
2. 阅读 docs/PROGRESS.md 的状态表和最新交接记录；上一个任务或分片的 PR 未合入 main 时，停止并告诉用户。
3. 阅读 docs/HANDOFF.md、docs/interfaces/、与当前任务相关的需求和实现方案章节。
4. 从最新 main 创建分支 `feature/T70-e2e`；本任务的下一分片从 PROGRESS.md 的“下一步”继续。

你负责探针项目的任务 T70：端到端集成。

【项目背景】
你在参与"网络安全探针设备"的开发。这是商用闭源产品，旁路接入 100G 链路，完成收包、会话管理、协议解析、威胁检测、报文存储和可视化。
- 硬件：鲲鹏 920（ARM，2×48 核，2 个 NUMA，256GB 内存，openEuler 24.03，hns3 100G 网卡）和 x86 服务器，两种架构都要支持。
- 软件版本：DPDK 24.11 LTS（鲲鹏实装 24.11.3）；nDPI 6.0（LGPLv3，只允许动态链接）。
- 架构：数据面是自研 DPDK 程序（C11），每个 NUMA 运行一个独立实例；处理流程拆成统一接口的阶段，同一套代码支持 RTC（默认）和 pipeline 两类调度模式；控制面和 Web 后端用 Go，前端用 Vue3；离线处理（probe-offline）部署在 x86 上。
- 开发方式：按 docs/PROGRESS.md 的顺序逐个串行开发，每个会话完成一个任务或任务分片，通过 docs/HANDOFF.md 和 docs/PROGRESS.md 衔接。Web 暂缓，等待用户恢复；阶段 1 的四个 PR 合入 main 并冻结 T11/T12 后，才启动数据面序列。

【仓库与分支】
代码仓库：https://github.com/dayao307/probe
分支：feature/T70-e2e。

必读文档：
- docs/需求文档.md：6 验收测试要点
- docs/实现方案.md：2.3 进程架构；9.2 测试体系
- docs/任务拆解.md：T70 任务卡片、"质量门禁"一章
- 公共接口（只读）：dp/include/*.h、schema/fields.yaml

【任务范围】
PCAP 回放 → 数据面 → 输出 → ClickHouse 的数据面端到端流程，不含界面；修复接口不一致问题

【依赖】
T13、T20~T54。依赖的模块未合入时，按公共接口写桩或 mock。

【交付物】
测试与调优报告（docs/reports/），以及修复代码

【验收标准】
T13 全部样本端到端结果正确；话单完整性（结束会话数 = 最终会话话单数、out_seq 连续）与话单文件校验通过

【补充说明】
数据面端到端集成，不含界面：用 net_pcap 回放 T13 全部样本，跑通数据面 → 输出 → ClickHouse，RTC 与 pipeline 两种调度模式都要跑并比对结果；同时校验话单完整性（结束会话数 = 最终会话话单数、out_seq 连续）和话单文件 .ok 清单。发现的接口不一致问题，小修直接改；涉及公共接口的，写接口变更申请并等待评审。

【C 数据面约束】
- C11 + DPDK 24.11 LTS，meson 构建。x86_64 和 aarch64 都要编译通过，编译选项 -Wall -Wextra -Werror。没有 ARM 机器时用交叉编译 + qemu-user 运行单测。
- 热路径（Worker 逐包处理）禁止 malloc/free、锁、系统调用和日志打印。内存从 T11 定义的内存池或大页预分配；所有表和缓存都有容量上限，到达上限时走降级路径并计数，不能崩溃或无限增长。
- 跨核共享数据只用 C11 __atomic（acquire/release）或 DPDK 封装的原子接口，不能依赖 x86 的强内存序（鲲鹏是弱内存序）。结构体用 __rte_cache_aligned，热字段集中在第一个缓存行。
- 所有长度、偏移和计数使用前都做边界检查，禁止没有上限的循环和递归。
- 代码按 T11 的阶段接口（dp_stage）组织，不假设前后阶段在同一个核上运行（数据面同时支持 RTC 和 pipeline 调度）；只修改本阶段归属的会话字段，阶段之间只通过 pkt_meta 和会话指针传递数据。
- 多模和正则匹配一律通过 mpm_* 接口调用，不直接调用 Hyperscan/Vectorscan（T41 除外）。
- 测试要求：cmocka 单测；PCAP 回归（tests/pcap/ 输入 → JSON 期望输出逐字段比对）；ASan/UBSan；处理外部输入的代码必须有 libFuzzer harness；热路径代码附微基准（输出 ns/包 或 Gbps）。

【Go 约束】
- Go 1.22；golangci-lint 无新增问题；go test 覆盖率 ≥ 70%。
- 数据结构使用 T12 生成的代码（*/gen/），不手写重复定义；SQL 一律参数化，禁止字符串拼接。
- 日志用 log/slog 结构化输出；所有外部调用设置超时，错误带上下文返回。
- PostgreSQL/ClickHouse/Redis/Kafka 的集成测试用 docker 启动；单测通过接口 mock 隔离外部依赖。

【通用规则】
- 先读必读文档和公共接口，再动手。直接执行，不需要等我确认计划；文档没写清的地方按最合理的方式实现，并记录到 README 的"设计决策"一节。
- 每次只做当前任务或分片，不并行开发其他任务。只修改本任务负责的目录。不得修改 dp/include/、schema/ 下的公共接口；接口不够用时，在 docs/interface-change/T70-短说明.md 写变更申请（原因、建议改法、影响的模块），代码里先用本模块内的适配层过渡。
- 依赖的模块还没合入时，按公共接口写桩或 mock，不要去实现别的任务的模块。
- 不得拷贝或链接 GPL 代码（Suricata、Wireshark/tshark、Linux 内核等），只能参考公开协议规范或 RFC 自行实现。新增第三方依赖要在 README 列出名称、版本和许可证，只允许 BSD/MIT/Apache/ISC，LGPL 必须动态链接。
- 代码注释、README、提交信息使用中文。
- 结束前必须做到：
  1. docs/任务拆解.md 中"质量门禁 / CI 必过项"在本地全部通过；
  2. 在 本任务目录 的 README.md 写清设计说明、已知限制、与需求编号的对照，以及进度记录（已完成、未完成、下一步）；
  3. 提交到本任务分支并创建 PR（仓库没有配置远程时只在本地提交）；
  4. 按提示词末尾的“会话收尾”更新 PROGRESS.md、创建 PR 并回复总结。

【会话收尾】
1. x86 与鲲鹏两边都运行 `tools/ci_local.sh`，结果均须为 0 FAIL；把两边汇总贴进 PR 描述。
2. 在同一个 PR 中更新 docs/PROGRESS.md 的状态行，并在“交接记录”顶部写明完成内容、未完成事项、接口变更申请和下一步。
3. 创建目标为 main 的 PR；不得自行合并。等待评审与用户合并后，再开下一个会话。
4. 回复用户 PR 链接、完成与验证摘要，以及下一个任务 ID 和提示词位置。
```

## T72 模糊测试与稳定性

| 串行序号 | 前一任务 | 当前任务 | 后一任务 | 依赖 | 会话数 | 分支 |
|---|---|---|---|---|---|---|
| 36 | T70 | T72 | T73 | T70 | 2 周 | `feature/T72-part1` |

**提示词（第 1 个会话）：**

```text
【会话开场】
1. 拉取最新 main：`git fetch origin main`，确认新分支基于 `origin/main`。
2. 阅读 docs/PROGRESS.md 的状态表和最新交接记录；上一个任务或分片的 PR 未合入 main 时，停止并告诉用户。
3. 阅读 docs/HANDOFF.md、docs/interfaces/、与当前任务相关的需求和实现方案章节。
4. 从最新 main 创建分支 `feature/T72-part1`；本任务的下一分片从 PROGRESS.md 的“下一步”继续。

你负责探针项目的任务 T72：模糊测试与稳定性。

【项目背景】
你在参与"网络安全探针设备"的开发。这是商用闭源产品，旁路接入 100G 链路，完成收包、会话管理、协议解析、威胁检测、报文存储和可视化。
- 硬件：鲲鹏 920（ARM，2×48 核，2 个 NUMA，256GB 内存，openEuler 24.03，hns3 100G 网卡）和 x86 服务器，两种架构都要支持。
- 软件版本：DPDK 24.11 LTS（鲲鹏实装 24.11.3）；nDPI 6.0（LGPLv3，只允许动态链接）。
- 架构：数据面是自研 DPDK 程序（C11），每个 NUMA 运行一个独立实例；处理流程拆成统一接口的阶段，同一套代码支持 RTC（默认）和 pipeline 两类调度模式；控制面和 Web 后端用 Go，前端用 Vue3；离线处理（probe-offline）部署在 x86 上。
- 开发方式：按 docs/PROGRESS.md 的顺序逐个串行开发，每个会话完成一个任务或任务分片，通过 docs/HANDOFF.md 和 docs/PROGRESS.md 衔接。Web 暂缓，等待用户恢复；阶段 1 的四个 PR 合入 main 并冻结 T11/T12 后，才启动数据面序列。

【仓库与分支】
代码仓库：https://github.com/dayao307/probe
分支：feature/T72-part1。

必读文档：
- docs/需求文档.md：3.13 可靠性与过载保护；5 非功能需求
- docs/实现方案.md：9.2 测试体系；3.15 可靠性与过载保护（DP-REL）
- docs/任务拆解.md：T72 任务卡片、"质量门禁"一章
- 公共接口（只读）：dp/include/*.h、schema/fields.yaml

【任务范围】
所有解析器持续 fuzz 72 h；满载 7×24 h，期间热更新规则、断开 Kafka、注入 150% 过载；ASan/UBSan 回归

【依赖】
T70。依赖的模块未合入时，按公共接口写桩或 mock。

【交付物】
测试与调优报告（docs/reports/），以及修复代码

【验收标准】
无崩溃、无内存增长、降级与恢复正确

【补充说明】
长时间运行的测试用 nohup/systemd 启动，并周期性采集 RSS 内存、mbuf 池余量、丢包计数，结束后生成曲线。

【分轮安排】
本任务按轮次进行，每轮一个会话。本会话是第 1 轮：先建立测试环境与基线数据，再给出瓶颈分析和下一步，写入报告；每轮使用 feature/<TID>-partN 分支。

【真机操作约束】
- 鲲鹏服务器：Kunpeng 920 5252C（2×48 核，2 个 NUMA，256GB，openEuler 24.03 LTS SP1）。100G 口为 hns3：NUMA0 是 7d:00.0、7d:00.1，NUMA1 是 bd:00.0、bd:00.1。10G 口（txgbe）和管理口不得改动。访问方式：在鲲鹏上运行 devin connect 接入会话；环境和代码传输方式见 docs/HANDOFF.md。
- x86 验证环境：暂无独立 x86 服务器，x86 验证使用会话 VM；性能和线速测试待 x86 服务器与 TRex 就绪。
- 不得修改内核启动参数，不得重启机器。其他系统级配置变更须先取得用户明确同意，并记录备份与回退命令。
- 每个结论都附测试条件和原始数据；没有实测的数字明确标注"估算"。
- 脚本放 tools/ 或 tests/perf/，报告放 docs/reports/。仓库还没建立时，先放在服务器的 /root/probe-work/ 下，仓库建立后再提交。

【通用规则】
- 先读必读文档和公共接口，再动手。直接执行，不需要等我确认计划；文档没写清的地方按最合理的方式实现，并记录到 README 的"设计决策"一节。
- 每次只做当前任务或分片，不并行开发其他任务。只修改本任务负责的目录。不得修改 dp/include/、schema/ 下的公共接口；接口不够用时，在 docs/interface-change/T72-短说明.md 写变更申请（原因、建议改法、影响的模块），代码里先用本模块内的适配层过渡。
- 依赖的模块还没合入时，按公共接口写桩或 mock，不要去实现别的任务的模块。
- 不得拷贝或链接 GPL 代码（Suricata、Wireshark/tshark、Linux 内核等），只能参考公开协议规范或 RFC 自行实现。新增第三方依赖要在 README 列出名称、版本和许可证，只允许 BSD/MIT/Apache/ISC，LGPL 必须动态链接。
- 代码注释、README、提交信息使用中文。
- 结束前必须做到：
  1. 脚本和测试在目标机器上实际运行通过，报告中的数字都有原始数据；
  2. 在 docs/reports/ 对应报告 写清设计说明、已知限制、与需求编号的对照，以及进度记录（已完成、未完成、下一步）；
  3. 提交到本任务分支并创建 PR（仓库没有配置远程时只在本地提交）；
  4. 按提示词末尾的“会话收尾”更新 PROGRESS.md、创建 PR 并回复总结。

【会话收尾】
1. x86 与鲲鹏两边都运行 `tools/ci_local.sh`，结果均须为 0 FAIL；把两边汇总贴进 PR 描述。
2. 在同一个 PR 中更新 docs/PROGRESS.md 的状态行，并在“交接记录”顶部写明完成内容、未完成事项、接口变更申请和下一步。
3. 创建目标为 main 的 PR；不得自行合并。等待评审与用户合并后，再开下一个会话。
4. 回复用户 PR 链接、完成与验证摘要，以及下一个任务 ID 和提示词位置。
```

**续接提示词（后续每一轮）：**

```text
【会话开场】
1. 拉取最新 main：`git fetch origin main`，确认新分支基于 `origin/main`。
2. 阅读 docs/PROGRESS.md 的状态表和最新交接记录；上一个任务或分片的 PR 未合入 main 时，停止并告诉用户。
3. 阅读 docs/HANDOFF.md、docs/interfaces/、与当前任务相关的需求和实现方案章节。
4. 从最新 main 创建分支 `feature/T72-part2`；本任务的下一分片从 PROGRESS.md 的“下一步”继续。

继续探针项目任务 T72（模糊测试与稳定性）的下一轮。
按计划执行本轮：每次只改一个变量，记录“改动 → 测试条件 → 结果”。先读 docs/PROGRESS.md 最新交接记录和 docs/reports/ 下 T72 报告里的下一步。

【会话收尾】
1. x86 与鲲鹏两边都运行 `tools/ci_local.sh`，结果均须为 0 FAIL；把两边汇总贴进 PR 描述。
2. 在同一个 PR 中更新 docs/PROGRESS.md 的状态行，并在“交接记录”顶部写明完成内容、未完成事项、接口变更申请和下一步。
3. 创建目标为 main 的 PR；不得自行合并。等待评审与用户合并后，再开下一个会话。
4. 回复用户 PR 链接、完成与验证摘要，以及下一个任务 ID 和提示词位置。
```

## T73 x86 适配回归

| 串行序号 | 前一任务 | 当前任务 | 后一任务 | 依赖 | 会话数 | 分支 |
|---|---|---|---|---|---|---|
| 37 | T72 | T73 | T71 | T70 | 1 周 | `feature/T73-x86` |

**提示词（第 1 个会话）：**

```text
【会话开场】
1. 拉取最新 main：`git fetch origin main`，确认新分支基于 `origin/main`。
2. 阅读 docs/PROGRESS.md 的状态表和最新交接记录；上一个任务或分片的 PR 未合入 main 时，停止并告诉用户。
3. 阅读 docs/HANDOFF.md、docs/interfaces/、与当前任务相关的需求和实现方案章节。
4. 从最新 main 创建分支 `feature/T73-x86`；本任务的下一分片从 PROGRESS.md 的“下一步”继续。

你负责探针项目的任务 T73：x86 适配回归。

【项目背景】
你在参与"网络安全探针设备"的开发。这是商用闭源产品，旁路接入 100G 链路，完成收包、会话管理、协议解析、威胁检测、报文存储和可视化。
- 硬件：鲲鹏 920（ARM，2×48 核，2 个 NUMA，256GB 内存，openEuler 24.03，hns3 100G 网卡）和 x86 服务器，两种架构都要支持。
- 软件版本：DPDK 24.11 LTS（鲲鹏实装 24.11.3）；nDPI 6.0（LGPLv3，只允许动态链接）。
- 架构：数据面是自研 DPDK 程序（C11），每个 NUMA 运行一个独立实例；处理流程拆成统一接口的阶段，同一套代码支持 RTC（默认）和 pipeline 两类调度模式；控制面和 Web 后端用 Go，前端用 Vue3；离线处理（probe-offline）部署在 x86 上。
- 开发方式：按 docs/PROGRESS.md 的顺序逐个串行开发，每个会话完成一个任务或任务分片，通过 docs/HANDOFF.md 和 docs/PROGRESS.md 衔接。Web 暂缓，等待用户恢复；阶段 1 的四个 PR 合入 main 并冻结 T11/T12 后，才启动数据面序列。

【仓库与分支】
代码仓库：https://github.com/dayao307/probe
分支：feature/T73-x86。

必读文档：
- docs/需求文档.md：6 验收测试要点
- docs/实现方案.md：8 x86 与 ARM 双平台适配
- docs/任务拆解.md：T73 任务卡片、"质量门禁"一章
- 公共接口（只读）：dp/include/*.h、schema/fields.yaml

【任务范围】
x86 + mlx5/ice 网卡上全量回归与性能测试

【依赖】
T70。依赖的模块未合入时，按公共接口写桩或 mock。

【交付物】
测试与调优报告（docs/reports/），以及修复代码

【验收标准】
两个平台功能结果一致

【补充说明】
需要 x86 服务器的 CPU 与网卡型号，先在会话开始时检查并记录。

【真机操作约束】
- 鲲鹏服务器：Kunpeng 920 5252C（2×48 核，2 个 NUMA，256GB，openEuler 24.03 LTS SP1）。100G 口为 hns3：NUMA0 是 7d:00.0、7d:00.1，NUMA1 是 bd:00.0、bd:00.1。10G 口（txgbe）和管理口不得改动。访问方式：在鲲鹏上运行 devin connect 接入会话；环境和代码传输方式见 docs/HANDOFF.md。
- x86 验证环境：暂无独立 x86 服务器，x86 验证使用会话 VM；性能和线速测试待 x86 服务器与 TRex 就绪。
- 不得修改内核启动参数，不得重启机器。其他系统级配置变更须先取得用户明确同意，并记录备份与回退命令。
- 每个结论都附测试条件和原始数据；没有实测的数字明确标注"估算"。
- 脚本放 tools/ 或 tests/perf/，报告放 docs/reports/。仓库还没建立时，先放在服务器的 /root/probe-work/ 下，仓库建立后再提交。

【通用规则】
- 先读必读文档和公共接口，再动手。直接执行，不需要等我确认计划；文档没写清的地方按最合理的方式实现，并记录到 README 的"设计决策"一节。
- 每次只做当前任务或分片，不并行开发其他任务。只修改本任务负责的目录。不得修改 dp/include/、schema/ 下的公共接口；接口不够用时，在 docs/interface-change/T73-短说明.md 写变更申请（原因、建议改法、影响的模块），代码里先用本模块内的适配层过渡。
- 依赖的模块还没合入时，按公共接口写桩或 mock，不要去实现别的任务的模块。
- 不得拷贝或链接 GPL 代码（Suricata、Wireshark/tshark、Linux 内核等），只能参考公开协议规范或 RFC 自行实现。新增第三方依赖要在 README 列出名称、版本和许可证，只允许 BSD/MIT/Apache/ISC，LGPL 必须动态链接。
- 代码注释、README、提交信息使用中文。
- 结束前必须做到：
  1. 脚本和测试在目标机器上实际运行通过，报告中的数字都有原始数据；
  2. 在 docs/reports/ 对应报告 写清设计说明、已知限制、与需求编号的对照，以及进度记录（已完成、未完成、下一步）；
  3. 提交到本任务分支并创建 PR（仓库没有配置远程时只在本地提交）；
  4. 按提示词末尾的“会话收尾”更新 PROGRESS.md、创建 PR 并回复总结。

【会话收尾】
1. x86 与鲲鹏两边都运行 `tools/ci_local.sh`，结果均须为 0 FAIL；把两边汇总贴进 PR 描述。
2. 在同一个 PR 中更新 docs/PROGRESS.md 的状态行，并在“交接记录”顶部写明完成内容、未完成事项、接口变更申请和下一步。
3. 创建目标为 main 的 PR；不得自行合并。等待评审与用户合并后，再开下一个会话。
4. 回复用户 PR 链接、完成与验证摘要，以及下一个任务 ID 和提示词位置。
```

## T71 性能调优

| 串行序号 | 前一任务 | 当前任务 | 后一任务 | 依赖 | 会话数 | 分支 |
|---|---|---|---|---|---|---|
| 38 | T73 | T71 | — | T70、T02 线速完成 | 3~4 周 | `feature/T71-part1` |

**提示词（第 1 个会话）：**

```text
【会话开场】
1. 拉取最新 main：`git fetch origin main`，确认新分支基于 `origin/main`。
2. 阅读 docs/PROGRESS.md 的状态表和最新交接记录；上一个任务或分片的 PR 未合入 main 时，停止并告诉用户。
3. 阅读 docs/HANDOFF.md、docs/interfaces/、与当前任务相关的需求和实现方案章节。
4. 从最新 main 创建分支 `feature/T71-part1`；本任务的下一分片从 PROGRESS.md 的“下一步”继续。

你负责探针项目的任务 T71：性能调优。

【项目背景】
你在参与"网络安全探针设备"的开发。这是商用闭源产品，旁路接入 100G 链路，完成收包、会话管理、协议解析、威胁检测、报文存储和可视化。
- 硬件：鲲鹏 920（ARM，2×48 核，2 个 NUMA，256GB 内存，openEuler 24.03，hns3 100G 网卡）和 x86 服务器，两种架构都要支持。
- 软件版本：DPDK 24.11 LTS（鲲鹏实装 24.11.3）；nDPI 6.0（LGPLv3，只允许动态链接）。
- 架构：数据面是自研 DPDK 程序（C11），每个 NUMA 运行一个独立实例；处理流程拆成统一接口的阶段，同一套代码支持 RTC（默认）和 pipeline 两类调度模式；控制面和 Web 后端用 Go，前端用 Vue3；离线处理（probe-offline）部署在 x86 上。
- 开发方式：按 docs/PROGRESS.md 的顺序逐个串行开发，每个会话完成一个任务或任务分片，通过 docs/HANDOFF.md 和 docs/PROGRESS.md 衔接。Web 暂缓，等待用户恢复；阶段 1 的四个 PR 合入 main 并冻结 T11/T12 后，才启动数据面序列。

【仓库与分支】
代码仓库：https://github.com/dayao307/probe
分支：feature/T71-part1。

必读文档：
- docs/需求文档.md：3.12 性能指标
- docs/实现方案.md：3.1 线程模型；3.2 核分配；3.3 内存规划；6 性能估算与验证；4.2 在线规则分级
- docs/任务拆解.md：T71 任务卡片、"质量门禁"一章
- 公共接口（只读）：dp/include/*.h、schema/fields.yaml

【任务范围】
x86 TRex 发流 → 100G → 鲲鹏探针；RTC / 两级 / 三级 pipeline 对比测试并确定默认模式与核划分；perf 热点分析、预取与批处理优化、Worker 数与内存参数调优、规则分级调优

【依赖】
T70、T02 线速完成。依赖的模块未合入时，按公共接口写桩或 mock。

【交付物】
测试与调优报告（docs/reports/），以及修复代码

【验收标准】
T02 线速验证已完成，TRex 与 100G 接线就绪；达到实现方案第 6 章目标（以实测修正后的值为准）

【补充说明】
本任务在接线、TRex 就绪且 T02 线速验证完成后执行。每轮调优只改一个变量，记录"改动 → 测试条件 → 结果"。需要 x86 TRex 与鲲鹏 100G 直连。先做 RTC / 两级 / 三级 pipeline 的对比测试（同一流量与规则集，测吞吐、时延、各核利用率、丢包点），确定默认模式和核划分后再做细节调优。

【分轮安排】
本任务按轮次进行，每轮一个会话。本会话是第 1 轮：先建立测试环境与基线数据，再给出瓶颈分析和下一步，写入报告；每轮使用 feature/<TID>-partN 分支。

【真机操作约束】
- 鲲鹏服务器：Kunpeng 920 5252C（2×48 核，2 个 NUMA，256GB，openEuler 24.03 LTS SP1）。100G 口为 hns3：NUMA0 是 7d:00.0、7d:00.1，NUMA1 是 bd:00.0、bd:00.1。10G 口（txgbe）和管理口不得改动。访问方式：在鲲鹏上运行 devin connect 接入会话；环境和代码传输方式见 docs/HANDOFF.md。
- x86 验证环境：暂无独立 x86 服务器，x86 验证使用会话 VM；性能和线速测试待 x86 服务器与 TRex 就绪。
- 不得修改内核启动参数，不得重启机器。其他系统级配置变更须先取得用户明确同意，并记录备份与回退命令。
- 每个结论都附测试条件和原始数据；没有实测的数字明确标注"估算"。
- 脚本放 tools/ 或 tests/perf/，报告放 docs/reports/。仓库还没建立时，先放在服务器的 /root/probe-work/ 下，仓库建立后再提交。

【通用规则】
- 先读必读文档和公共接口，再动手。直接执行，不需要等我确认计划；文档没写清的地方按最合理的方式实现，并记录到 README 的"设计决策"一节。
- 每次只做当前任务或分片，不并行开发其他任务。只修改本任务负责的目录。不得修改 dp/include/、schema/ 下的公共接口；接口不够用时，在 docs/interface-change/T71-短说明.md 写变更申请（原因、建议改法、影响的模块），代码里先用本模块内的适配层过渡。
- 依赖的模块还没合入时，按公共接口写桩或 mock，不要去实现别的任务的模块。
- 不得拷贝或链接 GPL 代码（Suricata、Wireshark/tshark、Linux 内核等），只能参考公开协议规范或 RFC 自行实现。新增第三方依赖要在 README 列出名称、版本和许可证，只允许 BSD/MIT/Apache/ISC，LGPL 必须动态链接。
- 代码注释、README、提交信息使用中文。
- 结束前必须做到：
  1. 脚本和测试在目标机器上实际运行通过，报告中的数字都有原始数据；
  2. 在 docs/reports/ 对应报告 写清设计说明、已知限制、与需求编号的对照，以及进度记录（已完成、未完成、下一步）；
  3. 提交到本任务分支并创建 PR（仓库没有配置远程时只在本地提交）；
  4. 按提示词末尾的“会话收尾”更新 PROGRESS.md、创建 PR 并回复总结。

【会话收尾】
1. x86 与鲲鹏两边都运行 `tools/ci_local.sh`，结果均须为 0 FAIL；把两边汇总贴进 PR 描述。
2. 在同一个 PR 中更新 docs/PROGRESS.md 的状态行，并在“交接记录”顶部写明完成内容、未完成事项、接口变更申请和下一步。
3. 创建目标为 main 的 PR；不得自行合并。等待评审与用户合并后，再开下一个会话。
4. 回复用户 PR 链接、完成与验证摘要，以及下一个任务 ID 和提示词位置。
```

**续接提示词（后续每一轮）：**

```text
【会话开场】
1. 拉取最新 main：`git fetch origin main`，确认新分支基于 `origin/main`。
2. 阅读 docs/PROGRESS.md 的状态表和最新交接记录；上一个任务或分片的 PR 未合入 main 时，停止并告诉用户。
3. 阅读 docs/HANDOFF.md、docs/interfaces/、与当前任务相关的需求和实现方案章节。
4. 从最新 main 创建分支 `feature/T71-part2`；本任务的下一分片从 PROGRESS.md 的“下一步”继续。

继续探针项目任务 T71（性能调优）的下一轮。
按计划执行本轮：每次只改一个变量，记录“改动 → 测试条件 → 结果”。先读 docs/PROGRESS.md 最新交接记录和 docs/reports/ 下 T71 报告里的下一步。

【会话收尾】
1. x86 与鲲鹏两边都运行 `tools/ci_local.sh`，结果均须为 0 FAIL；把两边汇总贴进 PR 描述。
2. 在同一个 PR 中更新 docs/PROGRESS.md 的状态行，并在“交接记录”顶部写明完成内容、未完成事项、接口变更申请和下一步。
3. 创建目标为 main 的 PR；不得自行合并。等待评审与用户合并后，再开下一个会话。
4. 回复用户 PR 链接、完成与验证摘要，以及下一个任务 ID 和提示词位置。
```

# 序列外：阶段 7 之后

## T3B 工控协议（阶段 7 之后）

| 串行序号 | 前一任务 | 当前任务 | 后一任务 | 依赖 | 会话数 | 分支 |
|---|---|---|---|---|---|---|
| 序列外（阶段 7 之后） | — | T3B | — | T11 | 2~3 | `feature/T3B-part1` |

**提示词（第 1 个会话）：**

```text
【会话开场】
1. 拉取最新 main：`git fetch origin main`，确认新分支基于 `origin/main`。
2. 阅读 docs/PROGRESS.md 的状态表和最新交接记录；上一个任务或分片的 PR 未合入 main 时，停止并告诉用户。
3. 阅读 docs/HANDOFF.md、docs/interfaces/、与当前任务相关的需求和实现方案章节。
4. 从最新 main 创建分支 `feature/T3B-part1`；本任务的下一分片从 PROGRESS.md 的“下一步”继续。

你负责探针项目的任务 T3B：工控协议。

【项目背景】
你在参与"网络安全探针设备"的开发。这是商用闭源产品，旁路接入 100G 链路，完成收包、会话管理、协议解析、威胁检测、报文存储和可视化。
- 硬件：鲲鹏 920（ARM，2×48 核，2 个 NUMA，256GB 内存，openEuler 24.03，hns3 100G 网卡）和 x86 服务器，两种架构都要支持。
- 软件版本：DPDK 24.11 LTS（鲲鹏实装 24.11.3）；nDPI 6.0（LGPLv3，只允许动态链接）。
- 架构：数据面是自研 DPDK 程序（C11），每个 NUMA 运行一个独立实例；处理流程拆成统一接口的阶段，同一套代码支持 RTC（默认）和 pipeline 两类调度模式；控制面和 Web 后端用 Go，前端用 Vue3；离线处理（probe-offline）部署在 x86 上。
- 开发方式：按 docs/PROGRESS.md 的顺序逐个串行开发，每个会话完成一个任务或任务分片，通过 docs/HANDOFF.md 和 docs/PROGRESS.md 衔接。Web 暂缓，等待用户恢复；阶段 1 的四个 PR 合入 main 并冻结 T11/T12 后，才启动数据面序列。

【仓库与分支】
代码仓库：https://github.com/dayao307/probe
分支：feature/T3B-part1。

必读文档：
- docs/需求文档.md：3.7 协议解析与元数据提取
- docs/实现方案.md：3.9 应用识别与协议解析
- docs/任务拆解.md：T3B 任务卡片、"质量门禁"一章
- 公共接口（只读）：dp/include/*.h、schema/fields.yaml

【任务范围】
Modbus/TCP、S7comm、DNP3、IEC 104、OPC UA、EtherNet/IP

【依赖】
T11。依赖的模块未合入时，按公共接口写桩或 mock。

【交付物】
dp/proto/modbus、s7comm、dnp3、iec104、opcua、enip 源码；单元测试；libFuzzer harness；tests/pcap/ 对应协议的期望输出（JSON）；README.md

【验收标准】
满足"解析器统一要求"；关键字段准确率 ≥ 99%（与期望输出比对）；单会话上下文内存与单包处理耗时在 README 中给出

【状态提醒】
本任务不进入主序列，须等阶段 7 完成后再启动。

【补充说明】
P2 优先级，阶段 7 之后再启动。字段重点：功能码、寄存器/点位地址、读写操作类型、异常码。

【分会话安排】
本任务计划分 3 个会话完成：
1. Modbus/TCP、S7comm、DNP3
2. IEC 60870-5-104、EtherNet/IP（CIP）
3. OPC UA（二进制协议）
每个会话只完成一个可独立合并的部分，使用 feature/<TID>-partN 分支；本会话完成第 1 部分后更新 PROGRESS.md 的下一步，PR 合入后再开下一会话。

【C 数据面约束】
- C11 + DPDK 24.11 LTS，meson 构建。x86_64 和 aarch64 都要编译通过，编译选项 -Wall -Wextra -Werror。没有 ARM 机器时用交叉编译 + qemu-user 运行单测。
- 热路径（Worker 逐包处理）禁止 malloc/free、锁、系统调用和日志打印。内存从 T11 定义的内存池或大页预分配；所有表和缓存都有容量上限，到达上限时走降级路径并计数，不能崩溃或无限增长。
- 跨核共享数据只用 C11 __atomic（acquire/release）或 DPDK 封装的原子接口，不能依赖 x86 的强内存序（鲲鹏是弱内存序）。结构体用 __rte_cache_aligned，热字段集中在第一个缓存行。
- 所有长度、偏移和计数使用前都做边界检查，禁止没有上限的循环和递归。
- 代码按 T11 的阶段接口（dp_stage）组织，不假设前后阶段在同一个核上运行（数据面同时支持 RTC 和 pipeline 调度）；只修改本阶段归属的会话字段，阶段之间只通过 pkt_meta 和会话指针传递数据。
- 多模和正则匹配一律通过 mpm_* 接口调用，不直接调用 Hyperscan/Vectorscan（T41 除外）。
- 测试要求：cmocka 单测；PCAP 回归（tests/pcap/ 输入 → JSON 期望输出逐字段比对）；ASan/UBSan；处理外部输入的代码必须有 libFuzzer harness；热路径代码附微基准（输出 ns/包 或 Gbps）。

【解析器统一要求】
- 实现 dp/include/proto_parser.h 中的 proto_parser 接口（probe / session_init / parse / gap / session_free / buffers），并在解析器注册表中注册。
- 流式解析：数据可能在任意字节处被切开，跨包状态保存在会话上下文中；上下文大小固定，从内存池分配。收到 gap() 回调后要能重新同步或安全放弃本会话的解析。
- 按需求文档 3.16 节"话单生成规则"输出协议话单：每个事务一条，带 txn_seq 和 txn_state；会话结束时冲刷未完成事务；每会话事务表有上限，满时最旧事务提前输出并计数；字段按附录 A.4。
- 字段截断长度可配置；输出字段名与 schema/fields.yaml 一致；按 T11 的检测缓冲区接口暴露数据供检测引擎使用。
- 回归用例覆盖 tests/pcap/ 下对应协议的全部样本，样本不足时补充（只用可再分发的公开样本或自己构造的报文，记录来源）。
- libFuzzer 连续运行 1 小时无崩溃、无 ASan/UBSan 报错。

【通用规则】
- 先读必读文档和公共接口，再动手。直接执行，不需要等我确认计划；文档没写清的地方按最合理的方式实现，并记录到 README 的"设计决策"一节。
- 每次只做当前任务或分片，不并行开发其他任务。只修改本任务负责的目录。不得修改 dp/include/、schema/ 下的公共接口；接口不够用时，在 docs/interface-change/T3B-短说明.md 写变更申请（原因、建议改法、影响的模块），代码里先用本模块内的适配层过渡。
- 依赖的模块还没合入时，按公共接口写桩或 mock，不要去实现别的任务的模块。
- 不得拷贝或链接 GPL 代码（Suricata、Wireshark/tshark、Linux 内核等），只能参考公开协议规范或 RFC 自行实现。新增第三方依赖要在 README 列出名称、版本和许可证，只允许 BSD/MIT/Apache/ISC，LGPL 必须动态链接。
- 代码注释、README、提交信息使用中文。
- 结束前必须做到：
  1. docs/任务拆解.md 中"质量门禁 / CI 必过项"在本地全部通过；
  2. 在 dp/proto/modbus、s7comm、dnp3、iec104、opcua、enip 的 README.md 写清设计说明、已知限制、与需求编号的对照，以及进度记录（已完成、未完成、下一步）；
  3. 提交到本任务分支并创建 PR（仓库没有配置远程时只在本地提交）；
  4. 按提示词末尾的“会话收尾”更新 PROGRESS.md、创建 PR 并回复总结。

【会话收尾】
1. x86 与鲲鹏两边都运行 `tools/ci_local.sh`，结果均须为 0 FAIL；把两边汇总贴进 PR 描述。
2. 在同一个 PR 中更新 docs/PROGRESS.md 的状态行，并在“交接记录”顶部写明完成内容、未完成事项、接口变更申请和下一步。
3. 创建目标为 main 的 PR；不得自行合并。等待评审与用户合并后，再开下一个会话。
4. 回复用户 PR 链接、完成与验证摘要，以及下一个任务 ID 和提示词位置。
```

**续接提示词（第 2 个会话）：**

```text
【会话开场】
1. 拉取最新 main：`git fetch origin main`，确认新分支基于 `origin/main`。
2. 阅读 docs/PROGRESS.md 的状态表和最新交接记录；上一个任务或分片的 PR 未合入 main 时，停止并告诉用户。
3. 阅读 docs/HANDOFF.md、docs/interfaces/、与当前任务相关的需求和实现方案章节。
4. 从最新 main 创建分支 `feature/T3B-part2`；本任务的下一分片从 PROGRESS.md 的“下一步”继续。

继续探针项目任务 T3B（工控协议）的第 2 部分：IEC 60870-5-104、EtherNet/IP（CIP）
代码仓库：https://github.com/dayao307/probe。

本会话只做第 2 部分。先从 docs/PROGRESS.md 最新交接记录的“下一步”继续，并阅读 docs/AI开发提示词.md 中 T3B 一节、dp/proto/modbus、s7comm、dnp3、iec104、opcua、enip 的 README 进度和相关公共接口。

【会话收尾】
1. x86 与鲲鹏两边都运行 `tools/ci_local.sh`，结果均须为 0 FAIL；把两边汇总贴进 PR 描述。
2. 在同一个 PR 中更新 docs/PROGRESS.md 的状态行，并在“交接记录”顶部写明完成内容、未完成事项、接口变更申请和下一步。
3. 创建目标为 main 的 PR；不得自行合并。等待评审与用户合并后，再开下一个会话。
4. 回复用户 PR 链接、完成与验证摘要，以及下一个任务 ID 和提示词位置。
```

**续接提示词（第 3 个会话）：**

```text
【会话开场】
1. 拉取最新 main：`git fetch origin main`，确认新分支基于 `origin/main`。
2. 阅读 docs/PROGRESS.md 的状态表和最新交接记录；上一个任务或分片的 PR 未合入 main 时，停止并告诉用户。
3. 阅读 docs/HANDOFF.md、docs/interfaces/、与当前任务相关的需求和实现方案章节。
4. 从最新 main 创建分支 `feature/T3B-part3`；本任务的下一分片从 PROGRESS.md 的“下一步”继续。

继续探针项目任务 T3B（工控协议）的第 3 部分：OPC UA（二进制协议）
代码仓库：https://github.com/dayao307/probe。

本会话只做第 3 部分。先从 docs/PROGRESS.md 最新交接记录的“下一步”继续，并阅读 docs/AI开发提示词.md 中 T3B 一节、dp/proto/modbus、s7comm、dnp3、iec104、opcua、enip 的 README 进度和相关公共接口。

【会话收尾】
1. x86 与鲲鹏两边都运行 `tools/ci_local.sh`，结果均须为 0 FAIL；把两边汇总贴进 PR 描述。
2. 在同一个 PR 中更新 docs/PROGRESS.md 的状态行，并在“交接记录”顶部写明完成内容、未完成事项、接口变更申请和下一步。
3. 创建目标为 main 的 PR；不得自行合并。等待评审与用户合并后，再开下一个会话。
4. 回复用户 PR 链接、完成与验证摘要，以及下一个任务 ID 和提示词位置。
```

# 通用提示词

## 返工提示词（CI 失败或审查意见）

```text
继续当前任务或分片的返工。

代码仓库：https://github.com/dayao307/probe。任务、分支和 PR 信息从 docs/PROGRESS.md 的状态行及最新交接记录读取。

先阅读 docs/HANDOFF.md、docs/PROGRESS.md 和 docs/AI开发提示词.md 中当前任务一节（约束全部照常适用），然后处理下列问题：
在此逐条粘贴 CI 失败日志关键内容或 PR 审查意见。

要求：
- 逐条修复，每条问题在最后的回复中说明"原因 → 修改 → 验证方式"；
- 不要顺带做与这些问题无关的重构；
- 遵循串行会话流程；前一个任务的 PR 未合入时停止，不切换到后续任务；
- 修复后按 docs/HANDOFF.md 要求运行两架构门禁，推送到同一分支，并在同一个 PR 更新 docs/PROGRESS.md。
```

## 代码审查提示词（让另一个 AI 会话审查 PR）

```text
请审查探针项目的一个 PR，只审查、不修改代码。

代码仓库：https://github.com/dayao307/probe。PR 和对应任务从 docs/PROGRESS.md 的状态行及最新交接记录读取。

先阅读：
- docs/HANDOFF.md、docs/PROGRESS.md 和 docs/AI开发提示词.md 中当前任务一节（任务范围、约束、验收标准）；
- docs/任务拆解.md 的"质量门禁"和"人工审核清单"；
- 公共接口 dp/include/*.h、schema/。

重点检查：
1. 是否完成任务范围和验收标准中的每一项，有无遗漏；
2. 数据面热路径有无 malloc、锁、系统调用、日志打印；
3. 边界检查：所有长度、偏移、嵌套深度、循环次数是否有上限（解析器重点看）；
4. 跨核共享数据的内存序是否正确（ARM 弱内存序），RCU 发布与回收顺序是否正确；
5. 是否私自修改了公共接口，是否拷贝或链接了 GPL 代码；
6. 测试是否真的覆盖了关键路径和异常输入，期望输出是否合理。

输出：按"严重 / 一般 / 建议"三级列出问题，每条给出文件和行号、问题描述和修改建议；最后给出"可以合入 / 修改后合入 / 不建议合入"的结论。
```

## 接口变更评审提示词

```text
请处理探针项目的公共接口变更申请。

代码仓库：https://github.com/dayao307/probe。变更申请文件从 docs/interface-change/ 目录和 PROGRESS.md 最新交接记录读取。

步骤：
1. 阅读申请、相关公共接口（dp/include/*.h、schema/）和受影响模块的代码；
2. 判断是否必须修改公共接口，能否用更小的改动或在模块内解决；
3. 如果同意：从最新 main 拉出独立分支 `feature/interface-change-summary`，修改公共接口和生成代码，保证向后兼容或同步修改所有已合入的调用方，完成门禁后创建 PR；不要自行合并；
4. 在申请文件末尾写明结论（同意 / 修改后同意 / 拒绝）和理由，并列出需要同步修改的任务编号。

最后回复：结论、改动摘要、需要通知的任务列表。
```
