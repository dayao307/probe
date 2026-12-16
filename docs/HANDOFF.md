# 新会话起步手册

本手册与 `docs/PROGRESS.md` 是会话之间唯一的衔接依据。任务按 `docs/任务拆解.md` 的“串行开发顺序（权威）”逐个推进；每个任务或分片完成后，先评审并合并 PR，再开下一个会话。

## 当前交接：T71 第 2 分片

- **完成**：`feature/T71-part2` 完成 79 新版三模式、流表容量和热点单变量复测；保留 RTC / 31 Worker / 默认每核 1024。4096 在修复后 IMIX 消除淘汰且 RX +5.2%，但 64B RX 约 −35%，不全局扩容。FTP 延迟分配有收益；单项检测匹配减少清零，吞吐未见可测变化。
- **原始数据**：79 `/home/probe-t71p2/results/{r3-modes3,r3-capacity,r3-perf,r3-retest,r3-retest-cap}`。条件与指标见 [T71 第 2 轮报告](reports/T71-性能调优报告.md#第-2-轮三模式容量与热点)；64B 实际发端每口约 42 Mpps，未到线速；不要重启 70 TRex，不跨主机对齐时钟。
- **未完成**：ARM 完整门禁结果待核对；x86 完整门禁及真机待环境，VM 仅为参考。未完成其他核划分及 §3.12 / 第 6 章的正式性能、24 小时稳定性验收。
- **接口变更申请**：无；未改 `dp/include/` 或 schema。
- **下一步**：本分片合入后从最新 `main` 开 `feature/T71-part3`。先查容量的缓存效应（`perf stat`，可用时补 `perf c2c`），再逐项优化 `detect_process` / `detect_context`、TFTP 首包预判、Worker 数、内存和规则分级；最后验证 24 小时稳定性。

## 上一交接：T71 第 1 分片

- **完成**：`feature/T71-part1` 已完成 ARM r1/r1d：1518B 接近双口线速、三模式基线、逐核分布、最小规则对照和 perf 诊断。修复跨机时钟偏差导致的窗口错配和 release 编译告警；`a7c2879` 启用 testpmd UDP RSS 并采集 NIC 扩展计数，`d6e0719` 只改生产入口批量取票。详见 [T71 报告](reports/T71-性能调优报告.md) 和 VM 原始数据 `/home/ubuntu/t71-results/{r1,r1d}`。
- **r2 实测**：T02 双口 UDP RSS 复测完成，各口 31 个活跃 RX 队列；RTC 批量取票后 IMIX 50G / 64B 双口分别达 9.47 / 14.56 Mpps，IMIX 10G 零 `imissed`，但有序拒票仍多。ARM 原始数据 `/home/probe-t71p1/results/r2`，VM 归档 `/home/ubuntu/t71-results/r2`。
- **未完成**：ARM 原生门禁在跑，新版 pipeline2/3 未复测，默认暂维持 RTC / 31 Worker；未做正式性能与 24 小时验收，x86 真机暂不验证。第 1 分片进行中，PR 待评审（尚未创建）。
- **接口变更申请**：无；未改 `dp/include/` 或 schema。
- **下一步**：`feature/T71-part2` 首先用新版复测 pipeline2/3，与 RTC 同条件对照后再定默认模式/核划分。随后补流表 `created/evicted/expired` 计数并做容量 A/B，再单独验证 TFTP 首包预判、检测 L4 预筛、Worker 数、内存参数与规则分级。

## 历史交接：T70 第 2 分片

- `feature/T70-e2e-part2` 的生产链路实现完成，三种调度的 T13 全清单与 ClickHouse 逐列比对已通过。[PR #72](https://github.com/dayao307/probe/pull/72) 的六项评审问题已修复，详见 [修复及验收边界](reports/T70-端到端集成.md#第-2-分片评审修复)。
- 本地 `tools/ci_local.sh`：x86 在 `c8d2105` 上通过 37、跳过 5、失败 0；鲲鹏 79 在最终代码提交 `e072220` 上通过 36、跳过 3、失败 0；均退出码 0。`e072220` 的 GitHub x86_64 重跑和 Devin Review 通过，GitHub kunpeng 检查跳过。详见 [最新交接记录](PROGRESS.md#交接记录最新在最上)。
- 第 2 分片已满足合入门禁；PR #72 一次性合入 `main` 后，再按 [T72 第 1 分片提示词](AI开发提示词.md#t72-模糊测试与稳定性) 开始下一任务；此前不启动 T72。

## 开场必做清单

1. 拉取 `main`：`git fetch origin main`，新任务分支必须从最新 `origin/main` 创建。
2. 阅读 `docs/PROGRESS.md` 的状态表和最新交接记录。上一个任务的 PR 尚未合入 `main` 时，停止开发并告诉用户，不要开始下一任务。
3. 阅读 `docs/interfaces/`、本任务相关的需求文档和实现方案章节，以及任务对应的提示词。
4. 创建分支：单会话任务使用 `feature/<TID>-<slug>`；多会话任务的每个独立分片使用 `feature/<TID>-partN`。下一分片按 PROGRESS.md 最新交接记录中的“下一步”继续。

## 环境事实

- x86：会话 VM，Ubuntu 22.04。
- 鲲鹏：openEuler 24.03 SP1；DPDK 24.11.3 安装在 `/usr/local`；依赖在 `/opt/probe-deps`；Go 在 `/usr/local/go`；golangci-lint 在 `/root/go/bin`。
- 鲲鹏 hns3 四口已绑定 `vfio-pci`；T71 已验证 .70 的 `7d:00.0/.1` 接至 .79 的 NUMA1 `bd:00.0/.1`，其余口不要改动。
- 不要修改内核启动参数，不要重启机器。

## 鲲鹏接入与代码传输

用户在鲲鹏上运行 `devin connect` 后，会话即可使用本地机器工具。鲲鹏访问 GitHub 带宽仅约 20~60 KB/s，代码一律用 git bundle 并通过 `local_copy` 传输，不要在鲲鹏上直接克隆或拉取 GitHub 仓库。

VM 端：

```sh
git bundle create ~/probe.bundle origin/<branch>
```

使用 `local_copy` 将 `~/probe.bundle` 传到鲲鹏的 `/root/probe-setup/probe.bundle`。

鲲鹏端：

```sh
cd /root/probe-setup
rm -rf probe
git init -q probe
cd probe
git fetch -q ../probe.bundle 'refs/remotes/origin/<branch>:refs/heads/work'
git checkout -q work
env PATH=/root/go/bin:/usr/local/go/bin:$PATH ./tools/ci_local.sh
```

以上是已验证的传输和门禁命令序列。完成验证后，把 x86 与鲲鹏的门禁汇总都写入 PR 描述。

## 已知坑

- 鲲鹏上的 DPDK 将 `RTE_CACHE_LINE_SIZE` 定义为 128；固定尺寸结构必须在鲲鹏原生验证。
- 鲲鹏 ASan 二进制退出时，LSan 每个测试约多耗时 5 秒；Meson 测试需设置较长超时。
- clang-format 基准版本为 17.0.6；VM 自带版本为 14。
- 鲲鹏有 protoc 25.1，但没有 `clickhouse-local`。
- 鲲鹏 DPDK 24.11.3 原先构建时缺 libpcap，T20 已在 `/root/dpdk_n/dpdk-stable-24.11.3` 按原选项加 pcap 重建并安装（`/usr/local/lib64/librte_net_pcap.so`）；若重装 DPDK，须先装 libpcap-devel，否则 net_pcap 门禁失败。
- DPDK EAL：`--no-huge` 隐含 legacy 内存，与 `--in-memory` 互斥；`probe-dp` 在 `eal.no_huge=1` 时改用 `--no-shconf`。
- 近期任务在鲲鹏 `/home/probe-<任务>` 各自保留检出目录（`/root/probe-setup/probe` 含旧会话未提交改动，不要删除）。可从上一任务目录 `git clone` 新目录，再用 `git bundle create ~/inc.bundle <鲲鹏已有的 main 提交>..<branch>` 生成的增量 bundle（约百 KB）`git fetch`；`local_copy` 大文件时审批容易超时，增量 bundle 更可靠。
- 鲲鹏仓库 `/root/probe-setup/probe` 没有远程；单个提交区间的 bundle 依赖鲲鹏已有的 main 提交，鲲鹏侧落后时需打包完整历史（`git bundle create ~/probe.bundle <branch> main`）。

## 门禁

GitHub Actions 当前未启用。每个任务必须在 x86 和鲲鹏两边都运行 `tools/ci_local.sh`，两边结果均为 0 FAIL，并将两边汇总贴进 PR 描述。不得以 Actions 状态代替本地门禁。

## 开发规则

- 不得擅自修改公共接口；需要修改时，先在 `docs/interface-change/` 提交接口变更申请并等待评审。
- Suricata 只能作为独立进程使用，不得链接或拷贝其代码。
- nDPI 只能动态链接。
- 不得 force push，不得自行合并 PR。
- 提交信息使用中文。

## 收尾必做清单

1. x86 和鲲鹏两边的 `tools/ci_local.sh` 均通过，且均为 0 FAIL。
2. 在同一个 PR 中更新 `docs/PROGRESS.md`：更新状态行，并在“交接记录”顶部增加本会话记录。
3. 创建目标为 `main` 的 PR；等待评审和用户合并，不要自行合并。
4. 回复用户 PR 链接、完成与验证摘要，以及“下一个任务 ID 及其提示词位置”。
