# dp/core — 数据面核心（T20 第 1 部分）

本目录同时包含 T11 的公共接口最小实现（`config.c`、`flow.c`、`stats.c` 等）与 T20 新增的
数据面骨架。本 README 只描述 T20 部分。

## 设计说明

| 文件 | 职责 |
|------|------|
| `dp_conf.{h,c}` | 扁平 `key = value` 配置解析与校验（启动期，非热路径） |
| `dp_eal.{h,c}` | 按 NUMA 实例组装 EAL 参数并调用 `rte_eal_init` |
| `dp_lcore.{h,c}` | 按调度模式把 lcore 划分为 RTC Worker / RX / Worker / 会话 / 检测角色 |
| `dp_rtc.{h,c}` | RTC Worker 主循环、内建计数阶段 `dp_count_stage` |
| `dp_stage.c` | `dp_stage_run_rtc`：按 `dp_stage` 数组依次调用，批量 ≤ 32（T11 接口，T20 加快速路径） |
| `main/probe_dp.c` | `probe-dp` 主程序：配置 → EAL → mbuf 池 → 端口 → Worker → 退出汇总 JSON |

### 启动流程

1. `probe-dp -c <文件> [-s key=value]...`：先读文件，再按顺序应用 `-s` 覆盖，最后统一校验。文件读取或解析失败时直接退出（不被 `-s` 掩盖）；net_pcap 口出现读错误（ierrors > 0，如截断 PCAP）时以非零码退出。
2. `dp_lcore_plan_build` 规划角色；当前只接受 `rtc`，`pipeline2/pipeline3` 的规划已实现但启动时报错退出（第 2 部分实现）。
3. `dp_eal_init`：`--file-prefix`（默认 `probe-dp<instance.id>`）、`--main-lcore`、`-l`、
   `--socket-mem/--socket-limit`（只在实例 NUMA 上分配大页）、PCI 口 `-a`，PCAP 口 `--no-pci --vdev net_pcap_i<实例>p<口>,rx_pcap=<文件>`。
   初始化后核对每个 Worker lcore 已启用且位于实例 NUMA（`instance.numa_strict=1` 时）。
4. mbuf 池：`port.mbufs` 个，私有区 `PKT_META_PRIV_SIZE`（128 B，承载 `pkt_meta`），数据区 `RTE_MBUF_DEFAULT_BUF_SIZE`；Jumbo 帧靠多段 mbuf 承载。
5. `dp/io` 配置端口；双口时读回 RSS key 与 RETA 比较，不一致拒绝启动。
6. 每个 Worker 轮询同一队列号在全部端口上的 RX 队列（双口同队列号 → 同核，满足 DP-IN-07 双向同核）。
7. 管理线程每 10 ms 检查：信号、`run.duration_s` 到期、全部 Worker 结束；随后置原子停止标志（release），等待 Worker，打印汇总 JSON。

### RTC 主循环（热路径）

- `rte_eth_rx_burst(burst ≤ 32)` → 每 burst 读一次 TSC 作为软件时间戳 → 初始化 `pkt_meta`（端口、队列、时间戳）→ `dp_stage_run_rtc` → 统计 → `rte_pktmbuf_free_bulk`。
- 无 malloc/free、锁、系统调用和日志；所有数组为固定 32 项栈数组。
- 停止标志与 `finished` 标志用 C11 acquire/release，不依赖 x86 强内存序。
- 离线（PCAP）模式：所有口连续空闲超过 `run.offline_idle_ms` 即视为读完退出；在线模式常驻直到信号。
- 阶段返回错误时整批计入 `DP_STAT_DROPS` 与 `stage_errors`，Worker 不中断。

### 计数阶段与摘要

`dp_count_stage` 统计包数、字节、段数，并把每包 `CRC32C(按段) ^ 长度` 累加（模 2^64）。
加法与顺序和核划分无关，第 2 部分三模式一致性比对直接复用；段遍历上限 `DP_RTC_MAX_SEGS=64`，超限计 `truncated`。

### dp_stage_run_rtc 快速路径

原实现每一轮都扫描整批并按目标阶段重新分组，线性流水线下也付出逐包状态开销。现在分三层：

1. 内联快速路径 `dp_stage_run_rtc_trusted`（`dp_stage_internal.h`，dp/core 内部）：参数与阶段数组在 Worker
   初始化时校验一次，热路径不再逐阶段、逐包检查；按 8 字节字判断 `next[]` 是否“全部继续”，全部继续时不压缩、
   不建逐包状态，并与 `dp_rtc_process_burst`（同为头文件内联）共用栈帧。
2. 非内联慢路径 `dp_stage_rtc_decide_slow`：某阶段出现 DROP 时原地压缩存活报文后继续线性前进。
3. 通用循环：首次出现 `DP_NEXT_STAGE` 跳转时按原规则重建逐包状态后转入，调用顺序与批次组成不变。

公开的 `dp_stage_run_rtc` 保留完整参数检查后调用同一快速路径（`test_stage`、`test_dp_stage_fastpath` 覆盖语义）。
鲲鹏 perf 显示调度层开销主要来自跨编译单元调用的寄存器保存、结果结构往返和逐包检查，内联与校验前移后
64 B 报文调度开销由约 4%~6% 降至约 2%~2.9%。

## 设计决策

- 配置用扁平 `key = value`（与 T11 `config.c` 风格一致），每行 ≤ 512 B、≤ 1024 行，未知键报错，便于 CI 与 `-s` 覆盖；控制面 YAML 到该格式的转换留给第 3 部分管理接口。
- `eal.no_huge=1` 仅用于 CI/开发机：`--no-huge` 隐含 legacy 内存，与 `--in-memory` 互斥，此时自动改用 `--no-shconf`。
- 网卡不支持 RSS（如 `net_pcap`）时只允许单队列，多核分发交给 pipeline2 软件对称哈希（第 2 部分）。
- 软件时间戳按 burst 取一次 TSC（hns3 无硬件 RX 时间戳，T02 记录），纳秒换算由 `pkt_tsc_to_ns` 完成。
- 主 lcore 只做管理，不承担 Worker；`eal.lcores` 中不得包含 `eal.main_lcore`。

## 配置项

| 键 | 默认 | 说明 |
|----|------|------|
| `instance.id` / `instance.numa` / `instance.numa_strict` | 0 / 0 / 1 | 实例号、NUMA、是否强制 NUMA 归属 |
| `dataplane.sched_mode` | `rtc` | `rtc`/`pipeline2`/`pipeline3` |
| `dataplane.burst` | 32 | 4~32（hns3 等向量收包把请求数向下取整到 4 的倍数） |
| `dataplane.pipeline2.rx_lcores` 等 | 4 / 4,14,13 | pipeline 核划分（第 2 部分使用） |
| `dataplane.ring_size` / `ring_high_watermark` | 4096 / 80% | 第 2 部分使用 |
| `eal.main_lcore` / `eal.lcores` | 10 / `17-47` | 实现方案 3.2 节 NUMA0 规划 |
| `eal.memory_mb` / `eal.no_huge` / `eal.in_memory` / `eal.file_prefix` | 0 / 0 / 0 / 自动 | EAL 内存与隔离 |
| `port.N.pci` / `port.N.pcap` | — | N ∈ {0,1}，同一实例不得混用；PCI 短地址 `bb:dd.f` 自动补全为 `0000:bb:dd.f` |
| `port.mtu` / `port.rx_desc` / `port.mbufs` / `port.mbuf_cache` | 9600 / 4096 / 2097151 / 256 | 端口与 mbuf 池 |
| `run.offline_idle_ms` / `run.duration_s` | 200 / 0 | 离线空闲退出、最长运行时间（0 不限） |

## 需求对照

| 需求 | 本部分实现 |
|------|-----------|
| DP-IN-03 Jumbo ≥ 9600 | MTU 9600 + 多段 mbuf；net_pcap 回归含 9600 B 帧，校验 `segments > packets` |
| DP-IN-05 时间戳 | 无硬件时间戳时每 burst 软件 TSC（`DP_PORT_FB_SW_TIMESTAMP`） |
| DP-IN-06 元信息 | `pkt_meta.port_id/queue_id/timestamp_tsc` 由 RTC 层填写 |
| DP-IN-07 采集口聚合 | 双口相同对称 key 与 RETA，同队列号同核，启动时读回校验 |
| DP-REL-03 内存上限 | 配置行数/长度、lcore、端口、描述符、mbuf 数均有上限 |
| DP-REL-04 丢包可观测 | 汇总 `imissed/ierrors/rx_nombuf/drops/stage_errors` |
| DP-REL-07 线程模型可配置 | `dataplane.sched_mode` 启动选择；RTC 已实现，pipeline 角色规划已实现 |
| DP-IF-01~04 | 第 3 部分（RCU 切换、管理线程）与第 4 部分（probe-cli） |

## 测试

- cmocka：`test_dp_conf`、`test_dp_eal_lcore`、`test_dp_rtc`、`test_dp_stage_fastpath`（及 T11 的 `test_stage`）。
- libFuzzer：`fuzz-conf`（配置文本 → 校验 → EAL 参数 / lcore 规划），种子 `tests/fuzz/corpus-conf/`。
- net_pcap 端到端：`tests/netpcap/run.py`，对 `tests/pcap` 全部样本比对包数、字节、CRC32C 摘要与端口计数，另含双口同源、Jumbo 多段两项。
- 微基准：`build/native/tests/bench/bench-rtc`，基线与 RTC 按 burst 交替执行、只计处理段周期，9 轮取开销中位数，输出 ns/包，> 3% 判失败（x86 VM 实测约 0%~1.2%，鲲鹏 64 B 约 1.9%~2.9%，距门限余量较小）。计时用 `rte_rdtsc_precise`；环境变量 `PROBE_BENCH_LCORE` 可指定运行核（默认 lcore 0）。

## 已知限制

- 只实现 RTC；`pipeline2/pipeline3` 启动即报错退出。
- 无管理线程/Unix Socket/心跳、无 RCU 配置热切换、无过载状态机（第 3、4 部分）。
- 计数阶段是占位业务阶段，后续由 T21 起的会话/解析阶段替换或串接。
- 真实 hns3 双口 RSS/RETA 只在 T02 记录的能力上做了规划单测，需在鲲鹏网卡上做一次上线验证。

## 进度

- 已完成：配置、EAL/NUMA 实例、lcore 角色、端口配置、net_pcap、RTC 调度与快速路径、单测/fuzz/回归/微基准。
- 未完成：pipeline2/3、ring、反压、QSBR、三模式一致性；RCU、管理线程；过载降级、probe-cli。
- 下一步：T20 第 2 部分（pipeline 调度）。

## 新增依赖

无。仅使用已登记的 DPDK 24.11（BSD-3-Clause）及其 `net_pcap` PMD（依赖 libpcap，BSD-3-Clause，动态链接）。
