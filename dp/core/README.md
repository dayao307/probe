# dp/core — 数据面核心（T20 第 1~2 部分）

本目录同时包含 T11 的公共接口最小实现（`config.c`、`flow.c`、`stats.c` 等）与 T20 新增的
数据面骨架。本 README 只描述 T20 部分。

## 设计说明

| 文件 | 职责 |
|------|------|
| `dp_conf.{h,c}` | 扁平 `key = value` 配置解析与校验（启动期，非热路径） |
| `dp_eal.{h,c}` | 按 NUMA 实例组装 EAL 参数并调用 `rte_eal_init` |
| `dp_lcore.{h,c}` | 按调度模式把 lcore 划分为 RTC Worker / RX / Worker / 会话 / 检测角色 |
| `dp_rtc.{h,c}` | RTC Worker 主循环、内建计数阶段 `dp_count_stage`（`ctx->user_data` 指向 `dp_count_state`） |
| `dp_pipeline.{h,c}` | pipeline2/pipeline3：级间 SPSC `rte_ring` 矩阵、按哈希分发、水位与 ring 满策略、在途计数、QSBR 静默点 |
| `dp_symhash.{h,c}` | 软件对称哈希（五元组排序后 CRC32C，VLAN/分片/IPv6/非 IP 处理），pipeline RX 级阶段 |
| `dp_reclaim.{h,c}` | QSBR 延迟回收 FIFO 与 `dp_flow_retire`（在途计数归零 → CLOSED → 宽限期后回调） |
| `dp_stage.c` | `dp_stage_run_rtc`：按 `dp_stage` 数组依次调用，批量 ≤ 32（T11 接口，T20 加快速路径） |
| `main/probe_dp.c` | `probe-dp` 主程序：配置 → EAL → mbuf 池 → 端口 → Worker → 退出汇总 JSON |

### 启动流程

1. `probe-dp -c <文件> [-s key=value]...`：先读文件，再按顺序应用 `-s` 覆盖，最后统一校验。文件读取或解析失败时直接退出（不被 `-s` 掩盖）；net_pcap 口出现读错误（ierrors > 0，如截断 PCAP）时以非零码退出。
2. `dp_lcore_plan_build` 规划角色；按 `dataplane.sched_mode` 启动 RTC Worker 或 pipeline 各级核（RX 在前，依次 Worker 或 会话/检测）。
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
加法与顺序和核划分无关，三模式一致性比对直接复用；段遍历上限 `DP_RTC_MAX_SEGS=64`，超限计 `truncated`。

### pipeline 调度（第 2 部分）

- **级与核**：级 0 = RX；pipeline2 级 1 = Worker；pipeline3 级 1 = 会话、级 2 = 检测。核按 `dp_lcore_plan` 顺序映射，第 i 个 RX 核轮询各端口的 RX 队列 i。
- **级间 ring**：相邻两级按“生产核 × 消费核”建 SPSC `rte_ring`（`RING_F_SP_ENQ|RING_F_SC_DEQ|RING_F_EXACT_SZ`，容量恰为 `dataplane.ring_size`），每条 ring 只有一个生产者和一个消费者，入队/出队尾指针的 release/acquire 完成 mbuf 所有权交接，不依赖 x86 强内存序。消费核每轮从不同上游 ring 起始轮询，避免饥饿。
- **分发**：RX 级 `dp_symhash_stage` 写 `pkt_meta.symmetric_hash`；级 1 目标 = `hash × n >> 32`；级 2 先对 hash 做一次 CRC32C 混洗再映射，同一会话两个方向固定同一会话核、同一检测核，会话核是唯一修改者。批内按目标分组且组内保持到达顺序。
- **水位与反压**：生产者用入队返回的剩余空间计算占用；≥ `ring_size × ring_high_watermark` 记一次高水位事件，回落到高水位一半以下解除（滞回），`dp_pipeline_pressure()` 供管理线程实时读取，为第 4 部分过载状态机预留。ring 满：`drop` 立即丢弃并计 `DP_STAT_RING_FULL`；`wait` 在 `ring_wait_us` 内自旋重试，超时仍丢弃，绝不无限阻塞上游。`auto`（默认）= net_pcap 离线回放用 `wait`（保证与 RTC 输出一致），PCI 在线口用 `drop`。
- **在途计数**：带 `pkt_meta.flow` 的报文入下一级前 `dp_flow_inflight_acquire`，下一级处理完（转发或释放）后 `dp_flow_inflight_release`；下一跳先加计数、本跳后释放，报文在 pipeline 中始终持有至少一次计数。acquire 失败（会话已关闭）的报文丢弃并计 `flow_closed`。
- **QSBR 延迟回收**：全部 pipeline 核注册到同一 `rte_rcu_qsbr`，每轮轮询后报告静默点，退出前 offline。级 1（会话归属核）各带一个 1024 项 `dp_reclaim_queue`：`dp_flow_retire` 先确保队列有空位，再 CAS inflight 0 → CLOSED，成功后取 QSBR 令牌入队；轮询间隙非阻塞执行已过宽限期的回调（每轮至多 8 个）。不经 `pkt_meta.flow`、只通过共享会话表读会话的检测核由宽限期保护。
- **阶段**：每级独立阶段数组（可为空，会话级暂空待 T22）；跨核只支持 CONTINUE/DROP，`DP_NEXT_STAGE` 跳转计 `stage_errors` 并丢包。
- **退出**：RX 级按停止标志或离线空闲退出；下游级在上游全部 `finished`（release/acquire）后再轮询一遍确认 ring 为空才退出，保证离线回放不丢尾包。`dp_pipeline_free` 清空残留 ring（释放 mbuf 与在途计数）并执行剩余回收。
- **mbuf 核算**：启动时要求 `port.mbufs ≥ ring 总槽位 + RX 描述符 + 各核缓存与批量`，否则拒绝启动，避免 ring 填满后 mbuf 池耗尽导致静默丢包。按最大帧多段 mbuf（9600 B MTU 约 5 段）计算的预算不足时只打印 warning 不拒绝（否则默认 pipeline3 配置无法启动）；持续 Jumbo 流量填满 ring 时的 mbuf 耗尽体现在端口 `rx_nombuf`。
- **汇总 JSON**：pipeline 模式额外输出 `pipeline` 对象：`tiers`、`rings`、`ring_size`、`high_watermark`、`policy`、`rx_packets`、`enqueued`、`ring_full`、`high_events`、`max_used`、`wait_spins`、`flow_closed`、`reclaim_deferred`、`reclaim_done`、`dispatch`（末级每核包数）。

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
| `dataplane.pipeline2.rx_lcores` 等 | 4 / 4,14,13 | pipeline 核划分；pipeline3 三者之和须等于 `eal.lcores` 数 |
| `dataplane.ring_size` / `ring_high_watermark` | 4096 / 80% | 每条级间 ring 容量（64~65536 的 2 的幂）与高水位 |
| `dataplane.ring_full_policy` / `ring_wait_us` | `auto` / 100000 | ring 满策略 `auto`/`drop`/`wait`；`wait` 单次入队最长等待（1~10000000 µs） |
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
| DP-REL-07 线程模型可配置 | `dataplane.sched_mode` 启动选择 RTC / pipeline2 / pipeline3，三模式输出一致（net_pcap 回归比对） |
| DP-IN-07 / 实现方案 3.1 会话同核 | 软件对称哈希 + 级间固定映射，同一会话双向同会话核、同检测核 |
| DP-REL-04 背压可观测 | `ring_full`、`high_events`、`max_used`、`dp_pipeline_pressure()`；ring 满不阻塞上游 |
| 实现方案 3.1 会话生命周期 | 在途计数 + QSBR 延迟回收（`dp_flow_retire`），多核压力单测验证无释放后使用 |
| DP-IF-01~04 | 第 3 部分（RCU 切换、管理线程）与第 4 部分（probe-cli） |

## 测试

- cmocka：`test_dp_conf`、`test_dp_eal_lcore`、`test_dp_rtc`、`test_dp_stage_fastpath`（及 T11 的 `test_stage`）；第 2 部分新增 `test_dp_symhash`（IPv4/IPv6/VLAN/分片/非 IP 对称性与截断）、`test_dp_reclaim`（宽限期、队列满、`dp_flow_retire`）、`test_dp_pipeline`（参数校验、pipeline2 分发同核保序、DROP/WAIT ring 满、pipeline3 在途计数与关闭会话丢包、4 lcore 多核 QSBR 压力：会话核持续创建/关闭会话，检测核经 `pkt_meta.flow` 与共享会话表读取，回收回调写 DEAD 魔数，要求 0 次释放后使用；去掉宽限期检查的变异版本会被该用例检出）。
- libFuzzer：`fuzz-conf`（配置文本 → 校验 → EAL 参数 / lcore 规划），种子 `tests/fuzz/corpus-conf/`。
- net_pcap 端到端：`tests/netpcap/run.py`，对 `tests/pcap` 全部样本比对包数、字节、CRC32C 摘要与端口计数，另含双口同源、Jumbo 多段两项；三模式一致性：生成的 257 会话双向样本、Jumbo 样本与前 8 个 PCAP 分别以 rtc / pipeline2（1 RX + 2 Worker）/ pipeline3（1 RX + 2 会话 + 2 检测）运行，ring 只有 64 项以制造背压，要求 `packets/bytes/segments/digest` 完全一致、`ring_full=0`、多会话样本分发到全部末级核。pipeline2/3 分别需要 4/6 个 CPU，不足时 SKIP。
- 微基准：`build/native/tests/bench/bench-rtc`，基线与 RTC 按 burst 交替执行、只计处理段周期，9 轮取开销中位数，输出 ns/包，> 3% 判失败（x86 VM 实测约 0%~1.2%，鲲鹏 64 B 约 1.9%~2.9%，距门限余量较小）。计时用 `rte_rdtsc_precise`；环境变量 `PROBE_BENCH_LCORE` 可指定运行核（默认 lcore 0）。
- pipeline 微基准：`build/native/tests/bench/bench-pipeline [门限 ns]`，单核内交替执行 RTC、pipeline2（RX 分发 + 一跳 ring）、pipeline3（再加一跳会话级），输出各模式 ns/包与每跳开销中位数，每跳 ≥ 20 ns/包判失败。x86 VM 实测每跳约 4~5 ns/包（64 B 时约为 RTC 的 20%~25%，1500 B 时约 2%）；鲲鹏 920 实测每跳约 11~15 ns/包（64 B 约 28%~36%，1500 B 约 5%~7%），距 20 ns 门限余量约 25%。该基准不含跨核缓存迁移，跨核吞吐需在鲲鹏多核实测。

## 已知限制

- pipeline 跨核只支持 CONTINUE/DROP，阶段跳转留待需要时扩展；阶段 `timer` 回调尚未调度（会话老化定时器随 T22 接入）。
- 高水位只记事件与实时压力，降级动作（采样、跳过检测）属第 4 部分过载状态机。
- 回收队列容量固定 1024 项/会话核，满时 `dp_flow_retire` 返回 `QUEUE_FULL`，会话保持打开待下次老化重试。
- `pipeline` 汇总的 `dispatch` 只统计末级计数阶段；会话级暂无业务阶段。
- 无管理线程/Unix Socket/心跳、无 RCU 配置热切换、无过载状态机（第 3、4 部分）。
- 计数阶段是占位业务阶段，后续由 T21 起的会话/解析阶段替换或串接。
- 真实 hns3 双口 RSS/RETA 只在 T02 记录的能力上做了规划单测，需在鲲鹏网卡上做一次上线验证。

## 进度

- 已完成：配置、EAL/NUMA 实例、lcore 角色、端口配置、net_pcap、RTC 调度与快速路径（第 1 部分）；pipeline2/3、级间 ring、水位与 ring 满策略、软件对称哈希、在途计数、QSBR 延迟回收、三模式一致性回归、pipeline 微基准（第 2 部分）。
- 未完成：RCU 配置热切换、管理线程/Unix Socket、统计汇总、心跳（第 3 部分）；过载状态机、probe-cli（第 4 部分）。
- 下一步：T20 第 3 部分（RCU 配置切换与管理线程）。

## 新增依赖

无。仅使用已登记的 DPDK 24.11（BSD-3-Clause）及其 `net_pcap` PMD（依赖 libpcap，BSD-3-Clause，动态链接）。
