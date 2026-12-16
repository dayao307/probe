# dp/core — 数据面核心（T20、T70）

本目录同时包含 T11 的公共接口最小实现（`config.c`、`flow.c`、`stats.c` 等）与 T20 新增的
数据面骨架，以及 T70 的生产业务链路。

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
| `main/dp_service.{h,c}` | T70：装配业务阶段与每核状态，衔接统一话单准备、ClickHouse、话单文件和停机冲刷 |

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
- `dp_rtc_worker_init_stages` 接收调用方持有的每阶段上下文；初始化、处理和定时器均使用同一阶段上下文。
  轮询在有包和空闲时均按约 1 ms 调度定时器。未设置定时器的核不额外读取 TSC。

### 计数阶段与摘要

`dp_count_stage` 统计包数、字节、段数，并把每包 `CRC32C(按段) ^ 长度` 累加（模 2^64）。
加法与顺序和核划分无关，三模式一致性比对直接复用；段遍历上限 `DP_RTC_MAX_SEGS=64`，超限计 `truncated`。

### pipeline 调度（第 2 部分）

- **级与核**：级 0 = RX；pipeline2 级 1 = Worker；pipeline3 级 1 = 会话、级 2 = 检测。核按 `dp_lcore_plan` 顺序映射，第 i 个 RX 核轮询各端口的 RX 队列 i。
- **级间 ring**：相邻两级按“生产核 × 消费核”建 SPSC `rte_ring`（`RING_F_SP_ENQ|RING_F_SC_DEQ|RING_F_EXACT_SZ`，容量恰为 `dataplane.ring_size`），每条 ring 只有一个生产者和一个消费者，入队/出队尾指针的 release/acquire 完成 mbuf 所有权交接，不依赖 x86 强内存序。消费核每轮从不同上游 ring 起始轮询，避免饥饿。
- **分发**：RX 级 `dp_symhash_stage` 写 `pkt_meta.symmetric_hash`；级 1 目标 = `hash × n >> 32`；级 2 先对 hash 做一次 CRC32C 混洗再映射，同一会话两个方向固定同一会话核、同一检测核，会话核是唯一修改者。批内按目标分组且组内保持到达顺序。
- **水位与反压**：生产者用入队返回的剩余空间计算占用；≥ `ring_size × ring_high_watermark` 记一次高水位事件，回落到高水位一半以下解除（滞回），`dp_pipeline_pressure()` 供管理线程检测过载。ring 满：`drop` 立即丢弃并计 `DP_STAT_RING_FULL`；`wait` 在 `ring_wait_us` 内自旋重试，超时仍丢弃，绝不无限阻塞上游。`auto`（默认）= net_pcap 离线回放用 `wait`（保证与 RTC 输出一致），PCI 在线口用 `drop`。
- **在途计数**：带 `pkt_meta.flow` 的报文入下一级前 `dp_flow_inflight_acquire`，下一级处理完（转发或释放）后 `dp_flow_inflight_release`；下一跳先加计数、本跳后释放，报文在 pipeline 中始终持有至少一次计数。acquire 失败（会话已关闭）的报文丢弃并计 `flow_closed`。
- **QSBR 延迟回收**：全部 pipeline 核注册到同一 `rte_rcu_qsbr`，每轮轮询后报告静默点，退出前 offline。级 1（会话归属核）各带一个 1024 项 `dp_reclaim_queue`：`dp_flow_retire` 先确保队列有空位，再 CAS inflight 0 → CLOSED，成功后取 QSBR 令牌入队；轮询间隙非阻塞执行已过宽限期的回调（每轮至多 8 个）。不经 `pkt_meta.flow`、只通过共享会话表读会话的检测核由宽限期保护。
- **阶段**：每级独立阶段数组（可为空）；跨核只支持 CONTINUE/DROP，`DP_NEXT_STAGE` 跳转计 `stage_errors` 并丢包。
- **上下文与时钟**：`dp_pipeline_params.stage_ctx` 按级和核顺序配置每核的阶段上下文；为兼容既有调用方，未配置的核使用默认上下文。生产轮询按约 1 ms 调度定时器，测试注入用的 `dp_pipe_core_poll_once` 不引入实时时钟。
- **退出**：RX 级按停止标志或离线空闲退出；下游级在上游全部 `finished`（release/acquire）后再轮询一遍确认 ring 为空才退出，保证离线回放不丢尾包。核退出后可先调用 `dp_pipeline_drain` 清空残留 ring、释放在途计数并执行剩余回收，保留队列与 QSBR 供调用方冲刷阶段，之后再调用 `dp_pipeline_free` 销毁调度资源。
- **mbuf 核算**：启动时要求 `port.mbufs ≥ ring 总槽位 + RX 描述符 + 各核缓存与批量`，否则拒绝启动，避免 ring 填满后 mbuf 池耗尽导致静默丢包。按最大帧多段 mbuf（9600 B MTU 约 5 段）计算的预算不足时只打印 warning 不拒绝（否则默认 pipeline3 配置无法启动）；持续 Jumbo 流量填满 ring 时的 mbuf 耗尽体现在端口 `rx_nombuf`。
- **汇总 JSON**：pipeline 模式额外输出 `pipeline` 对象：`tiers`、`rings`、`ring_size`、`high_watermark`、`policy`、`rx_packets`、`enqueued`、`ring_full`、`high_events`、`max_used`、`wait_spins`、`flow_closed`、`reclaim_deferred`、`reclaim_done`、`dispatch`（末级每核包数）。

### T70 业务链路（DP-IN、DP-META、DP-IDS）

通过启动配置显式启用；不设置 `output.xdr_dir` 时保留原有收包计数路径。

```ini
output.xdr_dir = /data/probe/xdr
output.clickhouse_host = 127.0.0.1
output.clickhouse_port = 8123
output.spool_dir = /data/probe/spool
detect.rules = /etc/probe/detect.rules
detect.ioc_dir = /etc/probe/ioc
```

- 文件目录绝对路径必填；ClickHouse 主机、端口和实例独占溢出目录必须一起设置；规则文件可省略，不配置规则则不扫描。
- RTC 在同一个核上执行解码、流表、nDPI、TCP 重组、DNS、SMTP/POP3/IMAP、基础协议、报文载荷检测与计数。pipeline2 在 RX 核解码，在 Worker 核执行有状态业务和计数；pipeline3 在 RX 核解码，在会话核执行有状态业务，最后一级只消费并计数。这样不新增跨核关闭协议：会话关闭提交后、写最终话单前，由归属核关闭 TCP 重组、协议事务、nDPI 与检测状态。停机时先等调度核退出并排空在途引用，再依次冲刷会话、输出队列和文件。
- `python3 tests/netpcap/xdr.py build/native/dp/probe-dp --manifest tests/pcap/MANIFEST.yaml --clickhouse` 用同一个生产二进制逐个回放 T13 的 210 个样本，比较 RTC、pipeline2、pipeline3 的话单和告警，并分别核对话单完整性、`.ok` 与 ClickHouse 各列。
- 原生 Meson `netpcap-xdr` 跑全清单并校验话单；ClickHouse 逐列校验使用上述原生验收命令。ASan/UBSan 的同名用例只跑 16 个代表性样本，仍覆盖三种调度；整组限时 360 秒，并逐次输出子进程和断言耗时。Meson 串行运行话单回放，避免与 `offline-replay` 争用 CPU。
- 各会话核预分配 1024 会话和 256 个事件槽；输出准备器为所有目的地统一生成 `boot_id/out_seq`，ClickHouse 溢出重放沿用原有批次，不重新发号。退出 JSON 中的 `xdr.ended` 独立汇总流表关闭计数；与 `xdr.final`、`xdr.written`、`xdr.out_seq` 和 ClickHouse 交付计数核对。
- SMTP/POP3/IMAP 常用端口用于确定服务端方向，包括从服务端问候开始的抓包；邮件与认证话单沿用统一脱敏策略。邮件附件还原由管理核消费，不写入文件仓库；每实例预分配 8 个槽、每槽 4 MiB，事件队列上限 1024。
- HTTP/1.x 与 HTTP/2 共用每会话核 32 个预分配解析槽；前 8 KiB 用于区分 HTTP/1.x、拆分的 HTTP/2 前导和明文 h2c 升级。关闭前冲刷仍有缺口的 HTTP 重组流。检测使用同一个入口包最多四份事务视图，每个缓冲区最多 8 KiB，同一规则对同一包只计一次。
- TLS 与 QUIC Initial 共用每会话核 32 个预分配解析槽。TLS 使用重组字节流，QUIC 使用完整 UDP 载荷。检测接入 DNS 查询名、TLS SNI/JA3/证书主题和 QUIC SNI。Worker 将证书 DER 复制到有界预分配槽；输出线程执行 OpenSSL 自签名校验并把结果写入两种目的地共用的话单。槽满时计数并省略该字段。
- 远程访问、数据库、认证、FTP/TFTP 和 SMB 使用常用服务端口或关联表接入生产路径，协议字段映射到专用检测缓冲区。FTP/TFTP 与 SMB 文件事件进入有界还原队列；HTTP 响应体、FTP/TFTP 数据、SMB 数据与 MIME 附件数据接入 `file.data`。FTP 主动模式数据连接首次未认领时按入口票号有限重试，不改变双会话核分流；超时降级计数。
- 按已批准的 [T43 数据面接线申请](../../docs/interface-change/T43-IOC数据面接线.md)，配置 `detect.ioc_dir` 后启动时加载该目录的 `ioc.pioc` 与 `ioc.meta.jsonl`。RTC、pipeline2、pipeline3 共用新建会话 IP、DNS、HTTP、TLS 和还原文件哈希的匹配路径；告警使用既有 `ioc`、`ioc_source`、`confidence` 与 `category` 字段。冻结 schema 不含家族和标签列。
- 多 RX 核上的 ARP/DHCP 域分流、隧道内层 RTC 分流、生产容量和线速性能未验证。T13 验收复现与剩余工作见 [T70 报告](../../docs/reports/T70-端到端集成.md)。

#### 设计决策

- 保留 pipeline3 双会话核与对称五元组分发。RTC 多 Worker 和 pipeline 在解码前按收包顺序申请实例内序号；多个入口核的相对顺序由原子申请确定。序号用 mbuf 动态字段传递，不改变公共元数据布局。检测阈值以规则与 IP 跟踪键计数，DHCP 以入口端口、VLAN 和客户端 MAC 关联广播请求/应答。
- 每 NUMA 实例预分配 4096 个排序槽、每会话核 256 个提交载荷槽。管理核轮询队头并独占共享哈希表，通过 acquire/release 向会话归属核交回结果；检测匹配、告警计数和话单编码仍在归属核。告警绑定达到阈值的包及其会话；提交期间持有会话引用，DHCP 还持有报文引用。停机在冲刷最终会话话单前完成交接和释放。
- 解码丢弃显式提交空槽，缺失队头等待 50 ms 后跳过。满队、超时、迟到发布、会话核载荷不足和满表降级时不更新对应共享状态，不阻塞 Worker 或在热路径分配内存。退出汇总的 `ordered` 提供降级计数；实例容量与线速性能尚未验证。
- 时间窗检测在 `net_pcap` 回放中使用 PMD 提供的抓包时间（微秒转纳秒）；时间缺失或越界视为未知，不用回放到达时间代替。在线口仍用收包 TSC，调度与停机计时不变。

### RCU 配置切换（第 3 部分）

`dp_cfgsw.{h,c}`：运行期可热切换的参数复用 T11 公共 `struct dp_config`（`flow_timeout_seconds`、
`max_parse_bytes`、`max_event_tlvs`、`flags`），通过 `struct dp_config_store` 的原子指针发布。

- 固定 `DP_CFGSW_SLOTS = 4` 个缓存行对齐槽，切换不做动态分配；管理线程把候选解析到栈上副本 →
  `dp_config_valid()` 校验 → 复制进空闲槽并分配版本号（回绕跳过 0）→ `dp_config_publish()`（acq_rel）。
- 旧槽进入 RETIRED 并记录 `rte_rcu_qsbr_start()` 令牌；`cfg_wait_ms` 内等待宽限期，超时返回
  `ok_pending`，之后每个管理 tick `dp_cfgsw_poll()` 非阻塞回收。槽全部处于宽限期时返回 `busy`，当前配置不变。
- 任何失败（语法、非热切换键、校验、`busy`）都不发布，旧版本继续生效并计入 `failures`。
- 读者 `struct dp_cfgsw_reader`：Worker 每轮轮询末尾 `dp_cfgsw_reader_round()`：心跳 +1（relaxed 原子）→
  报告静默点 → acquire 读当前配置 → 记录 `version_seen`。本轮处理期间持有的配置指针在下一个静默点之前不会被回收。
  RTC 使用独立 QSBR（`probe_rtc_qsbr`，每 Worker 一个 id）；pipeline 复用 `dp_pipeline` 的 QSBR，
  pipeline 核已在每轮报告静默点，读者只读配置与记心跳。该路径每轮（≤ 1 个 burst）一次，不进入逐包快速路径。
- 热切换文本格式：`key = value` 行，只接受 `runtime.*` 键；同样的键可写在启动配置中作为初始值。

### 管理线程（第 3 部分）

主 lcore 的管理循环每 `PROBE_DP_MGMT_TICK_MS`（10 ms）调用一次 `dp_mgmt_tick()`（`dp_mgmt.{h,c}`）：

1. 非阻塞 `accept`/`recv`/`send` 服务 Unix Socket 客户端（`AF_UNIX` + `SOCK_STREAM`，权限 0600，最多
   `DP_MGMT_MAX_CLIENTS = 8` 个，超出回错误后关闭）。启动时若路径上有活实例监听则拒绝启动；残留的套接字文件被替换；
   非套接字文件拒绝覆盖。
2. `dp_cfgsw_poll()` 回收宽限期已过的配置槽。
3. 每 `run.stats_interval_ms` 汇总一次：逐核读取 `struct dp_stats` 原子计数与读者心跳/版本，读端口
   `rte_eth_stats`，写入 `struct dp_mgmt_snapshot`；若配置了 `run.stats_shm`，以 seqlock（奇数 = 写入中，
   release/acquire 栅栏）写入 mmap 文件（`O_NOFOLLOW`、0600），供 CLI/采集器无锁读取（`dp_mgmt_shm_read`）。
4. 管理心跳 `heartbeat` 每次汇总 +1；Worker 心跳超过 `DP_MGMT_STALL_MS = 2000` 未变化且未退出判为 `stalled`。
5. `stop` 命令置位后主循环与 SIGINT/SIGTERM、`run.duration_s`、Worker 全部完成同样走优雅退出；
   退出时写最终快照（`state = stopping`）并删除套接字与快照文件。

协议（`dp_mgmt_proto.{h,c}`，版本 2）：请求为一行命令（≤ `DP_MGMT_MAX_LINE = 256` B，`\n` 结尾，容忍 `\r\n`），
响应为一行 JSON（≤ `DP_MGMT_MAX_RESPONSE = 32 KiB`，超出改为 `response too large` 错误）。
每个连接固定 64 KiB+256 B 接收缓冲，同一连接可流水线发送多条请求。

| 命令 | 响应要点 |
|------|---------|
| `ping` | `pong`、管理心跳 |
| `version` | 程序/协议/快照布局版本、各类上限 |
| `status` | `state`、实例、PID、模式、uptime、`config_version`、`min_config_version`（各核已生效版本的最小值）、核数、已退出核、卡死核、待回收配置数、过载状态与 `core_status[]` |
| `stats` | 汇总计数与 `ports[]`、`cores[]`（lcore、角色、配置版本、心跳、包/丢包/ring 满、finished/stalled）、过载状态；`processing_drops` 为总软件丢包扣除 ring 满丢包（快照允许短暂不一致，差值最低为 0）。`ports[]` 的 `link` 为布尔值，`link_speed` 单位为 Mbps（断链时为 0，已连接但速率未知时为 `null`）；查询失败时两者均为 `null`。 |
| `config show` | 当前热切换参数与切换/失败次数 |
| `config load <N>` | 其后紧跟恰好 N 字节（≤ 64 KiB）配置文本；`status` 为 `ok`/`ok_pending`/`invalid`/`busy`，失败带 `error` 且 `version` 为仍在生效的旧版本 |
| `stop` | 请求优雅退出 |

错误处理：未知命令、空行 → `{"ok":false,"error":...}`，连接保持；行超长、含 NUL、`config load` 长度非法或超限
→ 返回错误后关闭连接（无法再定界）。

### 过载检测与分级降级（第 4 部分）

管理核每 100 ms 读取端口 `imissed` 增量、pipeline ring 高水位和 RX 核反馈的队列深度。RX 核每轮查看采样请求，
只在收到新请求时、收包 burst 前查询本核的 RX 队列；PMD 可读取本核更新的队列状态（例如 hns3），管理核不直接跨核调用该 API。
任一队列占用达到描述符数的 75%、`imissed` 上升或任一 ring 达到配置水位，即记为压力；队列查询不受支持时仍使用其他信号。
端口统计读失败或运行中的 RX 核未反馈当前采样时，不将该次无压力样本计入恢复。首次读取与计数器重置只建立基线。
没有已知压力且其他读数有效时，无法取得一致 ring 读数会暂停恢复计时，直至下次有效采样；未知读数不触发升级。

有压力的采样逐次升一级（最高 L4）；连续无压力 30 秒降一级，每降一级按同样的窗口继续观察。
等级是累积策略：L0 正常；L1 关闭策略 PCAP；L2 检测深度限至 64 KiB；L3 白名单和已识别大流旁路；
L4 对新建会话按比例采样。不降低告警输出优先级。阶段接入时可通过 `dp_overload_level()` 原子读取策略，
当前仅有计数阶段，不以丢弃报文模拟尚未实现的业务动作。

`status`、`stats` 和退出摘要公开 `overload_level`（0–4）、`overload_signals`（位掩码：1 = RX 队列、
2 = `imissed` 增量、4 = pipeline ring）和 `overload_transitions`。共享内存布局 v2 在 v1 尾部新增两个
32 位字段（等级、信号）与一个 64 位字段（状态变化次数）；读取端应验证布局版本与大小。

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
- 管理协议采用有界文本行 + JSON 响应，而非实现方案草图中的 protobuf：本地套接字只服务同机 CLI/Agent，
  避免为数据面引入 protobuf-c 依赖；`version` 命令带协议版本号，后续如需二进制编码可按版本协商。
- 统计快照走 mmap 文件 + seqlock：读者不加锁、不阻塞管理线程；快照每字为 `_Atomic uint64_t`，
  不依赖 x86 强内存序（鲲鹏原生测试覆盖）。
- 配置旧版本延迟到所有读者经过静默点才清零复用；RTC 用独立 QSBR，避免与 pipeline 的会话回收互相阻塞。

## 配置项

| 键 | 默认 | 说明 |
|----|------|------|
| `instance.id` / `instance.numa` / `instance.numa_strict` | 0 / 0 / 1 | 实例号、NUMA、是否强制 NUMA 归属 |
| `dataplane.sched_mode` | `rtc` | `rtc`/`pipeline2`/`pipeline3` |
| `dataplane.flow_capacity` | 1024 | 每会话归属核的流表容量（1~20000000）；辅助索引跟随此容量，nDPI、检测和重组状态池上限不变 |
| `dataplane.burst` | 32 | 4~32（hns3 等向量收包把请求数向下取整到 4 的倍数） |
| `dataplane.pipeline2.rx_lcores` 等 | 4 / 4,14,13 | pipeline 核划分；pipeline3 三者之和须等于 `eal.lcores` 数 |
| `dataplane.ring_size` / `ring_high_watermark` | 4096 / 80% | 每条级间 ring 容量（64~65536 的 2 的幂）与高水位 |
| `dataplane.ring_full_policy` / `ring_wait_us` | `auto` / 100000 | ring 满策略 `auto`/`drop`/`wait`；`wait` 单次入队最长等待（1~10000000 µs） |
| `eal.main_lcore` / `eal.lcores` | 10 / `17-47` | 实现方案 3.2 节 NUMA0 规划 |
| `eal.memory_mb` / `eal.no_huge` / `eal.in_memory` / `eal.file_prefix` | 0 / 0 / 0 / 自动 | EAL 内存与隔离 |
| `port.N.pci` / `port.N.pcap` | — | N ∈ {0,1}，同一实例不得混用；PCI 短地址 `bb:dd.f` 自动补全为 `0000:bb:dd.f` |
| `port.mtu` / `port.rx_desc` / `port.mbufs` / `port.mbuf_cache` | 9600 / 4096 / 2097151 / 256 | 端口与 mbuf 池 |
| `run.offline_idle_ms` / `run.duration_s` | 200 / 0 | 离线空闲退出、最长运行时间（0 不限） |
| `run.ctl_socket` | 空（不开） | 管理 Unix Socket 路径（≤ 107 B） |
| `run.stats_shm` | 空（不开） | 统计快照 mmap 文件路径 |
| `run.stats_interval_ms` / `run.cfg_wait_ms` | 1000 / 1000 | 统计汇总周期（≥ 100）、配置切换同步等待宽限期上限 |
| `runtime.flow_timeout_s` / `runtime.max_parse_bytes` / `runtime.max_event_tlvs` / `runtime.flags` | 300 / 65536 / 64 / 0 | 可热切换参数（`config load` 只接受这些键），范围同 `dp_config_valid()` |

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
| DP-IF-01 配置下发 / DP-REL-06 热更新 | `config load` → 校验 → RCU 发布；失败保持旧版本并返回错误；`min_config_version` 可确认全部核已切换 |
| DP-IF-02 状态与统计上报 | `status`/`stats` 命令与 mmap seqlock 快照（每核、每端口），周期 `run.stats_interval_ms` |
| 实现方案 管理线程（心跳） | 管理心跳 + 每 Worker 心跳，2 s 无变化判 `stalled` |
| DP-REL-01 | 过载检测、L0–L4 状态机与逐级恢复；具体降级动作待业务阶段接入 |
| DP-IF-03/04 | 管理协议 / `probe-cli` 查看状态、统计与加载配置；按条件抓包、查询会话及完整能力列表不在本分片 |

## 测试

- cmocka：`test_dp_conf`、`test_dp_eal_lcore`、`test_dp_rtc`、`test_dp_stage_fastpath`（及 T11 的 `test_stage`）；第 2 部分新增 `test_dp_symhash`（IPv4/IPv6/VLAN/分片/非 IP 对称性与截断）、`test_dp_reclaim`（宽限期、队列满、`dp_flow_retire`）、`test_dp_pipeline`（参数校验、pipeline2 分发同核保序、DROP/WAIT ring 满、pipeline3 在途计数与关闭会话丢包、4 lcore 多核 QSBR 压力：会话核持续创建/关闭会话，检测核经 `pkt_meta.flow` 与共享会话表读取，回收回调写 DEAD 魔数，要求 0 次释放后使用；去掉宽限期检查的变异版本会被该用例检出）。
- 第 3 部分新增 `test_dp_cfgsw`（热切换文本解析与边界、失败回滚、版本回绕、宽限期内旧版本保持可读、槽耗尽 `busy`、离线读者、
  3 读者 lcore × 2000 次切换并发：读者在静默点之间反复校验同一快照各字段一致与版本单调，要求 0 次撕裂/释放后使用）、
  `test_dp_mgmt`（协议帧：分片、流水线、CRLF、超长行、NUL、`config load` 截断/超限；有界 JSON 转义与溢出；
  seqlock 写线程 × 读线程一致性；真实 Unix Socket 端到端：全部命令、跨核统计聚合、`min_config_version`、卡死判定、
  客户端上限、0600 权限、活实例冲突、残留套接字替换、非套接字拒绝、关闭清理）。
- 第 4 部分新增 `test_dp_overload`（升降级、恢复滞回、计数重置与失败重新建立基线），`test_dp_mgmt` 覆盖 RX 核采样反馈、
  过载字段和 v1 遗留快照；net_pcap 管理回归通过真实 `probe-cli` 验证状态、汇总/逐核统计、合法配置与失败回滚。
- libFuzzer：`fuzz-conf`（配置文本 → 校验 → EAL 参数 / lcore 规划），种子 `tests/fuzz/corpus-conf/`；
  `fuzz-mgmt`（管理协议帧 → `config load` 载荷解析 → 有界 JSON 响应），种子 `tests/fuzz/corpus-mgmt/`。
- net_pcap 端到端：`tests/netpcap/run.py`，对 `tests/pcap` 全部样本比对包数、字节、CRC32C 摘要与端口计数，另含双口同源、Jumbo 多段两项；三模式一致性：生成的 257 会话双向样本、Jumbo 样本与前 8 个 PCAP 分别以 rtc / pipeline2（1 RX + 2 Worker）/ pipeline3（1 RX + 2 会话 + 2 检测）运行，ring 只有 64 项以制造背压，要求 `packets/bytes/segments/digest` 完全一致、`ring_full=0`、多会话样本分发到全部末级核。pipeline2/3 分别需要 4/6 个 CPU，不足时 SKIP。第 3 部分新增“管理协议热切换”（rtc、pipeline2）：运行中先发非法配置确认被拒且版本不变，再发合法配置，轮询 `status` 直到 `min_config_version = 2`，最后 `stop` 退出并核对摘要包数/摘要值、`config_version`、`config_failures` 与套接字/快照文件已删除。
- 微基准：`build/native/tests/bench/bench-rtc`，基线与 RTC 按 burst 交替执行、只计处理段周期，9 轮取开销中位数，输出 ns/包，> 3% 判失败（x86 VM 实测约 0%~1.2%，鲲鹏 64 B 约 1.9%~2.9%，距门限余量较小）。计时用 `rte_rdtsc_precise`；环境变量 `PROBE_BENCH_LCORE` 可指定运行核（默认 lcore 0）。
- pipeline 微基准：`build/native/tests/bench/bench-pipeline [门限 ns]`，单核内交替执行 RTC、pipeline2（RX 分发 + 一跳 ring）、pipeline3（再加一跳会话级），输出各模式 ns/包与每跳开销中位数，每跳 ≥ 20 ns/包判失败。x86 VM 实测每跳约 4~5 ns/包（64 B 时约为 RTC 的 20%~25%，1500 B 时约 2%）；鲲鹏 920 实测每跳约 11~15 ns/包（64 B 约 28%~36%，1500 B 约 5%~7%），距 20 ns 门限余量约 25%。该基准不含跨核缓存迁移，跨核吞吐需在鲲鹏多核实测。

## 已知限制

- pipeline 跨核只支持 CONTINUE/DROP，阶段跳转留待需要时扩展；阶段 `timer` 回调尚未调度（会话老化定时器随 T22 接入）。
- 降级等级已发布，尚无 PCAP 存储、检测、旁路与新建会话采样阶段消费等级；未改变 RTC/pipeline 的收包及告警逻辑。
- 回收队列容量固定 1024 项/会话核，满时 `dp_flow_retire` 返回 `QUEUE_FULL`，会话保持打开待下次老化重试。
- `pipeline` 汇总的 `dispatch` 只统计末级计数阶段；会话级暂无业务阶段。
- `stalled` 只上报不自动处置。
- 热切换参数目前只有 `struct dp_config` 的 4 个字段，尚无业务阶段读取它们（T21/T22 解析与会话老化接入时使用 `dp_cfgsw_reader.config`）；
  规则/特征库热更新不在本任务。
- 管理套接字仅靠文件权限 0600 做访问控制，未校验对端 uid（`SO_PEERCRED`）。
- 统计快照只覆盖 `dp_stats` 的 5 个计数与端口 5 个计数；pipeline 级间水位等细项仍只在退出摘要中。
- 计数阶段是占位业务阶段，后续由 T21 起的会话/解析阶段替换或串接。
- 真实 hns3 双口 RSS/RETA 只在 T02 记录的能力上做了规划单测，需在鲲鹏网卡上做一次上线验证。

## T20 进度（历史）

- 已完成：配置、EAL/NUMA 实例、lcore 角色、端口配置、net_pcap、RTC 调度与快速路径（第 1 部分）；pipeline2/3、级间 ring、水位与 ring 满策略、软件对称哈希、在途计数、QSBR 延迟回收、三模式一致性回归、pipeline 微基准（第 2 部分）。
- 已完成（第 3 部分）：RCU 配置热切换（固定槽 + QSBR 宽限期，失败回滚）、管理线程与 Unix Socket 协议、统计汇总与 mmap seqlock 快照、管理/Worker 心跳与卡死检测。
- 已完成（第 4 部分）：过载检测、分级降级状态机与可观测状态，`probe-cli status`、`stats`、`config load`。
- 未完成：业务阶段接入过载等级、实网卡线速验证。
- 下一步：T21 第 1 部分（`dp/decode`），见 `docs/AI开发提示词.md` 的 T21 小节。

## T70 进度

- 已完成：按已评审通过的 [T70 生产链路装配申请](../../docs/interface-change/T70-生产链路装配.md)接通生产业务链路和双目的地话单输出。x86 通过三种调度的原生全清单回放、ClickHouse 逐列比对和本地门禁。
- 鲲鹏 79 原生门禁已通过，双架构结果见 [T70 验收汇总](../../docs/reports/T70-端到端集成.md#第-2-分片验收汇总)。第 2 分片满足合入门禁，合入后进入 T72。

## 新增依赖

无。仅使用已登记的 DPDK 24.11（BSD-3-Clause）及其 `net_pcap` PMD（依赖 libpcap，BSD-3-Clause，动态链接）。
