# TCP 重组（T23）

## 设计说明

- **状态与段链表**：会话状态挂在 `flow->cl1.reassembly_handle`。两个方向各自维护
  下一期望序号、按序排列的双向段链表、缓存段数及字节数。节点保存 mbuf 引用、
  序号、载荷偏移和长度，同时保留原段的序号与长度供重叠判定。比较以模
  2³² 序号空间为准，支持回绕；对与下一期望序号相距恰好半个序号空间的输入，
  或向前超过半个序号空间的区间，拒绝重组。
- **内存池**：初始化时按 Worker 所属 NUMA 节点预分配固定容量的会话状态与段节点池，
  以空闲链表取还对象。每方向最多 1024 个缓存节点，可配得更低；每条 mbuf 链
  最多检查 64 个段。逐包处理不从堆分配，不加锁、不调用系统调用、不打印日志。
  会话回收时由所属 Worker 调用 `tcp_reasm_release`，归还节点及状态并清除句柄。
- **零拷贝**：从下一期望序号开始且不覆盖已缓存字节的载荷直接借用 mbuf 数据交付，
  不占用段节点；之后排空已连续的缓存。乱序缓存只持有 mbuf 引用；裁剪只改变范围，
  拆分保留的区间各自持有引用。交付或丢弃缓存时归还引用；多段 mbuf 分块回调，
  不拼接或复制载荷。
- **阶段接入**：`dp_tcp_reasm_stage` 的名称为 `tcp_reasm`，声明
  `DP_STAGE_F_FLOW_WRITE` 和 `DP_STAGE_F_MULTI_INSTANCE`。阶段从 `pkt_meta`
  读取会话、方向、L4 和载荷偏移及长度，以及 `timestamp_tsc`，有界读取 TCP 头，取序号与 SYN 后调用
  `tcp_reasm_push_ts`，并统计 FIN/RST；同时实现 `.timer` 回调以按 `timer_budget` 驱动 `tcp_reasm_timer` 扫描超时缺口。无会话、非 TCP 或分片直通。阶段只写
  会话的 `cl1`，不要求前后阶段同核；同一会话的重组状态必须由同一个重组 Worker
  独占，`user_data` 指向该 Worker 的 `tcp_reasm_stage_state`。
- **缺口处理（第 2 部分）**：当某方向存在乱序缓存（`head != NULL`）时，会话挂入 Worker 活跃缺口链表，记录缺口形成时间。触发以下任一条件时推进 `next_seq` 跳过缺口，累计 `gap_count` 与 `gap_bytes`，并在交付后续连续字节前调用 `output.gap(opaque, flow, dir, seq, len)`：
  1. 超过 `gap_timeout_tsc`（由 `tcp_reasm_timer` 定期扫描或在 `tcp_reasm_push_ts` 收到新包时检查）；
  2. 乱序缓存覆盖跨度超过 `gap_window_bytes`。
  若接入方未提供 `output.gap`（在公共接口 `dp/include/proto_parser.h` 新增 `gap` 回调前，接入方可通过 `gap` 回调适配 `proto_parser.reset` 或自定义重同步），则跳过缺口后不向流式解析器投喂不连续字节，而是将该方向降级为逐包模式并清空其缓存。
- **内存预算与降级（第 2 部分）**：支持单会话字节上限 `flow_max_bytes`（默认 `DP_MEMPOOL_MAX_FLOW_BYTES` = 1 MiB，双向合并计费）和全局字节上限 `global_max_bytes`（默认 `DP_MEMPOOL_MAX_REASSEMBLY_BYTES` = 16 GiB）。跨 Worker 共享的 `struct tcp_reasm_budget` 使用 C11 原子 CAS 预留/归还字节，无锁且兼容弱内存序（ARM64）。任一预算超限时，清空该会话双方向缓存、释放重组状态并归还全部预算，把 `flow->cl1.reassembly_handle` 置为逐包哨兵句柄；当前包与后续包均以 `TCP_REASM_PACKET` 交付并累计 `flow_mem_limit` / `global_mem_limit`、`degraded_flows` 与 `degraded_packets`。
- **检测深度控制（第 2 部分）**：支持每会话字节检测深度 `inspect_depth_bytes`（0 表示不限，双向合并计费，仅统计流式交付字节）。流式交付（含快路径与排空缓存）在达到深度上限时自动截断至剩余额度，随即清空双方向缓存、归还全部预算、释放重组状态，并把 `flow->cl1.reassembly_handle` 置为深度完成哨兵句柄；累计 `depth_limit_flows`。此后该会话的后续报文不再重组、不交付流数据，直接返回 `TCP_REASM_DEPTH_DONE` 并累计 `depth_skipped_packets`。

### 重叠策略

策略在 Worker 初始化时选择，只决定**尚未交付**且已缓存的重叠字节由谁保留；
没有重叠的字节按各自序号处理。比较新旧段的起点和长度时使用 SYN 消耗序号后、
重组裁剪前的原始载荷范围，而非拆分后的节点范围。

| 策略 | 对同一重叠区间的选择 |
| --- | --- |
| `first` | 总是保留旧字节。 |
| `last` | 总是使用新字节。 |
| `bsd` | 新段起点早于旧段起点时使用新字节，否则保留旧字节。 |
| `linux` | 新段起点早于旧段，或起点相同且新段原始载荷更长时，使用新字节；否则保留旧字节。 |
| `windows` | 总是保留旧字节，与 `first` 等价，保留独立策略名。 |

TCP 序号及 SYN 占用一个序号依据 [RFC 9293 §3.4](https://www.rfc-editor.org/rfc/rfc9293.html#section-3.4)；
按接收端选择重叠策略的思路参考 Judy Novak 与 Steve Sturges 的公开研究
[《Target-Based TCP Stream Reassembly》](https://citeseerx.ist.psu.edu/viewdoc/summary?doi=10.1.1.73.9007)（2007）。上表是本模块的精确定义，
是简化策略，并非该研究矩阵的逐项移植，也不保证匹配所有目标系统版本。

### 统计项

| 位置 | 统计项与含义 |
| --- | --- |
| Worker | `segments`（通过输入及归属检查的段）、`in_order_fast`（快路径段）、`ooo_queued`（乱序缓存路径成功处理的段）、`retransmit`（判为重传或裁去已交付前缀的段） |
| Worker | `overlap`（与缓存相交的输入段）、`overlap_inconsistent`（与缓存字节不一致的输入段；每输入至多一次） |
| Worker | `seg_pool_exhausted`、`state_pool_exhausted`、`direction_limit`、`ref_limit`（分别记录段池、状态池、方向节点数及 mbuf 引用计数达到上限） |
| Worker | `gap_count`、`gap_bytes`、`gap_timeouts`、`gap_window_skips`、`gap_no_cb_degrades`（缺口跳过次数、总跳过字节、超时触发、乱序窗口触发、无回调降级） |
| Worker | `flow_mem_limit`、`global_mem_limit`、`degraded_flows`、`degraded_packets`（单会话与全局字节预算超限次数、降级会话数、降级逐包交付数） |
| Worker | `depth_limit_flows`、`depth_skipped_packets`（达到检测深度并释放状态的会话数、深度达限后跳过重组的报文数） |
| Worker | `delivered_bytes`（流式和逐包模式合计回调字节数） |
| 阶段 | `invalid`（阶段拒绝处理的无效输入）、`fin`、`rst`（通过阶段检查及重组调用的 FIN/RST 标志计数） |
| 会话 `cl1` | 各方向的 `retransmits`、`out_of_order`，均为饱和计数。 |

## 设计决策

- **输出边界**：模块内同步回调区分 `TCP_REASM_STREAM` 和 `TCP_REASM_PACKET`；
  载荷仅在回调内有效，回调不可重入。`tcp_reasm_detect_buf` 可把借用的分块
  包装为 T11 `detect_buf`，不复制载荷，也不延长其有效期。逐包数据只供逐包检测，
  不送入流式解析器。重叠不一致通过可选 `inconsistent` 回调上报，由接入方发出正式事件。
- **容量降级**：状态池耗尽时整个会话标记为逐包模式；段池、方向节点数或 mbuf 引用
  数达到上限时，清空并旁路受影响的方向，另一方向不受影响。两种降级均持续到会话释放。
- **中途接入与重传**：每方向优先以首个 SYN 的序号加一为基准；若观察到的首个有效
  输入没有 SYN，则以该方向首个载荷起点为基准，不回补其之前的数据。已交付区间
  不保留、不比较内容；完全落在区间内的段计为重传，部分重叠则裁去已交付前缀。
- **元数据兼容**：优先读取 `inner_l4`，为零时回退到当前 T21 未解封装路径填写的
  `outer_l4`。T22 流表尚未与重组阶段装配；固定容量五元组流表桩只存在于回归工具
  `probe-reasm-pcap`，正式重组库不创建会话或判定方向。

## 已知限制

- 公共接口 `dp/include/proto_parser.h` 尚未批准新增 `gap` 回调，当前通过模块内 `tcp_reasm_output.gap` 适配（可桥接 `proto_parser.reset` 或自定义重同步）；待接口变更申请获批后统一对接。
- 检测深度当前在 Worker 级配置（`tcp_reasm_config.inspect_depth_bytes`），按会话累计双向流式交付字节；按协议/规则动态调整每会话深度的策略接口待上游协议解析与配置模块装配时接入。
- FIN/RST 只统计，不推进 FIN 序号，也不驱动会话关闭或回收。正式 T22 流表、
  解析器、检测及统一统计/告警链路尚未装配；策略不按流自动探测目标 OS。

## 需求对照

| 编号 | 覆盖情况 |
| --- | --- |
| DP-TCP-01 | 第 1 部分已完成：双向重组、乱序、重传、五种重叠策略及不一致计数/回调；正式逃逸告警由接入方对接。 |
| DP-TCP-02 | 第 2 部分已完成：单会话（默认 1 MiB）与全局（默认 16 GiB，跨 Worker 无锁原子预算）字节上限；超限清空缓存、释放状态、降级逐包检测并计数。 |
| DP-TCP-03 | 第 2 部分已完成：缺口超时/乱序窗口跳过、次数与字节统计、通过 `gap` 回调通知解析器重同步（无回调时方向降级为逐包）。 |
| DP-TCP-04 | 第 2 部分已完成：检测深度配置、达限截断交付、立即释放重组状态与预算，后续报文跳过流式重组。 |

## 第三方依赖

无新增第三方依赖。沿用项目已有的 DPDK、libpcap、cmocka 及测试工具链。

## 进度记录

- **已完成**：
  - 第 1 部分：核心双向重组库与阶段、五种重叠策略、零拷贝 mbuf 引用、cmocka/PCAP/ASan/libFuzzer/微基准。
  - 第 2 部分：缺口超时与窗口跳过、解析器 `gap` 回调适配、单会话与跨 Worker 原子全局内存上限、逐包降级与计数、检测深度控制与到限释放状态、`dp_stage.timer` 接入、Part 2 cmocka/PCAP/RTC-vs-pipeline3/ASan/libFuzzer 回归。
- **未完成**：正式上下游装配（T22 流表、T25+ 协议解析器 `gap` 接口、检测引擎与统一告警/统计输出）。
- **接口变更申请**：沿用并跟踪 [T23-重组缺口回调](../../docs/interface-change/T23-重组缺口回调.md)（在 `dp/include/proto_parser.h` 增加 `gap` 通知回调前，通过模块内 `tcp_reasm_output.gap` 过渡）。

# T22 会话管理（第 1、2 部分）

## 设计说明

- 每个会话 Worker 持有一个无多写者标志的私有 `rte_hash`，索引申请容量为会话容量的 1.5 倍。会话和私有索引节点在启动时用 DPDK NUMA 分配器预分配，正常 EAL 使用大页，测试允许 `--no-huge`。每 NUMA 2000 万会话由接入方分配至各 Worker；T11 定义的每个会话仍为 256 B，额外的私有节点和哈希内存另计。
- 五元组用网络字节序；先比较 IP 字节序列，同 IP 才按端口数值排序。补零未使用的 IPv4 联合体部分和保留字段。方向基准为观察到的首包，后续反向包命中同一会话。按批次查找和预取会话热行；批内后续未命中项复查，避免重复创建。先保护所有批查命中，再保护本批新建会话，避免淘汰仍要交给下游的指针。
- 两层各 64 槽，低层 1 秒粒度，高层 64 秒粒度，支持最长 3600 秒超时。槽使用预分配侵入链表，超时依据最后活跃 TSC 向下取整到秒。活跃时只更新末包时间；轮到旧槽时复核、再调度。按工作预算分批推进，忙会话下一秒重试，可通过阶段 timer 在空闲时推进。
- 满表先尝试按当前报文时间老化，额外老化预算由批内报文共享；若仍无可用槽位且没有等待回收的会话，再尝试淘汰最久未活跃的可释放会话，最多扫描 32 个候选。哈希桶拥塞、批内保护，以及在途引用或宽限期暂时阻止复用时，不建表但报文继续处理，`not_created_full` 加一。停机冲刷、老化、淘汰、FIN/RST 关闭都经模块私有 `flow_release()`，由它输出最终话单（见第 2 部分）。
- 批首仅按最早有效报文的时间推进时间轮，随后按到达顺序逐包检查哈希命中的截止时间并刷新。混合批的最晚有效报文时间保留给后续推进。若旧会话因本批已绑定、在途引用或回收队列满而不能关闭，本包走无会话路径并增加 `not_created_expired_busy`，不刷新旧会话。
- 配置了回收队列的 pipeline 会话在引用归零后还要等 QSBR 宽限期才复用；直接回收模式仅适用于 RTC 或无跨核引用的调用方。调用方停止 Worker、排空下游后，通过 `flow_worker_flush()` 冲刷；若会话还在途或待回收，`flow_worker_destroy()` 拒绝释放存储。

## 设计决策

- 限速按 Worker 内的原始源 IP 开固定四路桶。时间按秒补充令牌，只在新建成功后扣令牌；不影响命中。用满额条目替换旧源不会让旧源获利；四路均未回满时拒绝新源，单列 `source_table_full` 计数。每 Worker 限制不能当作全实例全局限速；`source_rate=0` 关闭功能。
- 流对象与私有节点分离；不修改冻结布局，也不把跨阶段信息藏进保留位。只写 flow 阶段归属字段，跨核引用复用按 T11/T20 的原子在途计数与 QSBR 规则执行。运行中不得在没有同步的下游读取可变的会话计数/时间字段。
- 上游没有 IP 五元组（例如 ARP）或未建成会话时，保留降级逐包处理路径：`pkt_meta.flow=NULL`，有效 mbuf 不阻断。

### 第 2 部分：TCP 状态、统计与会话话单

- **入口**：`flow_worker_process_ex()` 接收 `struct flow_packet`（报文长度和主机序 seq/ack/window/flags）。阶段入口用 `flow_packet_from_mbuf()` 从 `inner_l4`（为 0 时用 `outer_l4`）有界读取 20 字节 TCP 头，跨段最多 16 段。旧接口 `flow_worker_process()` 保留，按无 TCP 信息处理。
- **方向**：客户端是 TCP 主动方。首包为 SYN-ACK 时，发送方判为服务端；其余情况以首包发送方为客户端。话单五元组按客户端到服务端输出，up 表示客户端发出。
- **TCP 状态机**：内部状态 NONE、SYN_SENT、SYN_RCVD、EST、MID、CLOSED。SYN 后进入 SYN_SENT，SYN-ACK 后进入 SYN_RCVD，客户端 ACK 后进入 EST；首包不是握手报文时进入 MID（中途接入）。双向 FIN 或任一 RST 进入 CLOSED。话单输出时映射为 `syn_only`、`half_open`、`established`、`midstream`、`closed`。SYN_SENT 和 SYN_RCVD 使用 `tcp_syn_timeout`（默认 30 s），CLOSED 使用 `tcp_close_timeout`（默认 5 s），两者都不超过 `tcp_timeout`。状态变化后重排时间轮。CLOSED 到期时，`end_reason` 为 `fin` 或 `rst`；其它到期为 `timeout`。
- **RTT 与首包时延**：`rtt_server_us` 为 SYN 到 SYN-ACK 的时间，`rtt_client_us` 为 SYN-ACK 到客户端 ACK 的时间。`first_resp_ms` 为客户端首个载荷到服务端首个载荷的时间，仅在客户端载荷先到时有效。时间以相对首包的 32 位回绕微秒保存；用商余数和 32.32 定点乘法换算，并用无符号模差处理回绕。
- **重传/乱序/零窗口**：每方向保存下一期望序号和推进时刻。段尾超过前沿时推进前沿；整个段落在前沿之后时，若距前沿推进不足一个 RTT（RTT 未知时为 3 ms），计为乱序，否则计为重传。零窗口只在从非零变为 0 时计数。所有计数饱和。
- **数据归属**：T23 拥有 `dp_flow.cl1`。T22 不写该区，TCP 跟踪和载荷计数放在模块私有的每会话 64 B `flow_ext` 和私有节点里，冻结布局不变。
- **session_id**：每 Worker 一个 `dp_session_id_generator`，`instance_id`、`lcore_index`、`boot_tsc` 由参数传入，建表时生成。秒数取相对 `boot_tsc` 的单调最大值，时钟回退时不重复。本秒 22 位序号耗尽时借用下一秒，计 `session_id_borrowed`，不回绕。
- **最终话单只输出一次**：`flow_release()` 是唯一释放出口。顺序为：确认未被本批绑定并且哈希项存在；向出口查询 `ready`；用 `dp_flow_try_release()` 或 `dp_flow_retire()` 以 CAS 提交关闭；生成并 `emit` 最终话单；最后删除索引并回收。CAS 只能成功一次，失败路径不输出，所以每个结束会话只有一条最终话单。出口未就绪时，老化和淘汰推迟释放并计 `sink_deferred`，会话下一秒重试。停机冲刷不能等待，此时计 `final_dropped`。`final_records + final_dropped` 等于结束会话数。
- **中间话单**：时间轮截止时间取 `min(老化截止, 首包秒 + (interim_seq+1) × interim_interval)`。中间话单不关闭会话，`interim_seq` 递增，`end_reason=interim`，`is_final=false`。最终话单的 `interim_seq` 为最后一个中间序号加 1，`is_final=true`。周期默认 300 s，`FLOW_INTERIM_DISABLED` 表示关闭。`interim_delta=true` 时，包数、字节数和载荷字节输出本周期增量（`counter_mode=delta`），默认输出累计值。出口未就绪时跳过本次中间话单并计 `interim_dropped`。
- **满表半开优先**：淘汰时，先在 LRU 前 32 个候选中找 SYN_SENT/SYN_RCVD 会话，找不到再按原 LRU 淘汰。`end_reason=flow_full`，并计 `half_open_evicted`。
- **话单编码**：`flow_record_encode()` 将 `struct flow_session_record` 编为 `DP_EVENT_SESSION` 事件（32 B 头加 TLV），字段 ID 为 `DP_XDR_SESSION_FIELD_*`。整数小端；枚举按 schema 值输出 UTF-8 字符串；IP 保持网络序原字节；端口为数值；`session_id` 从事件头补齐。调用方传入 `struct flow_clock` 锚点（`tsc0`、对应墙钟 `ns0`、频率 `hz`），编码器将 `ts`、`start_ts`、`end_ts` 转为墙钟纳秒。只有 TCP 会话输出 TCP 字段；`txn_count`/`alert_count`/应用信息只出现在最终话单。`record_id`、`community_id`、`l7_proto` 字符串、设备和地理信息由 T28/T25 补齐。

## 需求对照与进度

| 要求 | 状态 |
|---|---|
| DP-FLOW-01 | 双向 IPv4/IPv6 五元组、首包方向及 SYN-ACK 首包纠正；可选 VLAN/VNI 见接口申请 |
| DP-FLOW-02 / 03 | 支持按每 NUMA 2000 万分配；1000 万插入、反向查找、老化测试和每包微基准；100G 实际 CPS/容量及整机吞吐尚未实测 |
| DP-FLOW-04 | 第 2 部分：SYN/SYN-ACK/ACK/FIN/RST 跟踪，识别仅 SYN、半开、中途接入、FIN/RST 关闭 |
| DP-FLOW-05 | 按协议分别可配；TCP 握手和关闭阶段有单独超时；中间话单周期可配 |
| DP-FLOW-06 / 08 | 限定扫描 LRU 淘汰且半开优先；满表计数；按源令牌桶 |
| DP-FLOW-07、DP-XDR-03、附录 A.2 | 第 2 部分：双向包数、字节数、载荷、TCP 标志、重传、乱序、RTT、零窗口、首包时延、session_id、最终和中间话单 |

**已知限制**：

- 仍未接入 `probe-dp` 主程序。话单出口 `flow_record_sink` 需要输出模块（T25/T28）用预分配 buffer 和事件环实现，参见接口申请。
- 无 TCP 时间戳/SACK 解析，重传和乱序用前沿与 RTT 阈值估计。
- PCAP 回归仍使用固定样本解码桩，输出最终话单 JSON。

**下一步**：T22 已完成。后续由 T25/T28 实现话单出口并装配主程序。

## 验证命令

基于提交 `93cee2d`，鲲鹏 920 原生 `tools/ci_local.sh` 已通过：19 通过、5 跳过、0 失败。跳过项为 ClickHouse DDL（未安装 `clickhouse-local`）、aarch64 Meson configure（由原生构建覆盖）、话单完整性/out_seq（待 T28）、热路径性能基准（待 T71）和 Suricata 夜间对照。

```sh
tools/ci_local.sh
meson test -C build/native --print-errorlogs flow-table flow-session flow-table-10m flow-pcap-json
meson test -C build/fuzz --print-errorlogs fuzz-flow-smoke
build/fuzz/dp/flow/fuzz-flow -max_total_time=600 -max_len=256
build/native/dp/flow/bench-flow
```

1000 万测试单独运行并预留约 4.5 GiB EAL 内存，不配置大页；SAN 测试另需影子内存。没有新增第三方依赖。
