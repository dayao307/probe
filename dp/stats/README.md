# T27：流量统计

## 设计说明

- `traffic_stats_stage` 是只读的 T11 `dp_stage`，接在解码和应用识别之后。初始化用 `traffic_stats_create` 在指定 NUMA 节点预分配；`ctx.user_data` 为当前执行核的统计对象。逐包仅更新本地计数，不取系统时间、不修改 mbuf 或会话。可在 RTC 或 pipeline 中使用；每个统计对象在任一时刻只允许其所有者核调用阶段、计时器和适配函数。
- 所有生产者使用相同的 TSC 频率和 UTC 分钟锚点，窗口为左闭右开。包按 `pkt_meta.timestamp_tsc` 归窗，最终会话和事务按调用方提交的完成 TSC 归窗。不同分钟的观测可在有可用槽且未封口时交错到达；所有者须在空闲时也调用 `traffic_stats_tick`，并提交不会再收到更早数据的水位。管理线程在所有生产者封口后按序调用 `traffic_stats_collect`，再调用 `traffic_stats_write` 输出版本 2 JSONL（版本 1 字段不变，新增 `topn`）；只有管理线程序列化或写出。
- 每生产者四个固定窗口槽。Worker 用 release 发布封口的槽和水位，管理线程 acquire 后读取，只合并已封口的窗口；清空后 release 归还，Worker acquire 后复用。未封口的窗口不读取，因而不会产生被撕裂的窗口。迟到、非法 mbuf 私有区和积压丢弃观察值计入 T11 `DP_STAT_DROPS`；其中槽未归还导致的丢弃另计 `DP_STAT_RING_FULL`。这些是采集质量计数，不是转发丢包数。积压解除后当分钟可恢复采集。
- 网络性能使用生产者已识别的结果：T22 最终话单提供 TCP；HTTP/DNS 完成钩子提供状态码与响应时延，不在本模块实现协议解析。JSON 保存时延样本数、微秒总和、最大值；平均时延为总和除以样本数。建连率为 `tcp.success/tcp.attempts`，重传率为 `tcp.retransmits/tcp.packets`，DNS 失败率为 `dns.failures/dns.latency.count`。分母为零表示无样本。
- T20 管理线程可每秒读取端口硬件累计值并调用 `traffic_stats_port_sample`、`traffic_stats_port_delta`，得到 PPS/BPS、错包以及分列的硬件丢包、软件队列丢包和处理丢包。拒绝时间倒序及计数器重置（下一次以新样本作基准）；不将 `rx_nombuf` 与设备丢包相加。窗口内的 `ports` 则统计到达本阶段的包、字节、完结会话，不与入口硬件值混用。

## 设计决策

- 物理端口按 DPDK port ID，L2 取外层 Ethernet 去除最多八层 VLAN 后的原始类型/长度字段；L3/L4 用解码元数据（已解隧道时为内层），TCP 旗标使用相同内层或外层 L4 偏移；不可读的 TCP 头独立计数。JSON 的 L3 键 `0/1/2` 分别表示非 IP/IPv4/IPv6；非 IP 的 L4 键为 `0`。应用 ID 来自逐包的分类结果，`0` 为未知，不对识别前的包追溯重分类。
- 包长为当前 mbuf 字节数（不补 FCS 或展开截断前长度），区间索引 0–6 为 ≤64、65–127、128–255、256–511、512–1023、1024–1518、>1518；标志按 TCP 头的 8 位组合（包括 ECE/CWR）计数。
- 会话在最终话单中准确计一次，不计中间话单；没有 L2 信息时使用键 `65536`，不能从内层 IP 类型推断外层 Ethernet 类型。TCP 建连指标仅依赖可观察握手状态；只有客户端 RTT 有效或最终状态为已建连时计成功。重传取同一批累计话单的包数作分母；增量模式话单缺少累计分母，单独计入 `delta_records`。RTT 分客户端、服务端，不混合方向。DNS 只统计实际完成的响应，非零 RCODE 计失败。
- 32 个物理口以外归 `other_port`；EtherType 与应用 ID 各 1024 槽、最多探测八次，插入/合并溢出归各自的 `other`。所有窗口数值按 uint64 饱和；未触及容量或计数上限时为精确值。稀疏 JSON 直方图省略零项，键用十进制表示。分钟结果仅为本地过渡输出，未占用冻结字段 ID。
- 未新增第三方依赖；测试复用仓库的 DPDK、cmocka、libpcap、Python 及 Clang/libFuzzer。

## 第 2 部分：TopN 与行为摘要

- **TopN（Space-Saving）**：每 Worker、每分钟窗口对源/目的 IP、源/目的端口、会话（五元组，来自最终话单）和域名（`traffic_stats_domain`，ASCII 小写并去末尾点）各维护 256 个候选。表为最小堆加 512 槽开放寻址索引，命中、插入与替换均为 O(log n)，不分配内存。表满时替换当前最小项，新项计数为旧最小值加本次权重，`error` 记旧最小值，真实值落在 `[weight-error, weight]`。权重为字节，另带包数。键最长 64 字节，超长域名截断并置 `truncated`，哈希仍取完整规范化域名。应用 TopN 直接按第 1 部分的精确应用分布排序。
- **管理线程合并**：`traffic_stats_collect` 将各 Worker 的已封口表按键合并（同键相加，其中缺席方补其 `min_bound`），按 `(weight desc, key asc)` 确定性排序，输出前 `topn` 项（默认 100，上限 256，如 Top10 传 10）。每个维度另输出 `total`、`replaced`（替换次数）和 `min_bound`（任一未输出键的估计上界，含被 `topn` 截掉的项）。
- **HyperLogLog**：摘要窗口内每 Worker 按包数用 Space-Saving 跟踪至多 256 个源 IP；表满时替换包数最少的源，新源置 `partial` 并计 `evicted`（其寄存器只含替换后的观测）；合并时，若某 Worker 发生过淘汰而未保留该源，该源也置 `partial`。失败连接只计入 `failures`，不提高保留分数，每个源两组 p=8、256 字节寄存器，分别估算目的 IP 与目的端口基数（标准误差约 6.5%），小基数用线性计数修正。合并取寄存器逐项最大值，跨 Worker 不重复计数。另计源包数和失败连接数（最终话单中仅 SYN 或半开）。
- **Count-Min Sketch**：按目的 IP，4×1024，单元为 `[包, 字节, SYN]` 三个 uint64，单包一次计算 4 行哈希、更新相邻单元。估计值取 4 行最小值，仅可能高估，误差上界约为窗口总量的 `e/1024`（置信度 `1-e^-4`）。合并为逐单元饱和相加。
- **摘要窗口**：`sketch_s` 为可整除 60 的秒数（1、5、10、60 等），与分钟窗口共用 TSC 锚点和相同的四槽 acquire/release 封口/回收协议；健康计数见 `traffic_stats_sketch_health`。管理线程用 `traffic_sketch_result_create` 预分配结果，调用 `traffic_stats_sketch_collect` 和 `traffic_stats_sketch_write`。
- **输出**：每窗口一行 `"kind":"traffic_sketch"`、`"version":1` JSON，含窗口、哈希名和种子、HLL 每源估计值与十六进制寄存器（只输出失败连接数、目的 IP 或目的端口估计值不小于 `min_spread` 的源），以及 CMS 三组计数的 `total` 和全部行。probe-ana 可直接读估计值，也可用相同哈希（`fmix64-chain`，种子已输出）跨窗口/跨设备合并寄存器和行，或在任意目的 IP 上查询 CMS。字段语义变动须提升 `version`。

## 需求对照与已知限制

| 需求 | 当前覆盖 |
| --- | --- |
| DP-STAT-01 | 硬件计数及分列丢包的秒级差值适配，阶段端口分布；缺 T20 软件丢包的端口归因和主程序接线 |
| DP-STAT-02、04 | L2/L3/L4/应用层的包、字节、完结会话统计，以及包长和 TCP 标志直方图 |
| DP-STAT-05 | TCP 指标及 HTTP/DNS 完成事务的时延、状态和失败计数；协议解析生产者、会话 L2 和精确握手标记接线待完成 |
| DP-STAT-07、DP-ANO-07 | 1 分钟管理线程归并及本地输出格式；数据库落地与更长窗口不在本分片 |
| DP-STAT-03 | IP、端口、应用、会话、域名 TopN 及多 Worker 合并；域名生产者（DNS/HTTP/TLS 解析器）接线待完成 |
| DP-ANO-01/02 | 源 IP 的目的 IP/端口 HLL、失败连接计数，目的 IP 的包/字节/SYN CMS；检测逻辑由 probe-ana 承担 |
| DP-STAT-06 | 由输出模块承担，不在本分片 |

测试中的三级 pipeline 走真实 T20 队列，使用单进程逐级泵送；应用 ID 由测试桩提供。生产主链部署、Redis/ClickHouse/Kafka 写入和跨 NUMA 聚合未实现，详见 [接口变更申请](../../docs/interface-change/T27-流量统计接入.md)。

## 验证

```sh
tools/ci_local.sh
meson test -C build/native --benchmark traffic-stats --verbose
meson test -C build/fuzz --suite fuzz traffic-stats-fuzz-smoke --print-errorlogs
build/fuzz/dp/stats/fuzz-traffic-stats -max_total_time=600
```

cmocka 覆盖长度边界、跨段读、坏偏移、分钟边界、空闲 Worker、积压与回收、稀疏降级、饱和、最终会话与事务指标；第 2 部分覆盖 Space-Saving 误差界、替换、跨 Worker 合并与并列排序、域名规范化与截断、HLL 精度与合并、CMS 查询与饱和、摘要窗口和源淘汰。PCAP 回归在 RTC 与三级 pipeline 下将两分钟 JSON（含 TopN）和摘要 JSON（HLL 寄存器、CMS 行）与独立离线脚本逐字段对照，复用 `tests/pcap/decode/part1.pcap` 及其解码基准注解。微基准排除解码与聚合，重复统计同一份 PCAP 的已解码样本，报告 ns/包。

## 进度记录

- 已完成：第 1 部分统计阶段、T20/T22 与解析器本地适配、分钟 JSONL；第 2 部分 Space-Saving TopN、跨 Worker 合并、HLL/CMS 行为摘要和 probe-ana 摘要输出，以及对应验证目标。
- 未完成：生产者和输出接线（接口待评审），域名生产者，摘要到 Kafka/probe-ana 的传输。
- 下一步：T27 两个分片均已完成，主序列继续 T30。
