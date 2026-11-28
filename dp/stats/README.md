# T27：流量统计（第 1 部分）

## 设计说明

- `traffic_stats_stage` 是只读的 T11 `dp_stage`，接在解码和应用识别之后。初始化用 `traffic_stats_create` 在指定 NUMA 节点预分配；`ctx.user_data` 为当前执行核的统计对象。逐包仅更新本地计数，不取系统时间、不修改 mbuf 或会话。可在 RTC 或 pipeline 中使用；每个统计对象在任一时刻只允许其所有者核调用阶段、计时器和适配函数。
- 所有生产者使用相同的 TSC 频率和 UTC 分钟锚点，窗口为左闭右开。包按 `pkt_meta.timestamp_tsc` 归窗，最终会话和事务按调用方提交的完成 TSC 归窗。不同分钟的观测可在有可用槽且未封口时交错到达；所有者须在空闲时也调用 `traffic_stats_tick`，并提交不会再收到更早数据的水位。管理线程在所有生产者封口后按序调用 `traffic_stats_collect`，再调用 `traffic_stats_write` 输出版本 1 JSONL；只有管理线程序列化或写出。
- 每生产者四个固定窗口槽。Worker 用 release 发布封口的槽和水位，管理线程 acquire 后读取，只合并已封口的窗口；清空后 release 归还，Worker acquire 后复用。未封口的窗口不读取，因而不会产生被撕裂的窗口。迟到、非法 mbuf 私有区和积压丢弃观察值计入 T11 `DP_STAT_DROPS`；其中槽未归还导致的丢弃另计 `DP_STAT_RING_FULL`。这些是采集质量计数，不是转发丢包数。积压解除后当分钟可恢复采集。
- 网络性能使用生产者已识别的结果：T22 最终话单提供 TCP；HTTP/DNS 完成钩子提供状态码与响应时延，不在本模块实现协议解析。JSON 保存时延样本数、微秒总和、最大值；平均时延为总和除以样本数。建连率为 `tcp.success/tcp.attempts`，重传率为 `tcp.retransmits/tcp.packets`，DNS 失败率为 `dns.failures/dns.latency.count`。分母为零表示无样本。
- T20 管理线程可每秒读取端口硬件累计值并调用 `traffic_stats_port_sample`、`traffic_stats_port_delta`，得到 PPS/BPS、错包以及分列的硬件丢包、软件队列丢包和处理丢包。拒绝时间倒序及计数器重置（下一次以新样本作基准）；不将 `rx_nombuf` 与设备丢包相加。窗口内的 `ports` 则统计到达本阶段的包、字节、完结会话，不与入口硬件值混用。

## 设计决策

- 物理端口按 DPDK port ID，L2 取外层 Ethernet 去除最多八层 VLAN 后的原始类型/长度字段；L3/L4 用解码元数据（已解隧道时为内层），TCP 旗标使用相同内层或外层 L4 偏移；不可读的 TCP 头独立计数。JSON 的 L3 键 `0/1/2` 分别表示非 IP/IPv4/IPv6；非 IP 的 L4 键为 `0`。应用 ID 来自逐包的分类结果，`0` 为未知，不对识别前的包追溯重分类。
- 包长为当前 mbuf 字节数（不补 FCS 或展开截断前长度），区间索引 0–6 为 ≤64、65–127、128–255、256–511、512–1023、1024–1518、>1518；标志按 TCP 头的 8 位组合（包括 ECE/CWR）计数。
- 会话在最终话单中准确计一次，不计中间话单；没有 L2 信息时使用键 `65536`，不能从内层 IP 类型推断外层 Ethernet 类型。TCP 建连指标仅依赖可观察握手状态；只有客户端 RTT 有效或最终状态为已建连时计成功。重传取同一批累计话单的包数作分母；增量模式话单缺少累计分母，单独计入 `delta_records`。RTT 分客户端、服务端，不混合方向。DNS 只统计实际完成的响应，非零 RCODE 计失败。
- 32 个物理口以外归 `other_port`；EtherType 与应用 ID 各 1024 槽、最多探测八次，插入/合并溢出归各自的 `other`。所有窗口数值按 uint64 饱和；未触及容量或计数上限时为精确值。稀疏 JSON 直方图省略零项，键用十进制表示。分钟结果仅为本地过渡输出，未占用冻结字段 ID。
- 未新增第三方依赖；测试复用仓库的 DPDK、cmocka、libpcap、Python 及 Clang/libFuzzer。

## 需求对照与已知限制

| 需求 | 当前覆盖 |
| --- | --- |
| DP-STAT-01 | 硬件计数及分列丢包的秒级差值适配，阶段端口分布；缺 T20 软件丢包的端口归因和主程序接线 |
| DP-STAT-02、04 | L2/L3/L4/应用层的包、字节、完结会话统计，以及包长和 TCP 标志直方图 |
| DP-STAT-05 | TCP 指标及 HTTP/DNS 完成事务的时延、状态和失败计数；协议解析生产者、会话 L2 和精确握手标记接线待完成 |
| DP-STAT-07、DP-ANO-07 | 1 分钟管理线程归并及本地输出格式；数据库落地与更长窗口不在本分片 |
| DP-STAT-03、DP-ANO-01/02 | 第 2 部分：TopN、HLL、Count-Min Sketch；不是本分片的近似统计 |
| DP-STAT-06 | 由输出模块承担，不在本分片 |

测试中的三级 pipeline 走真实 T20 队列，使用单进程逐级泵送；应用 ID 由测试桩提供。生产主链部署、Redis/ClickHouse/Kafka 写入和跨 NUMA 聚合未实现，详见 [接口变更申请](../../docs/interface-change/T27-流量统计接入.md)。

## 验证

```sh
tools/ci_local.sh
meson test -C build/native --benchmark traffic-stats --verbose
meson test -C build/fuzz --suite fuzz traffic-stats-fuzz-smoke --print-errorlogs
build/fuzz/dp/stats/fuzz-traffic-stats -max_total_time=600
```

cmocka 覆盖长度边界、跨段读、坏偏移、分钟边界、空闲 Worker、积压与回收、稀疏降级、饱和、最终会话与事务指标。PCAP 回归在 RTC 与三级 pipeline 下将两分钟 JSON 与独立离线脚本逐字段对照，复用 `tests/pcap/decode/part1.pcap` 及其解码基准注解。微基准排除解码与聚合，重复统计同一份 PCAP 的已解码样本，报告 ns/包。

## 进度记录

- 已完成：第 1 部分统计阶段、T20/T22 与解析器本地适配、分钟 JSONL，以及对应验证目标。
- 未完成：生产者和输出接线（接口待评审）、第 2 部分的 TopN/HLL/Count-Min Sketch。
- 下一步：本 PR 合入后从 `origin/main` 开 `feature/T27-part2`，使用 `docs/AI开发提示词.md`「T27 dp/stats 流量统计」中的「续接提示词（第 2 个会话）」。
