# T22 会话管理（第 1 部分）

## 设计说明

- 每个会话 Worker 持有一个无多写者标志的私有 `rte_hash`，索引申请容量为会话容量的 1.5 倍。会话和私有索引节点在启动时用 DPDK NUMA 分配器预分配，正常 EAL 使用大页，测试允许 `--no-huge`。每 NUMA 2000 万会话由接入方分配至各 Worker；T11 定义的每个会话仍为 256 B，额外的私有节点和哈希内存另计。
- 五元组用网络字节序；先比较 IP 字节序列，同 IP 才按端口数值排序。补零未使用的 IPv4 联合体部分和保留字段。方向基准为观察到的首包，后续反向包命中同一会话。按批次查找和预取会话热行；批内后续未命中项复查，避免重复创建。先保护所有批查命中，再保护本批新建会话，避免淘汰仍要交给下游的指针。
- 两层各 64 槽，低层 1 秒粒度，高层 64 秒粒度，支持最长 3600 秒超时。槽使用预分配侵入链表，超时依据最后活跃 TSC 向下取整到秒。活跃时只更新末包时间；轮到旧槽时复核、再调度。按工作预算分批推进，忙会话下一秒重试，可通过阶段 timer 在空闲时推进。
- 满表优先尝试淘汰最久未活跃的可释放会话，最多扫描 32 个候选。哈希桶拥塞、批内保护，以及在途引用或宽限期暂时阻止复用时，不建表但报文继续处理，`not_created_full` 加一。停机冲刷、老化、淘汰均经模块私有 `flow_release()`，但第 1 部分不输出话单。
- 哈希命中仍按包时间检查空闲截止时间，不依赖时间轮及时扫完；若旧会话因本批已绑定、在途引用或回收队列满而不能关闭，本包走无会话路径并增加 `not_created_expired_busy`，不刷新旧会话。
- 配置了回收队列的 pipeline 会话在引用归零后还要等 QSBR 宽限期才复用；直接回收模式仅适用于 RTC 或无跨核引用的调用方。调用方停止 Worker、排空下游后，通过 `flow_worker_flush()` 冲刷；若会话还在途或待回收，`flow_worker_destroy()` 拒绝释放存储。

## 设计决策

- 限速按 Worker 内的原始源 IP 开固定四路桶。时间按秒补充令牌，只在新建成功后扣令牌；不影响命中。用满额条目替换旧源不会让旧源获利；四路均未回满时拒绝新源，单列 `source_table_full` 计数。每 Worker 限制不能当作全实例全局限速；`source_rate=0` 关闭功能。
- 流对象与私有节点分离；不修改冻结布局，也不把跨阶段信息藏进保留位。只写 flow 阶段归属字段，跨核引用复用按 T11/T20 的原子在途计数与 QSBR 规则执行。运行中不得在没有同步的下游读取可变的会话计数/时间字段。
- 上游没有 IP 五元组（例如 ARP）或未建成会话时，保留降级逐包处理路径：`pkt_meta.flow=NULL`，有效 mbuf 不阻断。

## 需求对照与进度

| 要求 | 第 1 部分状态 |
|---|---|
| DP-FLOW-01 | 双向 IPv4/IPv6 五元组、首包方向；可选 VLAN/VNI 见接口申请 |
| DP-FLOW-02 / 03 | 支持按每 NUMA 2000 万分配；1000 万插入、反向查找、老化测试和每包微基准；100G 实际 CPS/容量及整机吞吐尚未实测 |
| DP-FLOW-05 | TCP/UDP/ICMP/其它分别可配；按 TCP 状态细分和中间话单待第 2 部分 |
| DP-FLOW-06 / 08 | 限定扫描的 LRU 淘汰、满表计数、按源令牌桶；TCP 半开优先待第 2 部分 |
| DP-FLOW-04 / 07、DP-XDR-03、附录 A.2 | 双向包/字节数及起止 TSC 已记录；TCP、其余统计、session_id 和最终/中间话单待第 2 部分 |

**已知限制**：T21 并行开发期间，PCAP 测试只对已有固定双向样本提供解码元数据桩；其 JSON 是内部会话状态，不是话单。当前 `probe-dp` 未装配 flow 阶段；主程序接线需每阶段上下文、timer、退出回调顺序，详见 [接口变更申请](../../docs/interface-change/T22-会话阶段接入.md)。

**下一步**：T22 第 2 部分，见 `docs/AI开发提示词.md` → “T22 dp/flow 会话管理” → “续接提示词（第 2 个会话）”。

## 验证命令

基于提交 `93cee2d`，鲲鹏 920 原生 `tools/ci_local.sh` 已通过：19 通过、5 跳过、0 失败。跳过项为 ClickHouse DDL（未安装 `clickhouse-local`）、aarch64 Meson configure（由原生构建覆盖）、话单完整性/out_seq（待 T28）、热路径性能基准（待 T71）和 Suricata 夜间对照。

```sh
tools/ci_local.sh
meson test -C build/native --print-errorlogs flow-table flow-table-10m flow-pcap-json
meson test -C build/fuzz --print-errorlogs fuzz-flow-smoke
build/fuzz/dp/flow/fuzz-flow -max_total_time=600 -max_len=256
build/native/dp/flow/bench-flow
```

1000 万测试单独运行并预留约 4.5 GiB EAL 内存，不配置大页；SAN 测试另需影子内存。没有新增第三方依赖。
