# DP-APP：nDPI 应用识别

## 设计说明

- `app_ndpi_stage` 实现 T11 的 `dp_stage`。输入为已解码并关联会话的 mbuf；以最内层有效 IP 为 nDPI 输入，普通报文的长度来自 IP 首部，并与链总长度和载荷范围交叉检查。T21 重组后清除元数据分片标志，但保留首片头；识别阶段只在 scratch 中更新首片头的长度和分片位，不改原报文。无载荷、未重组分片和截断包不占额度。最多接受 64 段，跨段 IP 包复制到实例的 65,535 字节 scratch；超长的 IPv6 包不提交。
- 每个实例有独立 nDPI 模块和固定容量的 DPDK NUMA 内存槽（1–8,192 个）；同一会话两个方向必须由同一个实例处理。每会话最多提交八个载荷包；首个载荷前额外提交至多三个按序的无载荷 TCP 握手包（SYN、SYN-ACK、ACK），不占载荷额度，其余无载荷包跳过。nDPI 返回已分类或已进入只做监控的状态即释放，或在第八个载荷包及会话提前结束时调用 `ndpi_detection_giveup()` 后释放。取应用 ID（没有则取主协议 ID），写入 `dp_flow.cl2.app_id` 和当前包的 `pkt_meta.app_proto_id`；后续包只复制最终 ID。
- `recognition_state` 由 app 阶段独占写，用于记录终态或本实例槽索引。未使用保留字段，不占用协议解析器的 `parser_state`。持久状态池或 nDPI 辅助池不足会将该会话终止为未知 ID、降级状态，并分别计数；未完成会话需由拥有实例的线程调用 `app_ndpi_flow_close()`，销毁接口拒绝未排空的实例。

## 设计决策

- 使用未改动的 **nDPI 6.0（LGPLv3）** 共享库，构建由 Meson 通过 pkg-config `libndpi` 查找，冷启动验证 API 和 flow 对象尺寸；使用商用 LGPL 模式，不启用 ntop 双许可证解析器。既有依赖 DPDK 24.11（BSD-3-Clause）、测试依赖 cmocka 1.1.5 兼容（Apache-2.0）及 libpcap 1.10 兼容（BSD-3-Clause 系列）沿用项目环境。
- `app_ndpi_init()` 必须早于进程内所有 nDPI 调用，并由单线程在启动 Worker 前执行。注册 nDPI 全部内存回调：冷路径使用系统分配器，热路径由线程本地作用域选择所属实例的预分配大小类，最多尝试五类（256 B、1 KiB、4 KiB、16 KiB、128 KiB，数量分别为 `4N`、`2N`、`N`、`ceil(N/8)`、`ceil(N/64)`）。空闲块按 LIFO 复用，失败不回退到系统分配器。按槽配置约 11 KiB 辅助池（末两类向上取整），另计 nDPI flow 槽、模块及 scratch。
- 不传 nDPI 全局上下文，使用本地 LRU，不启用需要外部查询的主机名检查或动态地址缓存。禁用调用墙钟的 NetFlow/IPFIX 解析、TLS 证书有效期解析及外部 libgcrypt 构建中的 QUIC 解析；报文时间取自上游 TSC。调度间的可见性依赖 T11 队列 release/acquire，统计在实例所属线程或停机后读取，不做跨核直接轮询。

## 已知限制与需求对照

| 需求 | 本分片状态 |
|---|---|
| DP-APP-01 | 提供 nDPI 有界识别；PCAP 覆盖 8443 上的明文 HTTP。关闭/到额时保留 nDPI 端口和 IP 回退识别。 |
| DP-APP-02 | 未验证 ≥ 2,000 种或 ≥ 95% 准确率；合成样本不代表真实流量。 |
| DP-APP-03 | nDPI 6.0 商用 LGPL 模式不加载 (D)TLS、DHCP、QUIC、DNS 双许可证解析器；不能据此承诺 SNI、证书或 DNS 关联覆盖。 |
| DP-APP-04、DP-APP-05 | 第 2 部分实现特征库、RCU 热更新和自定义应用。 |
| DP-APP-06 | 写内部 flow ID；外部话单名称、分类和识别依据接线待接口评审。 |
| DP-META、DP-SEC-02 | 协议元数据解析不属于本分片；外部输入阶段封装有 libFuzzer harness。 |

## 进度记录

- 已完成：有界 nDPI 6.0 封装、DP-APP 阶段、收尾适配、cmocka、RTC/pipeline3 PCAP 字段回归、模糊测试和两段热路径微基准。
- 未完成：生产主链及最终话单接线，见 [T30 应用识别阶段接入申请](../../docs/interface-change/T30-应用识别阶段接入.md)。
- 下一步：本分片合并后开始 T30 第 2 部分；以 `docs/PROGRESS.md` 的最新交接为准。
