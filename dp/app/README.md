# DP-APP：nDPI 应用识别与自研特征库

## 设计说明

- `app_ndpi_stage` 实现 T11 的 `dp_stage`。输入为已解码并关联会话的 mbuf；以最内层有效 IP 为 nDPI 输入，普通报文的长度来自 IP 首部，并与链总长度和载荷范围交叉检查。T21 重组后清除元数据分片标志，但保留首片头；识别阶段只在 scratch 中更新首片头的长度和分片位，不改原报文。无载荷、未重组分片和截断包不占额度。最多接受 64 段，跨段 IP 包复制到实例的 65,535 字节 scratch；超长的 IPv6 包不提交。
- 每个实例有独立 nDPI 模块和固定容量的 DPDK NUMA 内存槽（1–8,192 个）；同一会话两个方向必须由同一个实例处理。每会话最多提交八个载荷包；首个载荷前额外提交至多三个按序的无载荷 TCP 握手包（SYN、SYN-ACK、ACK），不占载荷额度，其余无载荷包跳过。nDPI 返回已分类或已进入只做监控的状态即释放，或在第八个载荷包及会话提前结束时调用 `ndpi_detection_giveup()` 后释放。取应用 ID（没有则取主协议 ID），写入 `dp_flow.cl2.app_id` 和当前包的 `pkt_meta.app_proto_id`；后续包只复制最终 ID。
- **自研特征库与自定义应用（第 2 部分）**：通过 `app_ndpi_worker_attach_sig()` 可选绑定 `app_sig_manager` 与读端 RCU 槽位。`process_batch()` 每批调用一次 `dp_rcu_read_lock()` + `atomic_load_explicit(memory_order_acquire)` 获取不可变特征库快照，批末 `dp_rcu_read_unlock()`。
  - **识别优先级**：1) 用户自定义应用（`app_sig_match_custom`，支持 IPv4/IPv6 CIDR、L4 协议、端口范围、域名/SNI、有界载荷字面量/十六进制及大小写不敏感与偏移深度，多条件 AND 组合并按优先级排序）；2) 自研域名/SNI 特征库（热路径无分配提取 TLS ClientHello SNI、HTTP/1.x Host、DNS QNAME，精确匹配优先于最长后缀匹配）；3) nDPI 6.0 前 8 载荷包识别；4) 当 nDPI 到额或 `app_ndpi_flow_close()` 仍为未知时，使用槽内缓存的五元组经 IPv4/IPv6 CIDR 最长前缀匹配（LPM）兜底。
  - **RCU 热更新**：冷路径从 JSON 缓冲/文件或结构体构建全新不可变快照，全部校验通过后以 `memory_order_release` 原子发布并推进 `dp_rcu_domain` 纪元，旧快照移交退役槽位并在宽限期结束后延迟回收；任意校验失败原子拒绝，不影响在线快照。
- `recognition_state` 由 app 阶段独占写，用于记录终态或本实例槽索引。未使用保留字段，不占用协议解析器的 `parser_state`。持久状态池或 nDPI 辅助池不足会将该会话终止为未知 ID、降级状态，并分别计数；未完成会话需由拥有实例的线程调用 `app_ndpi_flow_close()`，销毁接口拒绝未排空的实例。

## 设计决策

- 使用未改动的 **nDPI 6.0（LGPLv3）** 共享库，构建由 Meson 通过 pkg-config `libndpi` 查找，冷启动验证 API 和 flow 对象尺寸；使用商用 LGPL 模式，不启用 ntop 双许可证解析器。既有依赖 DPDK 24.11（BSD-3-Clause）、yyjson 0.10（MIT）、测试依赖 cmocka 1.1.5 兼容（Apache-2.0）及 libpcap 1.10 兼容（BSD-3-Clause 系列）沿用项目环境，无新增第三方依赖。
- **应用 ID 命名空间**：为与 nDPI（`1..32767`）隔离且无损写入 `uint16_t pkt_meta.app_proto_id` 与 `uint32_t dp_flow.cl2.app_id`，定义 `0x8000..0xBFFF` 为自研内置特征库 ID 空间、`0xC000..0xFFFE` 为用户自定义应用 ID 空间；`app_ndpi_resolve_app()` 先查特征库元数据表再回退 `ndpi_get_proto_name()`。
- **热路径载荷匹配与 RCU 只读性**：由于 `mpm_ctx` 持有非线程安全 `scratch` 且 `mpm_scan_block` 不返回命中规则 ID，自定义应用载荷特征在不可变 RCU 快照中采用无状态纯 C 有界字面量匹配（单包最多扫描 2,048 字节、模式最长 128 字节），不直接调用 Hyperscan/Vectorscan，保证多核无锁并发读且在无 libhs 的交叉/ARM 环境下行为完全一致。
- `app_ndpi_init()` 必须早于进程内所有 nDPI 调用，并由单线程在启动 Worker 前执行。注册 nDPI 全部内存回调：冷路径使用系统分配器，热路径由线程本地作用域选择所属实例的预分配大小类，最多尝试五类（256 B、1 KiB、4 KiB、16 KiB、128 KiB，数量分别为 `4N`、`2N`、`N`、`ceil(N/8)`、`ceil(N/64)`）。空闲块按 LIFO 复用，失败不回退到系统分配器。
- 不传 nDPI 全局上下文，使用本地 LRU，不启用需要外部查询的主机名检查或动态地址缓存。禁用调用墙钟的 NetFlow/IPFIX 解析、TLS 证书有效期解析及外部 libgcrypt 构建中的 QUIC 解析；报文时间取自上游 TSC。

## 已知限制与需求对照

| 需求 | 当前状态 |
|---|---|
| DP-APP-01 | 提供 nDPI 6.0 有界识别（覆盖 8443 明文 HTTP）与自研域名/SNI/IP 前缀识别。 |
| DP-APP-02 | 内置国内常见应用示例特征库（WeChat/WeCom/DingTalk/Feishu/Douyin 等）及 JSON 加载；尚未验证 ≥ 2,000 种或 ≥ 95% 真实流量准确率（依赖商业特征库数据与标准测试集）。 |
| DP-APP-03 | nDPI 6.0 商用 LGPL 模式不加载 (D)TLS/DNS/QUIC 双许可证解析器；第 2 部分已补齐热路径无分配 TLS ClientHello SNI、HTTP Host 与 DNS QNAME 提取用于自研特征库识别；证书/JA3/JA4 与 DNS 跨流关联由 T32/T33 协议解析衔接。 |
| DP-APP-04 | 已实现不可变快照 + `dp_rcu_domain` 原子热更新、JSON 离线/在线文件重载、校验失败保留旧快照与宽限期回收；控制面下发通道待 T50/T20 装配。 |
| DP-APP-05 | 已实现用户自定义应用（IPv4/IPv6 CIDR、L4 协议、端口范围、域名/SNI、有界载荷特征、优先级排序与 JSON 配置）。 |
| DP-APP-06 | 写内部 flow ID，提供 `app_ndpi_resolve_app()` 与 `enum app_match_basis` 识别依据；外部话单名称、分类和识别依据接线待接口评审。 |
| DP-META、DP-SEC-02 | 协议元数据解析归 T31~T3A；nDPI 封装与自研特征库/提取器均有 libFuzzer harness。 |

## 进度记录

- 已完成（第 1 部分）：有界 nDPI 6.0 封装、DP-APP 阶段、收尾适配、cmocka、RTC/pipeline3 PCAP 字段回归、模糊测试和两段热路径微基准。
- 已完成（第 2 部分）：自研特征库（域名/SNI/IPv4/IPv6 前缀 LPM）、热路径无分配 TLS SNI/HTTP Host/DNS QNAME 提取、自定义应用（IP/端口/L4/域名/载荷）、JSON 加载与 RCU 热更新、`app_ndpi_stage` 集成、cmocka、RTC/pipeline3 PCAP 回归、libFuzzer 与微基准。
- 未完成：生产主链、控制面特征库热更新下发及最终话单接线，见 [T30 应用识别阶段接入申请](../../docs/interface-change/T30-应用识别阶段接入.md)。
- 下一步：T30 全部完成；合入后按主序列启动 **T31 第 1 部分**（HTTP/1.x 协议解析），以 `docs/PROGRESS.md` 的最新交接为准。
