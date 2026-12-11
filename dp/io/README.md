# dp/io — 端口接入（T20）

## 设计说明

`dp_port.{h,c}` 把端口配置拆成两步：

1. **能力探测**：`rte_eth_dev_info_get` → `struct dp_port_caps`（队列数、描述符上下限、RETA 大小、key 长度、`max_mtu`、`max_rx_pktlen`、RSS 算法与 hash 类型、RX offload）。
2. **纯计算规划** `dp_port_plan_build`：根据能力与请求生成 `struct dp_port_plan`，并用 `fallbacks` 位记录每个降级；不访问硬件，可直接单测。

`dp_port_setup` 再按规划执行 `rte_eth_dev_configure`、RX/TX 队列、MTU、RETA 写入、混杂模式与启动。

| 能力 | 配置 | 缺失时的软件后备（`DP_PORT_FB_*`） |
|------|------|------------------------------------|
| RSS | `RTE_ETH_MQ_RX_RSS`，hash 类型 IPv4/IPv6 + TCP/UDP（与能力取交集） | `SW_RSS`：单队列，多核分发由 pipeline2 软件对称哈希承担；`RSS_HF_PARTIAL`：只缺部分类型 |
| 对称 key | `0x6d5a` 重复填满设备 key 长度（hns3 40 B） | — |
| 对称 Toeplitz `rte_flow` | `rte_flow_validate` 探测 `SYMMETRIC_TOEPLITZ` | `NO_SYM_FLOW`：只用对称 key 方案 |
| RETA | `reta[i] = i % 队列数`，两口同一函数生成；启动后读回比较 | — |
| Jumbo | MTU 9600（帧 9618） | `MTU_CLAMPED`：按 `max_mtu`/`max_rx_pktlen` 收敛 |
| 多段 mbuf | 帧长 > 单 mbuf 数据区时开启 `RTE_ETH_RX_OFFLOAD_SCATTER` | `NO_SCATTER`：PMD 不声明时由 PMD 自行成链（net_pcap 即如此） |
| 描述符 | `port.rx_desc` | `DESC_CLAMPED`：收敛到设备上下限 |
| 硬件时间戳 | — | `SW_TIMESTAMP`：RTC 层每 burst 取 TSC |

端口只收不发：TX 只建 1 个 64 描述符的占位队列（部分 PMD 要求至少一个 TX 队列），业务代码不调用 `rte_eth_tx_burst`。

## 设计决策

- RSS 是端口全局配置（T02 结论），因此不按队列区分 hash 函数；对称性靠对称 key 保证，`rte_flow` 对称 Toeplitz 只做能力记录。
- 无 RSS 时请求多队列直接报错而不是静默单队列，避免 RTC 多核“空转”。
- RETA 上限 512 项、key 上限 64 B，超过视为不支持 RSS 并降级。

## 需求对照

| 需求 | 实现 |
|------|------|
| DP-IN-02 | 描述符 ≤ 32768，队列数按 Worker 数配置 |
| DP-IN-03 | MTU 9600 + SCATTER 多段 mbuf |
| DP-IN-05 | 时间戳能力探测与软件后备标志 |
| DP-IN-07 | 双口相同对称 key 与 RETA，`dp_port_reta_equal` 启动校验 |
| DP-REL-04 | `dp_port_read_counters`：`ipackets/ibytes/imissed/ierrors/rx_nombuf` |
| DP-REL-01 | 管理核发出过载采样请求，RX 核用 `rte_eth_rx_queue_count` 检测队列占用是否达到 75% 并发布结果 |

## 测试

- `tests/unit/test_dp_port_plan.c`：hns3 能力（T02 记录）下 31 队列/RETA 512/key 40/SCATTER；MTU、描述符、hash 类型降级；net_pcap 无 RSS 单队列；非法请求。
- `tests/netpcap/run.py`：net_pcap 实际配置与收包，含双口和 9600 B Jumbo。

## 已知限制

- hns3 实卡配置路径（RETA 写入、对称 flow 校验）只在规划层单测，需在鲲鹏网卡上线验证。
- 未实现端口链路状态/光功率监测（DP-IN-08，后续管理线程任务）。
- 不支持队列深度查询的 PMD 不产生 RX 队列压力信号，管理核仍观察端口 `imissed` 和 pipeline 水位。

## 进度

- 已完成：能力探测、规划、配置、RETA/key 一致性校验、计数读取。
- 未完成：链路监测、运行时 RETA 调整。
- 已完成（T20 第 2 部分）：`SW_RSS` 场景由 pipeline RX 级 `dp_symhash_stage`（`dp/core/dp_symhash.c`）计算软件对称哈希并分发到 Worker/会话核。
- 已完成（T20 第 3 部分）：管理线程按 `run.stats_interval_ms` 调用 `dp_port_read_counters()` 汇总各端口 `ipackets/ibytes/imissed/ierrors/rx_nombuf`，经 `stats` 命令与 mmap 快照对外提供。
- 已完成（T70）：管理线程响应 `stats` 时通过 `dp_port_read_link()` 调用 `rte_eth_link_get_nowait`，不等待链路协商，也不增加 Worker 热路径开销。仅在 Unix Socket 返回的 `ports[]` 增加链路字段；共享内存布局保持不变。
- 已完成（T20 第 4 部分）：由 RX 核采样本核队列、管理核聚合积压与 `imissed`。
- 下一步：T21 第 1 部分（`dp/decode`）；接线后再验证 hns3 在真实过载下的行为。

## 新增依赖

无（DPDK ethdev / rte_flow，BSD-3-Clause）。
