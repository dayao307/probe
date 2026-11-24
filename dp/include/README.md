# T11 数据面公共接口

## 设计说明

- 所有头文件可独立包含，使用 C11 类型与原子；公共实现位于 `dp/core/`。
- 阶段回调采用实现方案 3.1 的批处理签名；RTC 桩调度器以固定 32 项数组运行，不分配内存，限制最多 16 个阶段和 512 次批处理分派。
- `pkt_meta` 固定为 128 B，作为 mbuf 私有区 ABI；包含规范化五元组和独立方向位、软件对称哈希；时间戳为 TSC，网卡硬件时间戳不可用时不切换到其他时钟。
- `dp_flow` 固定为 4 条 64 B 逻辑布局行，整体按 `RTE_CACHE_LINE_SIZE` 对齐。每条布局行有唯一写入阶段；跨核读取依赖 pipeline 队列的 release/acquire 语义。`inflight` 使用 C11 atomic，并以关闭哨兵阻止新增引用。
- 为容纳 CL0 的所有定稿字段，双向包/字节计数器以 6 字节小端形式存储；加法溢出时返回失败并保持原值，不回绕。容量约为每方向 2^48−1，后续需要结合会话最长时长评审。
- `session_id` 位域为启动秒数 32、实例号 2、lcore 8、本核本秒序号 22；编码不依赖跨核协调，序号耗尽时拒绝生成而不回绕。
- 事件头固定 32 B、采用小端序；TLV 解码不复制数据，最大事件 64 KiB、每事件最多 256 个 TLV。公共字段 ID 0–255 保留给 T12 schema。
- RCU/config 只提供固定容量的原子指针发布与读者 epoch 桩；管理线程负责对象分配，调用方须等待可回收后再释放旧配置。
- MPM 使用编译期可选的 `libhs`；每个并发 Worker 必须独占其 scratch/stream，上层负责规则生命周期。
- `log.h` 提供冷路径 sink 宏。逐包阶段不得调用日志接口。

## 已知限制

- RTC 调度器是接口验收桩，不实现 `rte_ring`、DPDK EAL、三级 pipeline 线程编排或跨核 QSBR 生命周期。
- flow 计数器为 48 位；`dp_flow_counter48_add()` 在溢出时返回 `false`，调用方必须计数并采取降级/扩展策略。
- RCU 对象回收、事件环内存池、解析器上下文与检测状态的创建/销毁由后续模块管理。
- proto_parser 与 detect_buf 只验证输入边界，不实现协议解析或检测规则。
- MPM 只提供编译和扫描接口，未实现规则序列化、反序列化或匹配结果聚合。

## 需求对照

| 需求 | 接口 |
|---|---|
| T11 / DP-IF 阶段调度合同 | `dp_stage.h` |
| DP-IN 报文元数据及网卡 TSC 标记 | `pkt_meta.h` |
| DP-FLOW 会话状态、session_id、在途保护 | `flow.h` |
| DP-TCP 重组状态归属 | `flow.h` CL1 |
| DP-APP / DP-META 流式解析接口与检测缓冲区 | `proto_parser.h`、`detect_buf.h` |
| DP-IDS / DP-OUT 二进制事件与每 Worker SPSC 环 | `event.h` |
| DP-IF 统计、热更新与 RCU 发布 | `stats.h`、`config.h`、`rcu.h` |
| T41 匹配封装 | `mpm.h` |
| DP-REL 有界资源约定 | `mempool_limits.h` |
| 热路径禁止日志打印 | `log.h` |

## 进度记录

- 已完成：T11 公共头文件、最小实现、独立头文件编译检查、cmocka 单测和事件 TLV fuzz harness。
- 未完成：T20 实际调度/网卡接入、T12 schema 生成、完整 RCU/QSBR 回收及生产 MPM 生命周期。
- 下一步：T20 使用 `dp_stage_run_rtc()` 验收接口后接入真实批处理与 DPDK 环；T12 将生成 TLV 字段定义。
