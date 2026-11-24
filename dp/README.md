# 数据面

数据面按实现方案 9.1 节保留 `core/`、`io/`、`decode/`、`flow/`、`app/`、`proto/`、`detect/`、`output/`、`xdr/`、`pcap/` 和 `tests/` 模块目录。`include/` 与 `core/` 提供 T11 公共接口和最小桩实现；协议解析、规则检测、DPDK 端口初始化和完整调度集成由后续任务实现。

## 进度记录

- 已完成：T10 数据面构建骨架；T11 阶段接口、报文元数据、会话布局、事件、统计、配置/RCU、MPM、内存上限和日志接口及 cmocka 测试。
- 未完成：T12 schema/话单模型；T20 EAL、网卡接入和 pipeline 队列集成；T21 及后续解析与检测模块。
- 下一步：在 T20 中连接 RTC 调度器与真实阶段，并接入 DPDK `rte_ring`/QSBR。
