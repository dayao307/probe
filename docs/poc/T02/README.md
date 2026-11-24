# T02 hns3 网卡能力验证（第一部分：能力查询）

测试时间：2026-11-24；设备：鲲鹏 920 5252C，openEuler 24.03 LTS SP1，内核 6.6.0-129；DPDK 24.11.3（/usr/local），驱动 net_hns3，固件 1.21.0.1。
端口：NUMA0 `0000:7d:00.0/1`，NUMA1 `0000:bd:00.0/1`，均已绑定 vfio-pci，**未接线（Link speed: None）**。
方法：`dpdk-testpmd -i --rxq=16 --txq=16`，命令见 `cmds.txt`，原始输出见 `testpmd_numa0.log`、`testpmd_numa1.log`。两个 NUMA 的结果一致。

## 结果

| 项目 | 结果 | 对设计的影响 |
|---|---|---|
| 每端口最大 RX/TX 队列 | 64 / 64 | 每 NUMA 31 个 Worker 各占每口 1 个队列，够用 |
| 每队列最大描述符 | 32768 | 可按需加大 RX 环 |
| RSS 重定向表 | 512 项 | — |
| RSS 哈希键 | 40 字节 | 可配置对称键 |
| RSS 支持的流类型 | ipv4/ipv6 的 tcp、udp、sctp、frag、other | — |
| 对称 RSS（rte_flow `func symmetric_toeplitz`） | ipv4-tcp、ipv4-udp、ipv6-tcp 规则 validate 均通过 | RTC 模式的前提条件在能力层面成立；驱动提示 hash 函数、键、队列是**端口全局配置**，不能按规则分别设置 |
| rte_flow 其它动作 | drop、queue、mark、count、VXLAN 模式匹配 validate 均通过 | 可用于硬件预过滤和打标 |
| RX 硬件时间戳（RX_OFFLOAD_TIMESTAMP） | **不支持**（RX 卸载能力中没有 TIMESTAMP） | DP-IN 时间戳改用 TSC 软件时间戳（收包后批量打戳），精度按微秒级标注 |
| 其它 RX 卸载 | VLAN_STRIP、IPv4/TCP/UDP/SCTP 校验和、LRO、SCATTER、KEEP_CRC、RSS_HASH | 旁路采集不开 LRO、VLAN_STRIP |

## 未完成（需要接线和 TRex）

- 对称 RSS 的实际效果（同一会话双向报文落同一队列）：validate 只证明驱动接受规则，必须用真实双向流量确认；同口与双口（两个物理口的上下行）都要测。
- 64B / 128B / IMIX 单口与双口收包上限、丢包点。
- 双口跨端口对称（上下行分别从两个口进入时是否落到同一 Worker）。
