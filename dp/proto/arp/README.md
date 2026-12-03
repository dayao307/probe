# ARP

**进度（T39 第 2 部分）**：已实现 Ethernet/IPv4 ARP 请求与应答中的源 IP/MAC 学习，忽略零源 IP 探测；按接入端口及 VLAN 范围识别首次映射和 MAC 变化，不重复输出相同映射。未实现 IPv6 邻居发现。

需求：3.7 DP-META-01、3.16 basic、附录 A.4。容量、验证与生产接线下一步见[公共层](../basic/README.md)。
