# DHCP

**进度（T39 第 2 部分）**：已实现 DHCPv4 Ethernet BOOTP 校验、Option 12/51/52/53/60、同一接入域按 xid/客户端 MAC 匹配租约。ACK/NAK 输出话单，ACK 可使用 yiaddr 或续约的 ciaddr；未见请求的 ACK/NAK 也输出，但不推断时延。保留 Discover 中的主机信息，按有界窗口去除重复应答。未实现 DHCPv6 和 BOOTP。

匹配到 DHCPINFORM 的应答只确认配置参数，不生成租约话单。

需求：3.7 DP-META-01/03、3.16 dhcp、附录 A.4。容量、验证与生产接线下一步见[公共层](../basic/README.md)。
