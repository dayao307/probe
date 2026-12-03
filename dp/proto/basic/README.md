# T39 DHCP 和基础协议公共层

- 按 T11 阶段合同接收解码后的完整报文，不拼接独立数据报；丢弃仍分片、已截断或带隧道标记的报文。工作核私有、有界预分配哈希表按接入端口、最多八层 VLAN 与协议事务键分组；每桶四路、每会话四条待决事务。容量不足时替换组内最旧条目并计数；定时器每次扫描一桶，被访问的会话同时检查超时。单个数据报上限 16 KiB。
- DHCP 和 ARP 不要求 IP 会话共同标识；其余协议使用五元组及已提供的会话 ID。按需求 3.16 的协议专用规则，ICMP/NTP/SNMP 仅匹配应答时输出，DHCP 在 ACK/NAK 时输出；超时、会话释放、未匹配及驱逐不伪造应答。ARP 仅在映射首次出现或变化时输出。容量有限，驱逐后再次观察到相同映射可能再次输出。
- `emit` 和 `inspect` 为同步只读视图；后者暴露可配置截断的 DHCP 主机名/厂商标识、掩码团体名和 SNMPv3 用户名。字符字段中的不可打印字节替换为点。SNMP 用户名暂不能进冻结 XDR，见[接口申请](../../../docs/interface-change/T39-基础协议解析器接线.md)。
- 样本由 `python3 tests/pcap/gen/generate_basic.py` 生成。C 单测与 RTC/pipeline3 回归：`meson test -C build/native --print-errorlogs basic-unit basic-pcap-regression`。
- libFuzzer：以 Clang 和 `-Dfuzzing=true` 构建；`python3 tests/pcap/gen/generate_basic.py --fuzz-corpus build/basic-seeds` 后运行 `build/fuzz/dp/proto/basic/fuzz-basic -max_total_time=3600 -max_len=65536 build/basic-seeds`。
- 微基准：`build/native/dp/proto/basic/bench-basic build/basic-seeds/{dhcp-lease,arp-mapping-change,icmp-echo4,ntp-client-server,snmp-v2c}`，计时只包括完整报文解析、事务处理和同步回调，不包括收包、解码、序列化或落盘。
