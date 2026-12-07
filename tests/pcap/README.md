# PCAP 样本集

## 范围与依据

本目录包含离线合成的 P0 协议和攻击样本，以及回归框架自测报文。协议 P0 依据 `docs/需求文档.md` 的 DP-META-01；攻击 P0 依据 DP-IDS-02，扫描、暴力破解和拒绝服务场景同时覆盖 DP-ANO-01 至 DP-ANO-03 的代表性子类。

| 类别 | 每类样本数 | 合计 |
|---|---:|---:|
| HTTP/1.x、DNS、TLS/SSL、SMTP、POP3、IMAP、FTP、TFTP、SMB/CIFS、SSH、Telnet、RDP、VNC、DHCP、ARP、ICMP、NTP、SNMP | 5 | 90 |
| 漏洞利用、SQL 注入、XSS、命令注入、文件包含、WebShell、木马远控、蠕虫、暴力破解、挖矿 | 3 | 30 |
| 扫描探测、DoS/DDoS | 6 | 12 |
| 回归框架 smoke 支持样本 | 1 | 1 |
| **总计** |  | **133** |

所有 PCAP 均由本项目生成脚本使用 Python 标准库构造，清单标为“项目自有”，没有引入来源或许可证未确认的第三方流量。未采用 Scapy，以避免引入与依赖许可证约束不符的 GPL 依赖。样本很小，不使用 Git LFS，且均小于 10 MiB。攻击类样本只用于离线测试：扫描和 DoS/DDoS 使用多包时序，其余使用单包无害标记；不执行漏洞利用、认证尝试或流量放大，也不代表真实攻击的完整链路。

## 生成与校验

```sh
python3 tests/pcap/gen/generate_samples.py
python3 tests/regress/run.py --binary build/native/dp/probe-pcap-dump --update
python3 tools/check_licenses.py tests/pcap/MANIFEST.yaml
python3 tests/regress/run.py --binary build/native/dp/probe-pcap-dump
```

`MANIFEST.yaml` 为每个样本记录来源 URL、许可证、类型、类别、SHA-256、大小和预期要点。`tests/fuzz/corpus/` 中有 4 个畸形 Ethernet/IPv4/VLAN 种子。

在已有完整清单的工作树中，`python3 tests/pcap/gen/generate_samples.py --behavior-only`
仅重生成扫描、DoS/DDoS 和 `behavior-controls` 的 PCAP 与清单条目。

## 当前限制与后续

目前 `probe-pcap-dump` 仍是 T10 桩程序，期望 JSONL 只覆盖可读取的基础链路/网络/传输层五元组和包数；ARP 等不形成 IP flow 的样本对应空记录。它不验证应用协议字段、检测规则或攻击分类准确性。待 T12 冻结 `schema/fields.yaml` 并由后续解析器/检测任务完成后，再扩充预期字段与真实解析断言。
