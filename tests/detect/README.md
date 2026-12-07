# T42 第 3 部分：T13 检出率与 Suricata 对照

## 复现与计数口径

```sh
python3 tests/detect/evaluate.py --probe build/native/dp/detect/engine-pcap \
  --suricata suricata --json build/t13-detect-results.json
```

使用 T13 [清单](../pcap/MANIFEST.yaml)校验 PCAP SHA-256，重放所有 `attack`
正样本和 `protocol` 负样本，略过框架自测等 `support` 样本。两引擎逐文件、
独立读取同一份 `t13.rules`，不加载 Suricata 的默认规则。扫描与 DoS/DDoS
规则使用协议、TCP 精确标志（适用时）和时间窗内的计数，不使用文件名、编号、
固定 IP 或样本内容标记；其他类别保留合成内容签名。

- 扫描：按源地址累计 2 秒内 6 个匹配包，覆盖 TCP SYN、FIN、NULL、Xmas、
  ICMP 和 UDP traceroute。TCP 使用 `flow:stateless`，仅 SYN 的规则不计 SYN-ACK。
- DoS/DDoS：按目的地址累计 2 秒内 12 个匹配包，覆盖 TCP SYN、ICMP，
  以及 UDP 的普通端口、DNS、NTP 和 Memcached 请求。多个来源可合并计数。
- `threshold:type both` 在达到门槛时告警一次。这里检测的是包的频率，
  不验证目标唯一性、响应放大或真实网络上的攻击；门槛不适用于生产环境。
  聚合由引擎按 IP 跟踪，不使用当前单会话桩的 flowbits 代替跨会话计数。

原先 12 个行为正样本各只有一帧；清单保留这 12 个样本及原有 155 个协议
负样本，重新生成行为正样本为多包序列，并新增六个必须零告警的负对照：
单 SYN、慢速 SYN、分散源地址的 SYN、SYN-ACK、慢速 DNS、分散目的地址的 DNS。
Probe 的自定义规则重放使用 PCAP 时间戳；其单会话桩不代表生产会话管理、
重组、协议归一化或跨 Worker 计数。Suricata 以独立进程离线重放，仅绕过
合成语料的校验和。规则或重放错误不会被算作漏报。

一份正样本须至少生成一条正确类别的 SID 告警才算检出，其他类别单独统计；
负样本出现任何规则告警即算误报。按 PCAP 比较 SID 集合，不比较时间和告警顺序。
只运行 Probe 时省略 `--suricata`；默认 Probe 检出率低于 95%、误报率高于
1% 或任一行为负对照告警时返回非零。夜间对照的 `--report-only` 仅豁免指标退出码。

## x86 对照结果：Suricata 7.0.17

| 引擎 | T13 检出率（要求 ≥ 95%） | 基准协议样本误报率（要求 ≤ 1%） |
|---|---:|---:|
| Probe | 42/42（100.00%） | 0/161（0.00%） |
| Suricata | 41/42（97.62%） | 0/161（0.00%） |

203 份 PCAP 中的 SID 集合差异为 **1/203**；两引擎均无错类告警，
六个新增负对照均无告警。

| T13 分类 | Probe | Suricata |
|---|---:|---:|
| 漏洞利用、SQL 注入、XSS、命令注入、文件包含、WebShell | 各 3/3 | 各 3/3 |
| 木马 C2、蠕虫、挖矿、暴力破解 | 各 3/3 | 各 3/3 |
| 扫描 | 6/6 | 6/6 |
| DoS/DDoS | 6/6 | 5/6 |

唯一差异是 `attacks/dos-ddos/sample-03.pcap`（多源 ICMP）：Probe 报
SID 42022，Suricata 无告警。Suricata 单文件复跑确认解码了 12 个 ICMPv4
包，整次重放统计抑制了 8 次告警候选；该统计不分 SID，不能据此断定该
版本未达到 42022 门槛的内部原因。未为两引擎分别调规则。
这些数据是离线合成语料的验收结果，不代表生产检出率或误报率。
