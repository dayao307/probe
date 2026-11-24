# T01 离线性能基准（2026-11-24）

**全部为实测数字，但测试流量是合成数据**；用于修正实现方案的估算，不代表现网性能。

## 环境

| 项目 | 鲲鹏（目标平台） | x86 参考 |
|---|---|---|
| CPU | Kunpeng 920 5252C 2.6GHz，隔离核 24/25 单核 | 8 vCPU 虚拟机（Intel Xeon，型号未知），单核 3/5 |
| 系统 | openEuler 24.03 LTS SP1 | Ubuntu 22.04 |
| 多模匹配库 | Vectorscan 5.4.11（自编译） | Hyperscan 5.4.0（Ubuntu 包） |
| Suricata | 7.0.11 自编译，链接 Vectorscan，rustc 1.82 | 7.0.11 自编译，链接 Hyperscan，rustc 1.99 |
| 规则 | ET Open（suricata-7.0.3 版），52 个规则文件，52666 条 alert 规则，全部加载成功 | 同左 |

x86 是开发 VM，不是你的 x86 服务器，只能作数量级参考。

## 测试流量

`gen_bench_pcap.py` 生成的约 2GB PCAP：2432686 个包、47061 条流，按会话计 60% HTTP 明文（部分 zlib 压缩）、30% 类 TLS 随机载荷、10% DNS，平均包长约 870B，TCP 握手挥手完整、校验和正确。
TLS 载荷来自 `os.urandom`，两台机器的文件内容不同（统计特征相同）。HTTP 载荷由一组常见词（login、admin、select、script 等）随机拼成，**命中规则模式的概率远高于真实流量**，所以检测吞吐偏悲观。

## 结果 1：多模匹配（mpm_bench，单线程）

方法：每条规则取最长的非否定 content 作为快速模式，`nocase` 时加 CASELESS，全部编进一个块模式数据库，逐包扫描 L4 载荷。这相当于所有规则在同一个规则组，是**上限工作量**：Suricata 实际会按端口、协议拆分规则组，每个包只扫一部分模式。

| 模式数 | 鲲鹏 Gbps（按线速字节） | x86 VM Gbps | 鲲鹏/x86 |
|---|---|---|---|
| 1000 | 5.26 | 11.41 | 0.46 |
| 5000 | 3.85 | 7.94 | 0.48 |
| 10000 | 3.60 | 3.06 | 1.18 |
| 20000 | 1.70 | 3.56 | 0.48 |
| 51375（全部） | 0.77 | 1.60 | 0.48 |

模式按规则文件字母序选取，所以 5000→10000 段混入了不同类别的规则，x86 在 10000 处的异常点没有复测，建议后续随机抽样重跑。编译时间：全部规则鲲鹏 2.56s、x86 1.19s。

## 结果 2：Suricata 7 单线程（`--runmode single -k none`，默认 suricata.yaml 输出 eve 全类型日志）

吞吐 = 2108632821 字节 × 8 /（大 PCAP 用时 − 1 包 PCAP 用时，扣除启动与规则加载）。

| 模式 | 鲲鹏 | x86 VM | 鲲鹏/x86 |
|---|---|---|---|
| 元数据模式（不加载规则，协议解析 + eve 输出） | 2.11 Gbps/核 | 4.23 Gbps/核 | 0.50 |
| 全规则（52666 条 ET Open） | 0.80 Gbps/核 | 1.65 Gbps/核 | 0.49 |
| 规则加载时间 | 36s | 17s | — |

## 对实现方案估算的影响

按单核数字线性外推到每 NUMA 31 个 Worker 核（线性外推本身也是估算）：

| 项目 | 原估算（每 NUMA） | 按 Suricata 实测外推 |
|---|---|---|
| 元数据模式 | 75~100 Gbps | 约 65 Gbps |
| 全规则检测 | 30~45 Gbps | 约 25 Gbps |

- 鲲鹏单核约为这台 x86 VM 的一半，与常见经验一致。
- 自研数据面的目标是比 Suricata 快（批处理、无锁流表、T3 规则离线化），但在自研引擎实测之前，方案中的性能估算应下调，并保留"检测深度限制 + 大象流旁路 + T3 离线"的前提。
- 规则加载 36s 影响规则热更新方案：需要后台编译、RCU 切换，不能在 Worker 上同步编译。
- 下一步：用现网或公开真实流量 PCAP 复测；自研 mpm 封装完成后用同一 PCAP 对比。

## 复现

```bash
python3 gen_bench_pcap.py bench_mix.pcap --size-mb 2048
gcc -O2 -o mpm_bench mpm_bench.c $(pkg-config --cflags --libs libhs) -lpcap
ls et/rules/*.rules | grep -v -E 'deleted|retired' > rules.list
for n in 1000 5000 10000 20000 100000; do taskset -c <核> ./mpm_bench rules.list bench_mix.pcap $n 1; done
./suri_bench.sh bench_mix.pcap <核> out.jsonl
```

ET Open 许可证：sid 2000000~2799999 为 BSD 许可；sid 1~3464 和 100000000~100000908 为 GPLv2；其余见规则包内 LICENSE。规则文件不入库，商用前需法务确认。
