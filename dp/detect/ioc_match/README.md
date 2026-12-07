# T43 数据面 IOC 匹配

## 设计决策

- 管理路径按 NUMA 一次性预分配表及键区，`ioc_add()` 构建后调用 `ioc_seal()`。同一类型同一规范键覆盖旧 ID，ID 取值为 1 至 16,777,215。封存的表不再写入，读者可并行匹配。
- **整表加载与 RCU 原子替换（第 2 部分）**：
  - `ioc_load.c` 解析并校验控制面生成的 **PIOC v1** 二进制快照（魔数、版本、头部容量、记录边界、payload CRC32 IEEE 校验及单文件上限 1 GiB），在控制线程完整构建新 `ioc_table` 并 `ioc_seal()`；校验或构建失败时保留旧表不动。
  - `ioc_rcu.c` 基于 `dp/include/rcu.h`（`dp_rcu_domain`）管理活动表 `_Atomic` 指针与 8 槽退休队列（`IOC_RETIRE_SLOTS`）。发布新表时原子交换指针、推进 RCU 纪元，并在读者静默后延迟销毁旧表；重加载前主动回收已过静默期的旧表，避免堆内存峰值叠加。
  - `ioc_stage.c` 支持 `worker->manager`（RCU 读侧按 burst 进入/退出静默期，热路径零分配、零锁、零系统调用），同时保持向后兼容静态 `worker->table`。
- IPv4/IPv6 分别使用 `rte_lpm`/`rte_lpm6`，输入网络序，按最长前缀命中。单独保存 DPDK 不接受的 `/0` 默认值。IPv6 LPM 的 21 位下一跳为紧凑索引，通过预分配映射返回完整的 IOC ID。
- 域名按 ASCII 小写和可选单个末尾根点归一化，存储反转标签（例如 `example.test` 存为 `test.example`）。先查精确规则，再在分隔符处从最长到最短查后缀。显式后缀规则也匹配域名本身，不匹配无标签边界的字串。域名入口仅接受 DNS 主机名（含 ASCII Punycode），不支持 Unicode、裸通配符或 HTTP 端口后缀。
- URL 输入为原始绝对 HTTP(S) URL（HTTP origin-form 由上游补协议和 authority）。协议和主机转小写，省略默认端口，去掉片段，路径和查询复用 T31 的 `http_uri_normalize()`；不对路径统一大小写或重排查询参数。当前仅支持 DNS 主机名和 IPv4 形式的 authority，不支持用户信息和 IPv6 字面量。
- 文件 MD5/SHA1/SHA256、JA3、证书 SHA1/SHA256 使用定长无分隔十六进制，解析成二进制后按类型区分。文本表使用 XXH64 及线性探测，即使哈希相同也比较完整的类型和规范键。XXH64 按[公开规格](https://github.com/Cyan4973/xxHash/blob/dev/doc/xxhash_spec.md)实现，未引入第三方依赖。
- 文本槽按规则上限的两倍向上取整到二次幂，每槽 16 字节。键区独立限额，每键占规范键长加 3 字节。每次最多探测 64 槽；规则数、字节区、探测或 LPM 扩展表耗尽时保留已载入项，插入返回 `-ENOSPC` 并计数，调用方可以舍弃不完整的构建。IPv6 最多 2,097,151 条前缀。

## 需求对照与进度

| 需求 | 状态 |
|---|---|
| DP-IOC-01 | 第 1 部分完成 11 类 IOC 匹配结构、T11 阶段及本地适配点；第 2 部分接入 `ioc_manager` RCU 读侧。生产主链调度待[接口评审](../../../docs/interface-change/T43-IOC数据面接线.md)。JA4 不在当前范围。 |
| DP-IOC-02 | 已完成整表 PIOC 加载、RCU 原子替换及 1000 万条规模加载时间与内存实测报告（`ioc-report`）。x86 实测 1000 万条构建 4.31 s、表内存 1133.52 MiB（Peak RSS 790.38 MiB）、RCU 切换 115 ns、单次查询 56.99 ns/op。 |
| DP-IOC-03 | 第 2 部分在 `ctl/ioc` 完成 STIX 2.x、CSV、JSON/JSONL 导入与 PIOC 快照导出；TAXII 自动同步暂未实现。 |
| DP-IOC-04 | 命中回调提供匹配 ID 和位置，控制面已产出 `id -> Metadata` JSONL（来源/置信度/威胁类型/家族/标签）；在线告警补全待接口评审后接线。 |

## 1000 万条规模报告（x86_64 实测）

运行命令：`build/native/dp/detect/ioc_match/ioc-report --count 10000000 --eal-mem-mb 2048`

| 指标 | 实测值 | 说明 |
|---|---|---|
| 目标/载入条数 | 10,000,000 / 10,000,000 | IPv4 50,000 + IPv6 50,000 + 文本 9,900,000（rejected=0） |
| 整表构建总耗时 | 4.313 s | 2,318,320 entries/s（表预分配 0.57 ms） |
| RCU 发布耗时 | 115 ns | 单次原子交换 + 推进 RCU 纪元 |
| 千万级表查询延迟 | 56.99 ns/op | IPv4/域名精确/域名后缀/URL 混合查询 |
| 表结构内存估算 | 1133.52 MiB | 其中文本键区 243.72 MiB（低于 1.5 GiB 单缓冲预算） |
| 进程 Peak RSS | 790.38 MiB | 构建前 30.71 MiB -> 构建后 790.46 MiB |

## 验证

- `meson test -C build/native --print-errorlogs ioc-unit ioc-report-smoke ioc-pcap-rtc ioc-pcap-pipeline`：9 项 cmocka 单测（含 PIOC 校验、损坏检测、RCU 单线程/多线程热替换与 `ioc_stage` 并发切换）、10,000 条报告冒烟与 RTC/pipeline3 PCAP 回归。
- `python3 dp/detect/ioc_match/test_ioc_e2e.py ctl build/native/dp/detect/ioc_match/ioc-report`：Go 控制面导入 STIX 2.1 + CSV + JSON -> PIOC 快照 -> C 数据面加载端到端校验。
- `build/fuzz-ioc/dp/detect/ioc_match/fuzz-ioc -runs=50000 -max_len=1024`（ASan + UBSan）：覆盖外部文本规范化、XXH64 与 PIOC 二进制解析边界，0 崩溃。
