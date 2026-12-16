# 开发进度台账

主序列及阶段前置条件以 `docs/任务拆解.md` 的“串行开发顺序（权威）”为准。一个任务或分片的 PR 合入 `main` 后，才启动下一会话。多会话任务的分支按 `feature/<TID>-partN` 命名。

## 状态表

| 序号 | 任务 | 状态（未开始/进行中/待评审/已合并/暂缓） | PR | 已用会话数 | 备注 |
|---|---|---|---|---:|---|
| 阶段 0 | T00 | 已合并 | #1 | 未记录 | 环境脚本随 #1 合入 |
| 阶段 0 | T01 | 已合并 | #1 | 未记录 | 基准报告随 #1 合入 docs/poc/T01 |
| 序列外 | T02 | 已完成 | — | 未记录 | ARM 双口线速核验随 T71 r1/r2 完成；64B、128B 受发端速率限制，见 T71 报告 |
| 1 | T10 | 已合并 | #1 | 未记录 | 阶段 1 收口第 1 项 |
| 2 | T13 | 已合并 | #2 | 未记录 | 阶段 1 收口第 2 项 |
| 3 | T11 | 已合并 | #3 | 未记录 | 阶段 1 收口第 3 项；用户确认合并，接口按此版本冻结 |
| 4 | T12 | 已合并 | #4 | 未记录 | 阶段 1 收口第 4 项；用户确认合并，schema 按此版本冻结 |
| 5 | T20 | 已合入 | 第 1 部分：#5；第 2 部分：#6；第 3 部分：#7；第 4 部分：#8 | 4 | 四个分片均已合入 main；过载检测、分级降级状态机与 probe-cli 基础命令已实现 |
| 6 | T21 | 已合入 | 第 1 部分：#9；第 2 部分：#12 | 2 | 隧道解封装、分片重组/逃逸事件、内层重分发已合入；主入口装配见接口变更申请 |
| 7 | T22 | 已合入 | 第 1 部分：#10；第 2 部分：#15 | 2 | 两个分片均已合入 main（TCP 状态机、RTT/重传/乱序、session_id、最终/中间话单） |
| 8 | T23 | 已合并 | 第 1 部分：#11；第 2 部分：#17 | 2 | 第 2 部分缺口处理、单会话/全局内存上限、降级计数与检测深度控制已合入，x86 与鲲鹏原生均 0 FAIL |
| 9 | T24 | 已合并 | #13 | 1 | 用户确认合入 |
| 10 | T25 | 已合并（#16） | 第 1 部分：#14；第 2 部分：#16 | 2 | x86 与鲲鹏原生门禁均 0 失败；下一步 T28 第 1 部分 |
| 11 | T28 | 已合并 | 第 1 部分：#22；第 2 部分：#24 | 2 | 话单输出框架、文件 sink（JSONL/CSV、切分、.ok 清单、压缩线程、目录上限）与 `probe-xdr-up`（SFTP/FTP/Redis）已完成；鲲鹏原生门禁已随 T30 第 1 部分（#25）补测通过 |
| 12 | T26 | 已合并（#20） | 第 1 部分：#18；第 2 部分：#20 | 2 | ClickHouse 索引、热区覆盖与温区迁移已实现；告警回填及主链装配待接入 |
| 13 | T27 | 已合并 | 第 1 部分：#21；第 2 部分：#23 | 2 | 分钟统计、Space-Saving TopN、HLL/CMS 摘要已实现；生产者与输出接线待接口评审；直接后继 T30 |
| 14 | T30 | 已合并 | 第 1 部分：#25；第 2 部分：#31 | 2 | nDPI 6.0 有界封装（#25 已合入）+ 自研域名/SNI/IP 前缀特征库、RCU 热更新与自定义应用；x86 与鲲鹏均 0 FAIL |
| 15 | T31 | 已合并 | 第 1 部分：#26；第 2 部分：#28 | 2 | HTTP/1.x 解析、URL 多重解码与路径归一化、`http.*` 检测缓冲区、文件还原钩子、fuzz 与回归均已合入 |
| 16 | T32 | 已完成 | #30 | 1 | UDP/TCP DNS、事务话单和双调度回归完成；双平台门禁均 0 失败，1 小时模糊测试通过 |
| 17 | T33 | 已合并 | 第 1 部分：#29；第 2 部分：#32 | 2 | TLS 已合入；第 2 部分实现 QUIC v1 Initial 解密、CRYPTO 重组和 SNI/ALPN；生产接线待接口评审 |
| 18 | T34 | 已合并 | 第 1 部分：#34；第 2 部分：#35 | 2 | SMTP/POP3/IMAP 命令/应答、认证、STARTTLS、多层 MIME、Base64/QP 解码与附件还原钩子均已完成；双平台门禁 0 失败 |
| 19 | T35 | 已合入 | #36 | 1 | FTP/TFTP、预期会话与文件还原钩子已实现；双平台门禁 0 失败，1 小时 fuzz 通过 |
| 20 | T36 | 已合入 | #37、#38 | 2/2 | SMB2/3 协商/登录/Tree Connect、文件操作跟踪与 FileId + 偏移还原钩子；双平台门禁 0 失败，1 小时 fuzz 通过 |
| 21 | T37 | 已合入 | #39 | 1/1 | SSH/Telnet/RDP/VNC 解析；双调度 PCAP 逐字段一致，x86 与鲲鹏原生全量门禁均 0 FAIL |
| 22 | T39 | 已完成 | 第 1 部分：#42；第 2 部分：本 PR | 2/2 | LDAP/Kerberos/NTLM/RADIUS 与公共有界 BER；DHCP/ARP/ICMP/NTP/SNMP |
| 23 | T38 | 已合入 | 第 1 部分：#40；第 2 部分：#41 | 2/2 | MySQL/PostgreSQL/TDS（#40 已合入）+ Oracle TNS/Redis RESP/MongoDB OP_MSG；x86 与鲲鹏原生均 0 FAIL，1 小时 fuzz 通过 |
| 24 | T3A | 已合入 | #44 | 1 | HTTP/2 帧、HPACK、流事务；双架构门禁均 0 FAIL，一小时 fuzz 通过 |
| 25 | T40 | 已合入 | 第 1 部分：#45；第 2 部分：#46 | 2/2 | 规则文件校验、诊断与分级，rule-convert，ET Open 支持率 23.05%；x86 与鲲鹏原生均 0 FAIL |
| 26 | T41 | 已完成 | 第 1 部分：#49；第 2 部分：本 PR | 2/2 | mpm 统一接口、分组编译、序列化、每 Worker scratch；流模式（会话流状态池）、`ctl/rulecomp` cgo、x86/ARM 一致性摘要一致、3 万条规则编译 < 1 s / < 50 MiB |
| 27 | T42 | 待验收 | 第 1 部分：#51；第 2 部分：#52；第 3 部分：本 PR | 3/3 | 规则采样画像、告警触发 PCAP；T13 合成样本检出 42/42（100%）、误报 0/161，满足指标；待鲲鹏原生门禁与合入 |
| 28 | T43 | 已完成 | 第 1 部分：#47；第 2 部分：本 PR | 2/2 | 控制面 STIX 2.x/CSV/JSON 导入、PIOC v1 整表构建与 RCU 原子替换、千万条报告（4.31 s / 1133.52 MiB / 115 ns swap）；x86 与鲲鹏原生均 0 FAIL |
| 29 | T44 | 待评审 | 第 1 部分：#48；第 2 部分：本 PR | 2/2 | 文件还原与有界仓库；独立 YARA 进程池、HTTP 沙箱、命中告警和文件话单 |
| 30 | T50 | 待评审 | 第 1 部分：#56；第 2 部分：#57；第 3 部分：本 PR | 3/3 | 看门狗（systemd/exec，SIGABRT 留 core）、统计每秒写 Redis、Prometheus `/metrics`、8 类设备告警；链路状态与库切换生产接收待接口评审 |
| 31 | T51 | 待验收 | 第 1 部分：#59；第 2 部分：本 PR | 2/2 | DGA、DNS 隧道、C2 心跳、历史流量基线、IP→账号增量与 `ip_user`；x86 与鲲鹏原生均 0 FAIL；生产接线待接口评审 |
| 32 | T52 | 待验收 | 第 1 部分：#61；第 2 部分：#62；第 3 部分：本 PR | 3/3 | 回扫调度、双引擎及新规则回扫；新增 IOC 历史 JOIN、四个元数据 SQL 模板和 ClickHouse/Kafka 双路告警 |
| 33 | T53 | 待评审 | 第 1 部分：#64；第 2 部分：本 PR | 2/2 | TLS/DGA、季节流量基线和资产画像、v1 制品与下发格式；生产接线待接口评审 |
| 34 | T54 | 待评审 | — | 2/2 | 双架构 RPM、systemd 隔离和大页；数据库初始化、数据面 A/B 回滚及卸载 |
| 35 | T70 | 可合入 | 第 1 部分：#71（已合入）；第 2 部分：#72 | 2 | 第 2 分片原生全清单 210×3、ClickHouse 逐列比对通过；6 项评审问题已修复，x86 CI 与鲲鹏 79 原生门禁通过 |
| 36 | T72 | 未开始 | — | 0 | |
| 37 | T73 | 未开始 | — | 0 | |
| 38 | T71 | 进行中（part2 复测完成） | 待评审 | 2 | ARM r3 保留 RTC / 31 Worker / 1024；完整门禁待核对，x86 待环境 |
| 序列外 | T3B | 未开始 | — | 0 | 阶段 7 之后 |
| 暂缓 | T60 | 暂缓 | — | 0 | 等用户恢复 Web 工作 |
| 暂缓 | T61 | 暂缓 | — | 0 | 等用户恢复 Web 工作 |
| 暂缓 | T62 | 暂缓 | — | 0 | 等用户恢复 Web 工作 |
| 暂缓 | T63 | 暂缓 | — | 0 | 等用户恢复 Web 工作 |
| 暂缓 | T64 | 暂缓 | — | 0 | 等用户恢复 Web 工作 |
| 暂缓 | T65 | 暂缓 | — | 0 | 等用户恢复 Web 工作 |
| 暂缓 | T66 | 暂缓 | — | 0 | 等用户恢复 Web 工作 |
| 暂缓 | T67 | 暂缓 | — | 0 | 等用户恢复 Web 工作 |
| 暂缓 | T68 | 暂缓 | — | 0 | 等用户恢复 Web 工作 |
| 暂缓 | T69 | 暂缓 | — | 0 | 等用户恢复 Web 工作 |
| 暂缓 | T6A | 暂缓 | — | 0 | 等用户恢复 Web 工作 |
| 暂缓 | T6B | 暂缓 | — | 0 | 等用户恢复 Web 工作 |

## 交接记录（最新在最上）

### 2026-12-15｜T71 第 2 分片：调度、容量与热点复测

- **完成内容**：79 完成三模式、流表容量与热点单变量复测，保留 RTC / 31 Worker / 每核默认 1024；新增流表四项计数和采集覆盖。FTP 延迟分配修复在 4096 容量下使 IMIX / 64B 双口 RX 分别提高 9.2% / 2.7%；单项检测匹配无可测吞吐收益，保留以减少清零。版本、测试条件和原始数据见 [T71 报告](reports/T71-性能调优报告.md#第-2-轮三模式容量与热点)。
- **未完成事项**：ARM 完整门禁结果待核对；x86 完整门禁和真机待环境，VM 参考不计入架构验收。仍未达到目标量级，未完成正式性能与 24 小时稳定性验收。
- **接口变更申请**：无。
- **下一步**：本分片合入后从最新 `main` 开 `feature/T71-part3`。按 [当前交接](HANDOFF.md#当前交接t71-第-2-分片) 先查容量的缓存效应，再逐项调检测、TFTP、核数、内存和规则分级。

### 2026-12-15｜T71 第 1 分片：ARM 性能基线与首个优化

- **完成内容**：.70 → .79 双 100G 已跑通；r1 验证 1518B 接近双口线速，完成三模式基线；r1d 定位 testpmd 单队列与生产有序票号争用。已修正分析时间窗、发布构建告警，新增 UDP RSS、NIC 扩展计数和批量取票。数据与口径见 [T71 报告](reports/T71-性能调优报告.md)。
- **r2 实测**：T02 RSS 复测完成，双口各 31 个活跃队列。RTC 批量取票在 IMIX 50G 将双口 RX 从 5.19 提到 9.47 Mpps，64B 从 5.25 提到 14.56 Mpps；IMIX 10G 的 `imissed` 降为零，但有序拒票仍多。
- **未完成事项**：ARM 原生门禁待结果，新版 pipeline2/3 未复测。默认暂维持 RTC / 31 Worker；未做正式性能及 24 小时验收，x86 真机暂不验证，PR 未创建。
- **接口变更申请**：无。
- **下一步**：按 [第 1 分片交接](HANDOFF.md#上一交接t71-第-1-分片)，`feature/T71-part2` 先同条件复测新版 pipeline2/3，再做流表容量单变量 A/B。

### 2026-12-14｜T70 第 2 分片：生产链路收尾

- **完成内容**：生产 `probe-dp` 串起 `net_pcap` 回放、会话与应用解析、检测及统一话单输出；JSONL 与 ClickHouse 使用同一准备后的记录。RTC、pipeline2、pipeline3 共用生产协议和 IOC 接线；保留 pipeline3 双会话核与五元组分流，检测阈值和 DHCP 由每 NUMA 实例按入口顺序有界提交，告警仍归属触发包及其会话。
- **评审修复**：[PR #72](https://github.com/dayao307/probe/pull/72) 的六项问题已修复：TCP 握手状态、首级队列丢包跳过有序票号、广播 DHCP 事务序号、无规则回放时钟、ClickHouse 历史 spool 恢复、长 URL IOC 告警。提交和限制见 [T70 报告](reports/T70-端到端集成.md#第-2-分片评审修复)。
- **x86 验证**：原生全清单 210 个样本 × 3 模式、1959 条记录、0 失败；核对 T13 字段、告警归属、结束会话数、`out_seq` 和 `.ok`，ClickHouse 1959 行与 JSONL 逐列相等。评审修复提交 `c8d2105` 的本地 `tools/ci_local.sh` 通过 37、跳过 5、失败 0（退出码 0）；ASan/UBSan 回放仅覆盖 16 个代表性样本 × 3 模式，耗时 31.83 秒。最终代码提交 `e072220` 的 GitHub x86_64 重跑和 Devin Review 均通过，GitHub kunpeng 检查跳过。
- **鲲鹏 79 验证**：最终代码提交 `e072220` 的原生 `tools/ci_local.sh` 通过 36、跳过 3、失败 0（退出码 0）。ASan/UBSan `netpcap-xdr` 用时 289.16 秒（限时 360 秒）；RTC 最大调度开销 2.75%（阈值 3.00%）。日志：`/home/probe-t70/build/logs/ci-local-20261214-165509.log`。
- **未完成事项**：第 2 分片满足双架构合入门禁，PR #72 尚未合入 `main`。多 RX 核 ARP/DHCP 域分流、RTC 隧道内层分流和实网容量、线速不在本次回放验证结论内。
- **接口变更申请**：[T70 生产链路装配与统一话单](interface-change/T70-生产链路装配.md)、[T43 IOC 数据面接线](interface-change/T43-IOC数据面接线.md) 均已评审通过，通过模块内适配层实现，未改动冻结的 `dp/include/` 或 `schema/`。
- **下一步**：将 PR #72 一次性合入 `main`，再开始 [T72 模糊测试与稳定性](AI开发提示词.md#t72-模糊测试与稳定性) 第 1 分片（`feature/T72-part1`）。

### 2026-12-14｜T70 第 2 部分：补齐 pipeline2 生产验收

- **完成内容与验证**：RTC、pipeline2（1 RX + 2 Worker）、pipeline3 共用生产话单验收。x86 生产全清单 210 样本 × 3 模式、1959 条记录、0 失败；ClickHouse 与 JSONL 逐列相等。详见 [T70 报告](reports/T70-端到端集成.md#三种调度的生产全清单验收)。
- **门禁与下一步**：x86 `tools/ci_local.sh` 通过 37、跳过 5、失败 0；无新增接口变更，待鲲鹏原生验收后一次性合入第 2 部分。

### 2026-12-14｜T70 第 2 部分：应用检测与全清单回放

- **完成内容**：接入应用专用检测缓冲区、TLS 输出线程证书校验、FTP 主动连接有限重试和生产 IOC；保留双会话核及五元组分流。
- **验证**：x86 生产全清单 210 样本 × 2 模式、1306 条记录、0 失败；ClickHouse 与 JSONL 逐列相等，原 11 个阈值/DHCP 调度差异为 0。详见 [T70 报告](reports/T70-端到端集成.md#应用检测缓冲区ioc-与全清单回放)。
- **接口变更申请**：[T43 IOC 数据面接线](interface-change/T43-IOC数据面接线.md) 已评审通过；未修改冻结接口。
- **门禁与下一步**：x86 `tools/ci_local.sh` 通过 37、跳过 5、失败 0，退出码 0；完成鲲鹏原生验收后再一次性合入第 2 部分。

### 2026-12-14｜T70 第 2 部分：生产链路接入

- **完成内容**：在 `probe-dp` 装配生产解码、流表、nDPI、TCP 重组、DNS/基础协议、载荷检测和统一话单输出。会话归属核在生成最终话单前关闭相关状态，停机先排空在途引用和回收队列再冲刷话单。
- **验证**：x86 全清单共 210 样本 × 2 模式；结束会话计数、序号连续和 `.ok` 检查通过，Docker ClickHouse 906 行与文件逐列一致；RTC/pipeline3 有 13 个样本话单不同。详见 [T70 报告](reports/T70-端到端集成.md#生产链路接入)。
- **接口变更申请**：[T70 生产链路装配与统一话单](interface-change/T70-生产链路装配.md) 已评审通过，未修改冻结接口。
- **未完成事项与下一步**：继续 [T70 端到端集成](AI开发提示词.md#t70-端到端集成)，补齐其余应用协议和检测缓冲区的生产装配，独立核对 T13 协议与告警期望，并完成鲲鹏原生门禁。

### 2026-12-12｜T70 第 2 部分：统一话单准备

- **完成内容**：在 T25 目的地分发前调用 T28 一次，两个目的地共享身份、序号和策略处理后的话单；保留现有未配置准备器的输出路径。RTC/pipeline 支持每核每阶段上下文和定时回调，pipeline 允许在销毁调度资源前独立完成在途引用清理和 QSBR 回收。
- **验证**：用独立双调度回放核对最终会话数、序号、`.ok` 和 ClickHouse RowBinary；真实 Docker ClickHouse 与 JSONL 的 56 列逐值一致。方法及边界见 [T70 报告](reports/T70-端到端集成.md#第-2-部分统一话单准备)。
- **接口变更申请**：[T70 生产链路装配与统一话单](interface-change/T70-生产链路装配.md) 已评审通过，未修改冻结接口。
- **未完成事项与下一步**：继续 [T70 端到端集成](AI开发提示词.md#t70-端到端集成)，在 `probe-dp` 接通解码、会话、重组、识别、解析、检测与统一出口，按排空、冲刷及销毁的顺序接线；最后用 RTC/pipeline3 对 T13 全样本验收。此处独立回放不算生产全链验收。

### 2026-12-11｜T70 第 1 部分全样本回放与链路状态

- **任务**：T70 第 1 部分（`feature/T70-e2e`，基于 `origin/main` `3c29b74`，T54 分片 #66/#67 已合入）。
- **完成内容**：新增 T13 清单驱动的 `net_pcap` 多模式收包比对；`dp_port` 封装不等待协商的链路查询，在 Unix Socket 的 `stats.ports[]` 输出 `link/link_speed`；不改变统计 mmap 格式。复现命令与结果见 [T70 测试与调优报告](reports/T70-端到端集成.md)。
- **验证**：x86 `tools/ci_local.sh` 37 通过 / 5 跳过 / 0 失败；RTC 与 pipeline3 共 210 × 2 次清单回放，0 失败。鲲鹏原生门禁待验证。
- **未完成事项**：生产数据面尚未装配流表、解析、检测及输出；话单文件与 ClickHouse 需要共享同一份经过身份和序号补充的记录。独立 xDR 和 ClickHouse 测试不能代替全样本生产链验收。
- **接口变更申请**：[T70 生产链路装配与统一话单](interface-change/T70-生产链路装配.md)；未修改冻结接口。
- **下一步**：本分片合入且接口评审完成后，继续 [T70 端到端集成](AI开发提示词.md#t70-端到端集成) 的生产装配与验收。T70 验收后再开始 [T72 模糊测试与稳定性](AI开发提示词.md#t72-模糊测试与稳定性)。

- **T54 现场指南**：[部署指南](部署指南.md)与[使用指南](使用指南.md)。

### 2026-12-10｜T54 第 2 部分数据库、数据面程序升级与卸载

- **任务**：T54 第 2 部分（`feature/T54-part2`，按本会话要求叠加在第 1 部分分支上）。
- **完成内容**：复用现有数据库 DDL，初始化前保存结构；对接签名程序 A/B 升级和 systemd 健康检查及回退；卸载前备份站点状态，不删除数据。部署测试接入本地门禁。
- **未完成事项**：干净 openEuler/麒麟生产部署、真实数据库和网卡联调待验证；未在实机执行初始化、升级或卸载。
- **接口变更申请**：无。
- **下一步**：两分片合入后启动 [T70 端到端集成](AI开发提示词.md#t70-端到端集成)。

### 2026-12-10｜T54 第 1 部分 RPM 与宿主资源配置

- **任务**：T54 第 1 部分（`feature/T54-part1`，基于 T53 第 2 部分 #65 合入后的 `origin/main` `6b141ff`）。
- **完成内容**：新增 [部署目录](../deploy/README.md) 的 openEuler/麒麟 x86_64 与 aarch64 RPM 规格、私有动态库、systemd 单元与管理面 slice；新增只读内核规划和须显式确认且可回退的 NUMA 大页工具。未修改任何内核启动参数或重启机器。
- **未完成事项**：数据库初始化、A/B 升级与失败自动回滚、卸载及干净目标系统全流程验收留第 2 部分；生产硬件和麒麟仍需验证。
- **接口变更申请**：无，沿用既有数据面与控制面接口。
- **下一步**：本 PR 合入后从最新 `origin/main` 开始 `feature/T54-part2`，见 [T54 部署打包](AI开发提示词.md#t54-部署打包)「续接提示词（第 2 个会话）」。

### 2026-12-10｜T53 第 2 部分流量基线、资产画像与模型下发格式

- **任务**：T53 第 2 部分（`feature/T53-part2`，基于已合入第 1 部分 #64 的 `origin/main` `50f4bbf`）。
- **完成内容**：按链路及资产生成 UTC 周小时流量基线，按服务、通信对端和时段生成资产画像；将 TLS/DGA 森林与流量快照导出为 SHA-256 寻址的可移植 JSON 制品和激活请求。格式、输入要求及 ACK/回滚语义见 [offline/ml README](../offline/ml/README.md)；测试接入已有 T53 门禁。
- **未完成事项**：probe-ctl 生产传送、在线/近线加载及热切换、历史数据投影与调度尚未接入。TLS/DGA 沿用第 1 部分的评估和上线限制，本分片不调整判定规则。
- **接口变更申请**：[T53 模型制品输入投影与下发](interface-change/T53-模型制品与下发.md)；未修改冻结接口。
- **评审修复**：分钟流量键及同命名空间的画像资产 ID 与 T51 对齐，接受 1–256 字节 UTF-8（含空格）；训练和制品校验共用此约束。
- **下一步**：本分片 PR 合入后开始 [T54 部署打包](AI开发提示词.md#t54-部署打包)「提示词（第 1 个会话）」。

### 2026-12-10｜T53 第 1 部分 TLS 与 DGA 离线训练

- **任务**：T53 第 1 部分（`feature/T53-part1`，基于已合入 T52 #63 的 `origin/main` `0119b44`）。
- **完成内容**：新增 `offline/ml/`：固定公开数据快照和 SHA-256、TLS/DGA 随机森林训练、捕获组及未知家族独立评估、无 Python 运行时要求的 JSON 树快照；单测与覆盖率接入本地门禁。返工加入 TLS 证书特征、类别权重与过采样对照、TLS 分组折外和 DGA 独立验证集定阈值（目标误报率 ≤1%），阈值随模型导出。
- **公开评估**：TLS 留出组准确率 96.24%、召回率 40.00%（240/600，原为 1/600）、误报率 0.1082%；仍漏掉一个完整捕获组。DGA 清洗不再使用测试标签影响训练或验证。重训后，已知家族准确率 75.49%、召回率 53.67%、误报率 0.8581%；未知家族召回率 23.66%（无负样本，误报率不适用）。PR/ROC 采样点和数据限制见 [公开数据基准](../offline/ml/README.md#公开数据基准)。
- **未完成事项**：两模型仍不建议直接上线。第 2 部分完成流量基线、资产画像及正式模型下发格式。
- **验证**：x86 原生 `tools/ci_local.sh` 36 通过 / 5 跳过 / 0 失败（Python 单测 6 项，覆盖率 99%）。
  - 鲲鹏（`192.168.1.79`）在提交 `ab80301` 上运行原生 `tools/ci_local.sh`：`通过: 35  跳过: 3  失败: 0  rc=0`，含 `PASS: T53 离线模型训练单测与覆盖率`。日志：`/home/probe-t53p1/build/logs/ci-local-20261210-113423.log`。
  - 鲲鹏测试环境的 `offline/ml/.venv` 软链接指向 `/home/probe-ml-venv`；依赖安装命令见 [训练与验证](../offline/ml/README.md#一键训练与验证)。
- **接口变更申请**：无。本分片使用模块内数据适配，不改冻结的 `dp/include/` 与 `schema/`，不接生产端。
- **下一步**：本分片 PR 合入后开始 **T53 第 2 部分**（`feature/T53-part2`），见 [T53 提示词](AI开发提示词.md#t53-离线模型训练)「续接提示词（第 2 个会话）」。

### 2026-12-09｜T52 第 3 部分情报回溯、元数据关联与告警投递

- **任务**：T52 第 3 部分（`feature/T52-part3`，基于已合入 #61、#62 的 `origin/main` `537e5e2`）。
- **完成内容**：新增 IOC 查询级临时表与历史 DNS、HTTP、TLS、会话 JOIN，保留时间窗内最早命中；内置新外联域名、非工作时段访问核心资产、低速长连接、多地登录四个参数化 SQL 模板。统一写回 T12 `probe_xdr_alert` 和 Kafka，PCAP 模式支持从已保存结果重试。
- **评审修复**：非工作时段和低速外联模板按最终会话的 `end_ts` 归入扫描窗口，避免其开始时间落在已扫描窗口时漏报；告警时间仍为 `start_ts`。最终话单若迟到至其结束窗口已扫描之后，需手动补扫。
- **未完成事项**：生产情报更新器触发接线、扩展告警字段正式入库及共享检测接口评审。
- **验证**：评审修复提交 `5f35aa8` 原生运行 `tools/ci_local.sh`：x86 35 通过 / 5 跳过 / 0 失败，离线 Go 单测覆盖率 77.8%；鲲鹏 79 ARM64 34 通过 / 3 跳过 / 0 失败，跳过 aarch64 Meson configure（原生 ARM 构建覆盖）、热路径性能基准和 Suricata 夜间对照。本地 Docker ClickHouse 24.8 / Kafka 3.9.0 集成验证，四个模板和 IOC 回溯共写入 8 条告警并收到 Kafka 投递回执。
- **接口变更申请**：补充 [T52 离线检测接线与告警](interface-change/T52-离线检测接线与告警.md)，未修改冻结的 `dp/include/` 与 `schema/`。
- **下一步**：本分片合入后开始 **T53 离线模型训练**（`feature/T53-part1`），见 [T53 提示词](AI开发提示词.md#t53-离线模型训练)「提示词（第 1 个会话）」。

### 2026-12-09｜T52 第 2 部分 Suricata 7 兼容引擎封装与新规则回扫

- **任务**：T52 第 2 部分（`feature/T52-part2`，基于已合入第 1 部分 #61 的 `origin/main` `3a7e696`）。
- **完成内容**：
  - `offline/suricata.go` 与 `offline/eve.go`：实现 Suricata 7 独立外部进程封装（`suricata -r <pcap> -S <rules> -l <tmp>`，禁用 `unix-command`，不链接也不拷贝任何 Suricata GPL 代码），将 EVE JSON `event_type=alert` 转换为本产品离线告警格式（含五元组、协议号、VLAN、SID/rev、severity、CVE 归一化与去重、MITRE tactic/technique、attack_result、Base64 解码与 4096B payload 截断、`detect_mode`、`detect_delay_s`、`pcap_ref` 与 SID 白名单过滤）。
  - `offline/native/replay.c` 与 `offline/router.go`：扩展 `probe-offline-replay` 支持 `--check` 兼容性检查（退出码 `0`=自研支持、`2`=自动改用 Suricata、`1`=致命错误）与 `--mode=offline|retro`；`probe-offline` 新增 `-mode`（`offline`/`retro`）、`-engine-mode`（`auto`/`native`/`suricata`）、`-suricata`、`-suricata-config`、`-since`、`-until`；支持新规则/0day 回扫（全部规则参与，含未支持关键字时自动改用 Suricata 7，支持 T26 分片文件名时间戳及文件 ModTime 时间范围筛选，输出 `detect_mode=retro`）。
  - 补充 `offline/eve_test.go`、`offline/suricata_test.go`、`offline/router_test.go` 并扩展 `offline/scheduler_test.go` 与 `offline/replay_test.py`，Go 单测覆盖率 84.9%；更新 `offline/README.md` 架构、用法、GPLv2 合规声明与进度。
- **未完成事项**：ClickHouse 情报回溯、元数据 SQL 关联规则模板、告警写回 ClickHouse `alert` 表与 Kafka 结果发布（归属第 3 部分）。
- **验证**：x86 原生 `tools/ci_local.sh` 35 通过 / 5 跳过 / 0 失败；鲲鹏 ARM64 原生 `tools/ci_local.sh` 34 通过 / 3 跳过 / 0 失败；Go 单测覆盖率 84.9%，`offline-replay` 与 ASan/UBSan 全部通过；鲲鹏环境实测 `/opt/probe-deps/suricata/bin/suricata`（7.0.11 RELEASE）独立进程链路通过。
- **接口变更申请**：沿用 [T52 离线检测接线与告警](interface-change/T52-离线检测接线与告警.md)；未修改冻结的 `dp/include/` 和 `schema/`。
- **下一步**：本分片合入后开始 **T52 第 3 部分**（`feature/T52-part3`），见 [T52 probe-offline](AI开发提示词.md#t52-probe-offline)「续接提示词（第 3 个会话）」。

### 2026-12-09｜T52 第 1 部分调度与 T3 规则回扫

- **任务**：T52 第 1 部分（`feature/T52-part1`，基于含 T51 第 2 部分 #60 的 `origin/main` `e5ed4d5`）。
- **完成内容**：Go 调度器立即执行首批、默认每 15 分钟检查已关闭的策略 PCAP，按超时约束逐片运行 `net_pcap` 自研回扫；复用解码、会话、规则解析和 T42 检测，以原子发布的本地 JSONL 暂存离线告警。
- **评审修复**：跨层 flowbits 写入规则参与回扫但不发出非 T3 告警；经批准新增 T42 模块内 worker 构造入口，离线 flowbit 槽数与 65,536 项会话表对齐，在线默认仍为 4,096，保留整片成功才发布。回归覆盖 4,097 个并发 flowbits 会话。
- **未完成事项**：应用层、TCP 状态和重组输入的生产一致性；Suricata 7 封装、新规则回扫、情报回溯、元数据 SQL 关联、ClickHouse 和 Kafka 回写均不在此分片。
- **验证**：x86 原生 `tools/ci_local.sh` 35 通过 / 5 跳过 / 0 失败；Go 单测覆盖率 76.1%。既有 PCAP 上 T3 逐包 SID、版本和命中范围与 T42 RTC/pipeline3 测试入口一致，非生产主入口对照；鲲鹏原生门禁待补。
- **接口变更申请**：[T52 离线检测接线与告警](interface-change/T52-离线检测接线与告警.md)；未修改冻结接口。
- **下一步**：本分片验收合入后开始 **T52 第 2 部分**（`feature/T52-part2`），见 [T52 probe-offline](AI开发提示词.md#t52-probe-offline)「续接提示词（第 2 个会话）」。

### 2026-12-09｜T51 第 2 部分 DNS、心跳、基线与 IP→账号

- **任务**：T51 第 2 部分（`feature/T51-part2`，基于已合入第 1 部分 #59 的 `origin/main` `5cd7c80`）。
- **完成内容**：新增熵和二元组 DGA 检测、长高熵子域与高频 TXT 隧道检测、间隔变异系数心跳检测、链路/资产的分钟环比与周分时基线；汇总确认的 auth、DHCP ACK 和 RADIUS 记录，使用 ClickHouse `ip_user` 存储历史，每 10 s 向本地数据面适配 socket 发布已落库的逐 IP 增量。含构造样本和本地传输回归。
- **未完成事项**：真实 T12/T27 生产者投影、数据面 RCU 接收、正式告警接线。
- **验证**：x86 与鲲鹏（192.168.1.79）原生 `tools/ci_local.sh` 均 0 FAIL（x86 35 通过 / 5 跳过；鲲鹏 34 通过 / 3 跳过）。
- **接口变更申请**：[T51 近线输入与账号增量](interface-change/T51-近线输入与账号增量.md)，与第 1 部分申请并行评审；未修改冻结接口。
- **下一步**：本分片 PR 合入后，开始 [T52 probe-offline](AI开发提示词.md#t52-probe-offline)「提示词（第 1 个会话）」。

### 2026-12-09｜T51 第 1 部分扫描、洪泛/反射与暴力破解

- **任务**：T51 第 1 部分（`feature/T51-part1`，基于已合入 T50 第 3 部分 #58 的 `origin/main` `be72ba8`）。
- **完成内容**：新增 `ana/` Go 模块与 probe-ana JSONL 入口，合并 T27 HLL/CMS，检测主机/端口扫描、SYN/UDP/ICMP Flood、DNS/NTP/Memcached 反射放大及认证失败滑动窗口；阈值可配，包含各类构造样本回归。
- **未完成事项**：生产轻量事件与告警接线，以及 DGA、DNS 隧道、C2 心跳、历史流量基线和 IP→账号映射。
- **接口变更申请**：[T51 行为事件与告警接线](interface-change/T51-行为事件与告警接线.md)；未修改冻结接口。
- **下一步**：本分片 PR 合入后，开始 **T51 第 2 部分**（`feature/T51-part2`）；提示词见 [T51 probe-ana 行为分析](AI开发提示词.md#t51-probe-ana-行为分析)「续接提示词（第 2 个会话）」。

### 2026-12-08｜T50 第 3 部分看门狗、统计、Prometheus 与设备告警交接

- **任务**：T50 第 3 部分（`feature/T50-part3`，基于已合入 #57 的 `origin/main` `c07c309`）。
- **完成内容**：新增 `ctl/internal/ctlmon` 与 `probe-ctl monitor`：以 seqlock 读取 T20 统计共享内存，心跳停滞/核卡死发 SIGABRT 留 core，systemd 模式兜底 `systemctl restart`，exec 模式自行拉起并保存崩溃日志；自身支持 `READY=1`/`WATCHDOG=1`。每秒将数据面计数、每口/每核状态、时序、主机状态和告警写 Redis，提供 Prometheus `/metrics` 与 `/healthz`；实现进程停止/重启、链路、丢包、磁盘满、输出中断、时间不同步、许可到期告警。
- **未完成事项**：T20 快照无链路状态，链路中断暂按收包停滞判定；风扇/电源未采集；未与真实 DPDK 数据面和 systemd 单元（T54）联调；许可到期日暂由配置提供。
- **接口变更申请**：[T50 端口链路状态](interface-change/T50-端口链路状态.md)；未修改冻结的 `dp/include/` 和 `schema/`。
- **下一步**：本分片 PR 合入后，T50 完成；开始 [T51 probe-ana 行为分析](AI开发提示词.md#t51-probe-ana-行为分析)「提示词（第 1 个会话）」，分支 `feature/T51-part1`。

### 2026-12-08｜T50 第 2 部分规则编译、升级与回滚交接

- **任务**：T50 第 2 部分（`feature/T50-part2`，基于已合入 #56 的 `origin/main` `62d50de`）。
- **完成内容**：`probe-ctl` 调度本机 `ctl/rulecomp` 编译规则；规则库、特征库、情报与程序支持从本地/HTTPS 获取签名包并校验，记录 A/B 确认版本、切换历史和 pending，可手动回滚或在激活失败时恢复上一确认版本。测试覆盖签名与篡改拒绝、本机规则编译→协议级 mock 验证、程序健康钩子及恢复。
- **未完成事项**：规则、特征和情报库的生产数据面热切换及生效延迟未实测；配置大对象生产接收仍待评审；真实部署程序钩子及 RPM/systemd 打包不在本分片。
- **接口变更申请**：[T50 规则、特征和情报库切换](interface-change/T50-库切换下发.md)；未修改冻结的 `dp/include/` 和 `schema/`。
- **下一步**：本分片 PR 合入后，开始 [T50 第 3 部分](AI开发提示词.md#t50-probe-ctl)「续接提示词（第 3 个会话）」，分支 `feature/T50-part3`，完成看门狗、统计、Prometheus 和设备告警。

### 2026-12-08｜T50 第 1 部分配置版本、下发与回滚交接

- **任务**：T50 第 1 部分（`feature/T50-part1`，基于 `origin/main` 的 `62bc28f`；直接前序 T44 第 2 部分已随 #55 合入）。
- **完成内容**：`ctl/cmd/probe-ctl` 按实例在 PostgreSQL 持久化完整配置快照，记录当前和上一份已确认版本，支持 T20 v2 Unix Socket 下发、回滚和显式重下发。大对象发端适配器与协议级 mock 覆盖共享内存文件的传输与清理。
- **验证**：Docker PostgreSQL 与协议级 mock 端到端测试通过，`ctl/internal/ctlconfig` 覆盖率 81.7%，`ctl/cmd/probe-ctl` 覆盖率 84.3%。
- **未完成事项**：共享内存大对象的生产接收待接口评审；规则编译、库与程序升级回滚、看门狗、统计及设备告警不属于本分片。
- **接口变更申请**：[T50 配置共享内存下发](interface-change/T50-配置共享内存下发.md)；未修改冻结的 `dp/include/` 和 `schema/`。
- **下一步**：本分片 PR 合入后，开始 [T50 第 2 部分](AI开发提示词.md#t50-probe-ctl)「续接提示词（第 2 个会话）」，分支 `feature/T50-part2`。

### 2026-12-07｜T44 第 2 部分文件检测交接

- **任务**：T44 第 2 部分（`feature/T44-part2`，基于 `origin/main` 的 `4080959`，第 1 部分已随 #48 合入）。
- **完成内容**：非隔离核的 YARA 子进程池、可配置 HTTP 沙箱、检测告警和 A.5 文件话单；使用共享身份关联 HTTP/邮件/FTP 来源话单，提供 SMB 来源 ID 装配接口；增加端到端单测、HTTP PCAP 回归和沙箱响应 fuzz 入口。
- **未完成事项**：待接口评审后接入生产 app/parse、SMB 来源 ID 和共享的告警序号；IOC 哈希生产接线仍未变更。
- **接口变更申请**：[T44 文件检测接线](interface-change/T44-文件检测接线.md)；未修改冻结的 `dp/include/` 和 `schema/`。
- **下一步**：本分片合入后，开始 [T50 probe-ctl](AI开发提示词.md#t50-probe-ctl)「提示词（第 1 个会话）」。

### 2026-12-04｜T44 第 1 部分文件还原与仓库交接

- **任务**：T44 第 1 部分（`feature/T44-part1`，基于 `origin/main` 的 `7172642`）；按用户确认与检测序列其它任务并行。
- **完成内容**：对接 HTTP/1.x、SMTP/POP3/IMAP、FTP/TFTP、SMB2/3 文件钩子，有界偏移拼接、魔数识别、流式三摘要和文件仓库；附 cmocka、PCAP JSONL 回归、libFuzzer 和热路径微基准。
- **未完成事项**：生产接线、IOC、YARA 进程池、沙箱 API、命中告警与文件话单。
- **接口变更申请**：[T44-文件还原接线](interface-change/T44-文件还原接线.md)；未修改冻结的 `dp/include/` 和 `schema/`。
- **下一步**：本分片合入后开始 **T44 第 2 部分**（`feature/T44-part2`），见 [AI 开发提示词](AI开发提示词.md#t44-文件还原与检测)「续接提示词（第 2 个会话）」。

### 2026-12-07｜T43 第 2 部分控制面导入、RCU 替换与千万条报告交接

- **任务/分片**：T43 第 2 部分（`feature/T43-part2`，基于 `origin/main` 的 `b0b05aa`，含第 1 部分 #47）。
- **完成内容**：
  - `ctl/ioc`（Go）实现 STIX 2.x（Bundle/Indicator/SCO/Identity）、CSV（含 BOM 处理与列名别名）、JSON/JSONL 导入与自动识别，完成 11 类 IOC 统一规范化校验、去重与元数据合并（来源、置信度、威胁类型、家族、标签、有效期），导出 **PIOC v1** 二进制快照（含 payload CRC32）与元数据 JSONL 侧车文件，并提供 CLI `probe-ioc-import`。
  - `dp/detect/ioc_match`（C11）新增 PIOC v1 校验与整表加载（`ioc_load.c`）、基于 `dp_rcu_domain` 的 8 槽退休队列 RCU 原子替换管理（`ioc_rcu.c`），`ioc_stage.c` 支持 RCU 读侧按 burst 进入/退出静默期（零分配/零锁）并兼容静态表。
  - 新增 `ioc-report`（默认 1000 万条规模与内存报告，含 1 万条 `ioc-report-smoke` 接入 Meson）及端到端脚本 `test_ioc_e2e.py`（Go STIX/CSV/JSON -> PIOC -> C 加载）；扩展 `fuzz-ioc` 覆盖 PIOC 解析边界。
- **1000 万条规模报告（x86_64 实测）**：`ioc-report --count 10000000 --eal-mem-mb 2048` 载入 10,000,000 条（IPv4 50,000 + IPv6 50,000 + 文本 9,900,000，rejected=0），整表构建 **4.313 s**（2,318,320 entries/s），RCU 发布 **115 ns**，查询 **56.99 ns/op**，表结构内存 **1133.52 MiB**（文本键区 243.72 MiB），Peak RSS **790.38 MiB**。
- **双架构验证**：
  - x86_64 原生 `tools/ci_local.sh`：通过 35 / 跳过 5 / 失败 0（`EXIT_CODE=0`，`build/logs/ci-local-20261207-095640.log`）。
  - 鲲鹏 79（`192.168.1.79`，aarch64）原生 `tools/ci_local.sh`：通过 34 / 跳过 3 / 失败 0（`EXIT_CODE=0`，`/home/probe-t43p2/build/logs/ci-local-20261207-180500.log`）。
  - 专项验证：`ctl/ioc` Go 单测覆盖率 80.8%、`golangci-lint` 0 告警；`test_ioc_e2e.py` 通过；ASan/UBSan 下 `fuzz-ioc` 50,000 次 0 崩溃。
- **未完成事项**：TAXII 自动同步服务暂未实现；生产主链阶段注册、协议/文件输入适配及告警元数据在线补全待[接口评审](interface-change/T43-IOC数据面接线.md)。
- **接口变更申请**：无新增公共接口变更（沿用第 1 部分 [T43 IOC 数据面接线](interface-change/T43-IOC数据面接线.md)，未修改冻结的 `dp/include/` 和 `schema/`）。
- **下一步**：**T44 文件还原与检测**（`feature/T44-part1`），见 [AI 开发提示词「T44 文件还原与检测」](AI开发提示词.md#t44-文件还原与检测)。

### 2026-12-04｜T43 第 1 部分 IOC 匹配交接

- **任务/分片**：T43 第 1 部分（`feature/T43-part1`，基于 `origin/main` 的 `7172642`；按并行开发要求，不等待上一任务 PR）。
- **完成内容**：IPv4/IPv6 最长前缀、域名精确和反转标签后缀匹配、URL/文件摘要/JA3/证书指纹精确匹配；有界预分配、容量降级计数、T11 检测阶段与模块内输入/命中适配点；cmocka、RTC/pipeline3 PCAP 回归、libFuzzer 和微基准。
- **验证**：x86_64 `tools/ci_local.sh` 通过 33 / 跳过 5 / 失败 0（`build/logs/ci-local-20261204-020505.log`）；新增 5 项 cmocka 和 RTC/pipeline3 的 4 包 JSON 字段对照在原生、ASan/UBSan 构建中均通过。IOC 生产代码行覆盖率 94.34%（300/318），固定样本微基准 290.32 ns/包。aarch64 IOC Meson 目标交叉编译成功，DPDK 128 B 缓存行配置下 QEMU 单测 5/5 通过；未运行鲲鹏原生门禁。
- **x86 模糊测试**：ASan/UBSan 下 `fuzz-ioc` 运行 601 秒，共 36,804,450 次，无崩溃或 sanitizer 报错。
- **未完成事项**：生产阶段注册、会话新建标记、协议/文件输入适配及命中告警字段接线待接口评审。控制面导入、整表 RCU 替换和 1000 万条加载时间/内存报告留至第 2 部分。
- **接口变更申请**：[T43 IOC 数据面接线](interface-change/T43-IOC数据面接线.md)；未修改冻结的 `dp/include/` 和 `schema/`。
- **下一步**：本分片合入后开始 **T43 第 2 部分**（`feature/T43-part2`），见 [AI 开发提示词「T43 IOC 引擎」](AI开发提示词.md#t43-ioc-引擎) 的「续接提示词（第 2 个会话）」。

### 2026-12-07｜T42 第 3 部分规则画像、告警抓包与行为规则验收

- **任务**：T42 第 3 部分（`feature/T42-part3`，基于 `origin/main` 的 `1d5de17`，PR #52 已合入）。
- **完成内容**：规则候选校验 1:1,024 采样计数/计时及 <2% 的开关对照门禁；告警包触发 T26 PCAP 策略，RTC 和三级 pipeline 核对预缓存、触发包、触发后窗口。扫描按源、DoS/DDoS 按目的进行多包阈值检测，补齐 TCP 精确标志匹配、PCAP 时间戳和六个行为负对照。
- **验证**：x86 `PROBE_REQUIRE_CROSS=1 tools/ci_local.sh` 通过/跳过/失败为 35/5/0，退出码 0；画像开销中位数 0.81%。严格 [T13 同规则对照](../tests/detect/README.md) 返回 0：Probe 检出 42/42（100%），Suricata 7.0.17 检出 41/42（97.62%），均误报 0/161；SID 差异 1/203（多源 ICMP，SID 42022）。
- **未完成事项**：鲲鹏原生门禁未验证；生产缓冲区、增量流、会话关闭、XDR 映射和画像控制面聚合待接口评审。
- **接口变更申请**：[检测抓包与画像](interface-change/T42-检测抓包与画像.md)；新增 TCP 标志快照仅在检测模块内部，不修改冻结的 `dp/include/` 或 `schema/`。
- **下一步**：**T43 part1 — IOC 引擎**（`feature/T43-part1`），见 [AI 开发提示词](AI开发提示词.md#t43-ioc-引擎)「T43 IOC 引擎」→「提示词（第 1 个会话）」。完成鲲鹏门禁且 T42 PR 验收合入后再启动。

### 2026-12-07｜T42 第 2 部分流条件、阈值与告警

- **任务**：T42 第 2 部分（`feature/T42-part2`，基于第 1 部分 #51 合入后的 `origin/main`）。
- **完成内容**：校验支持的规则头与 flow 条件，按检测核管理会话 flowbits，按规则与跟踪键计数并抑制告警；事件携带会话/规则信息及正项的缓冲区命中偏移。增加 cmocka 覆盖并更新同一 PCAP 的 RTC 与三级 pipeline 告警 JSONL 回归。
- **双架构验证**（`ba83738`）：原生 `tools/ci_local.sh` 门禁（通过/跳过/失败）：x86 35/5/0，退出码 0；鲲鹏 79 34/3/0，退出码 0。
- **未完成事项**：真实缓冲区和连接状态快照、会话关闭、跨核阈值聚合、告警 XDR 及 RCU 热切换待接口评审。性能画像、触发报文送 PCAP、T13 检出率/误报率及 Suricata 对照留给第 3 部分。
- **接口变更申请**：[流状态与告警偏移](interface-change/T42-流状态与告警偏移.md)；不修改冻结的 `dp/include/` 或 `schema/`。
- **下一步**：本分片 PR 合入后，开始 **T42 第 3 部分**（`feature/T42-part3`），见 [AI 开发提示词](AI开发提示词.md#t42-检测运行时)「T42 检测运行时」→「续接提示词（第 3 个会话）」。

### 2026-12-04｜T42 第 1 部分缓冲区调度与内容校验

- **任务**：T42 第 1 部分（`feature/T42-part1`，基于 T41 #50 合并后的 `origin/main`）。
- **完成内容**：新增检测阶段及模块内缓冲区快照适配、T41 fast pattern 候选过滤与有界回退、二进制 content 及位置约束/ASCII nocase、PCRE2 JIT 校验、内容命中偏移；补充 cmocka、双调度 PCAP JSONL 回归、libFuzzer 和微基准。详见 [检测运行时 README](../dp/detect/engine_docs/README.md)。
- **双架构验证**：x86 检测专项 6 项 cmocka 通过，RTC 与三级 pipeline 的 PCAP 命中 JSONL 一致；aarch64 交叉编译后用 QEMU 跑通同一组 6 项 cmocka（DPDK 24.11.3、Vectorscan 5.4.9）。QEMU 结果不替代鲲鹏原生全量门禁。
- **T41 兼容性修复**：旧版 libhs 5.2.1 按 C 字符串检查字面量长度，规则文本中的字节片段未以 NUL 结尾时会读入未初始化数据。MPM 分组编译统一补终止符并保留显式长度；补充 cmocka 回归，鲲鹏原生门禁待复跑。
- **未完成事项**：生产缓冲区装配、增量流扫描和规则库热切换待接口评审；规则头、flow/flowbits/threshold 和告警尚未实现；画像、PCAP 触发和 T13 检出/误报/Suricata 对照留给第 3 部分。
- **接口变更申请**：[T42 检测缓冲区快照与生命周期](interface-change/T42-检测缓冲区快照.md)，未修改冻结的 `dp/include/` 或 `schema/`。
- **下一步**：本分片 PR 合入后，开始 **T42 第 2 部分**（`feature/T42-part2`），见 [AI 开发提示词](AI开发提示词.md#t42-检测运行时)「T42 检测运行时」→「续接提示词（第 2 个会话）」。

### 2026-12-04｜T41 第 2 部分流模式、cgo 编译接口与一致性交接

- **任务**：T41 第 2 部分（`feature/T41-part2`，基于 `origin/main` 的 `fde5fd5`，第 1 部分 #49 已合入）。
- **完成内容**：
  - 流模式 `dp/detect/mpm_stream.c`：管理面为每个流模式缓冲区预开 `hs_stream_t` 并预分配缓存行对齐的会话句柄池（上限 1,048,576），热路径 O(1) `mpm_stream_acquire()` / `mpm_stream_scan()`（`hs_scan_stream`）/ `mpm_stream_release()`（`hs_reset_stream` 上报流尾命中并复用），零分配、无锁；会话/流状态耗尽、深度截断、扫描错误均计数降级。`mpm_stream_flow.h` 将流句柄挂在 `dp_flow.cl3.detect_state`（T11 约定 detect 独占）。
  - 规则文本编译 `mpm_rules.c`：`mpm_rules_compile_text()` 基于 T40 `rule_file_feed()` 流式解析、提取 fast pattern、按缓冲区分组编译并输出统计。
  - 控制面 `ctl/rulecomp`：cgo 直接编译同一份 `dp/detect` C 源，提供 `Compile` / `Inspect` / `Verify` / `Scan` / `Backend`，产物带架构、后端、版本与 CRC32 校验，Go 单测覆盖率 90.8%。
  - x86/ARM 一致性 `mpm_consistency.c` + `mpm_rulegen.h`：1,200 条确定性规则、64 会话、7 个缓冲区；块扫描与随机分段流扫描逐条一致，两侧摘要均为 `0xe2b5c9fcd4726f54`（2,545 条命中），已纳入 `meson test`。
  - 3 万条规则报告 `mpm_report.c`：x86 编译 622 ms / 峰值 RSS 47.6 MiB，鲲鹏 972 ms / 47.6 MiB，库 5.09 MiB，每会话流状态 88 B；`tools/ci_local.sh` 新增门禁（≤ 30 s、≤ 1024 MiB）。`fuzz-mpm` 新增规则文本 + 双会话流扫描路径。新增 cmocka 4 组（共 10 组）。
- **验证**：x86_64 `tools/ci_local.sh`（`199fb85`，Hyperscan 5.4.0，日志 `build/logs/ci-local-20261204-064437.log`）通过 35 / 跳过 5 / 失败 0；鲲鹏 ARM64 原生 `tools/ci_local.sh`（`ecd0352`，之后仅调整门禁脚本跳过判定；Vectorscan 5.4.11，日志 `/home/probe-t41-part2/build/logs/ci-local-20261204-142535.log`）通过 34 / 跳过 3 / 失败 0；x86 开发机 DPDK 曾为 AVX-512 构建导致 SIGILL，已按 `-Dplatform=generic` 重建后复跑。
- **未完成事项**：`mpm_engine.h` 扩展提升至 `dp/include/mpm.h` 待接口评审；RCU 装配、规则下发通道与真实规则集（含 pcre）复测随 T42 进行。
- **接口变更申请**：更新 [T41 MPM 接口扩展](interface-change/T41-MPM接口扩展.md)（流模式、会话挂接、规则文本编译、`ctl/rulecomp`）；未修改冻结的 `dp/include/` 与 `schema/`。
- **下一步**：本 PR 合入后开始 **T42 检测运行时**，见 [AI 开发提示词](AI开发提示词.md#t42-检测运行时)「T42 检测运行时」→「提示词（第 1 个会话）」。

### 2026-12-04｜T41 第 1 部分 MPM 封装与编译交接

- **任务**：T41 第 1 部分（`feature/T41-part1`，并已合入 `origin/main` 的 `78fdf94` / T40 #46）。
- **完成内容**：在不修改冻结公共接口的前提下，新增 `dp/detect/mpm_engine.h` 与 `dp/detect/mpm_{backend,group,serialize,scratch}.c`，实现编译期 Hyperscan/Vectorscan 后端选择、按检测缓冲区（最多 32 个逻辑缓冲区、65,536 条模式）分组编译、二进制字面量/正则混合支持、T40 规则 `fast_pattern` 自动提取、带架构/后端/版本/IEEE CRC32 校验的序列化与反序列化、缓存行对齐的每 Worker 独立 scratch 池及热路径零分配块扫描；新增 cmocka 单测（6 组）、`fuzz-mpm` libFuzzer harness、`bench-mpm` 微基准与设计说明 [mpm_README.md](../dp/detect/mpm_README.md)。
- **验证**：x86_64 `tools/ci_local.sh`（`f4e0df9`，日志 `build/logs/ci-local-20261204-020445.log`）通过 34 / 跳过 5 / 失败 0；核心代码行覆盖率 85.13%；`fuzz-mpm` ASan/UBSan 10 分钟模糊测试（601 秒）运行 312,488,910 次、0 崩溃。鲲鹏 ARM64 原生 `tools/ci_local.sh`（`f4e0df9`，Vectorscan 5.4.11，日志 `/home/probe-t41-part1/build/logs/ci-local-20261204-111507.log`）通过 33 / 跳过 3 / 失败 0（首轮偶发无关的 RTC 调度开销微基准 3.05% 擦边，安静重跑 2.08% 通过）。
- **微基准（1024 模式 / 4 缓冲区 / 10 万次扫描）**：x86_64（Hyperscan 5.4.0）147.6 ns/pkt（4.77 Gbps），db=448416 B，scratch=2319 B；鲲鹏 ARM64（Vectorscan 5.4.11）179.5 ns/pkt（3.92 Gbps），db=448416 B，scratch=2319 B。
- **未完成事项**：流模式（`hs_scan_stream`，流状态挂在会话上）、控制面 Go/cgo 编译接口（`ctl/rulecomp`）、x86/ARM 匹配结果一致性测试、3 万条规则编译耗时与内存报告。
- **接口变更申请**：[T41 MPM 接口扩展](interface-change/T41-MPM接口扩展.md)；未修改冻结的 `dp/include/` 与 `schema/`。
- **下一步**：本 PR 合入后开始 **T41 第 2 部分**（`feature/T41-part2`），见 [AI 开发提示词](AI开发提示词.md#t41-mpm-封装与编译)「T41 mpm 封装与编译」→「续接提示词（第 2 个会话）」。

### 2026-12-04｜T40 第 2 部分规则校验与导入交接

- **任务**：T40 第 2 部分（`feature/T40-part2`，基于 `origin/main` 的 `7172642`）。
- **完成内容**：按物理文件行号报告语法错误和不支持关键字，支持续行；含不支持关键字的规则自动设为 T3，否则按 classtype/metadata 建议 tier；新增 `rule-convert` 的 JSONL 导入与支持率汇总。ET Open 全量规则包 54 个文件、53,138 条候选记录，12,247 条由当前子集支持（23.05%），40,771 条因不支持关键字自动设为 T3，120 条被子集校验拒绝。统计口径与复跑方法见 [rule-convert README](../tools/rule-convert/README.md)。
- **验证**：x86_64 `tools/ci_local.sh` 通过 33 / 跳过 5 / 失败 0；规则 cmocka 11 项及 rule-convert 端到端测试通过，ASan/UBSan libFuzzer 额外运行 601 秒、3,522,451 次。鲲鹏 79 原生 `tools/ci_local.sh`（`b7a7e9d`）通过 32 / 跳过 3 / 失败 0，退出码 0，日志 `/home/probe-t40p2/build/logs/ci-local-20261204-105201.log`；首轮唯一失败为 ASan 下 `rule-convert` 集成测试超时（默认 30 秒，鲲鹏 ASan 进程启动慢），已将该测试超时设为 300 秒。
- **未完成事项**：规则编译、生产检测缓冲区接线、规则管理与离线回扫不在本分片范围。
- **接口变更申请**：无；建议级别、文件诊断和本工具输出为 T40 模块内/工具接口，未修改冻结的 `dp/include/`、`schema/`。
- **下一步**：本 PR 合入后开始 **T41 mpm 封装与编译第 1 部分**（`feature/T41-part1`），见 [AI 开发提示词](AI开发提示词.md#t41-mpm-封装与编译)「T41 mpm 封装与编译」→「提示词（第 1 个会话）」。

### 2026-12-03｜T40 第 1 部分规则解析交接

- **任务**：T40 第 1 部分（`feature/T40-part1`，基于 `origin/main` 的 `eecb6cf`）。
- **完成内容**：有界规则头和选项词法、一期关键字和类型化规则对象，记录未知关键字并返回单条规则内的错误偏移及原因；新增 cmocka、libFuzzer 和自造规则语料。
- **验证**：x86_64 `tools/ci_local.sh` 通过 33 / 跳过 5 / 失败 0；解析器行覆盖率 94.25%，ASan/UBSan 模糊测试 601 秒运行 44,164,715 次。aarch64 Meson 目标交叉编译成功，QEMU 下解析器 cmocka 六项通过；鲲鹏 79 原生 `tools/ci_local.sh` 通过 32 / 跳过 3 / 失败 0。
- **未完成事项**：文件级行号、续行和语法错误报告；不支持关键字统计及自动 T3；tier 字段及按 classtype/metadata 推荐级别；`rule-convert` 及 ET Open 支持率报告。
- **接口变更申请**：无；未修改 `dp/include/` 或 `schema/`，解析器仅使用内部缓冲区语义 ID。
- **下一步**：本 PR 合入后开始 **T40 第 2 部分**（`feature/T40-part2`），见 [AI 开发提示词](AI开发提示词.md#t40-规则解析器)「T40 规则解析器」→「续接提示词（第 2 个会话）」。

### 2026-12-03｜T3A HTTP/2 交接

- **任务**：T3A（`feature/T3A-http2`，基于 `origin/main` 的 `57a58cf`）。
- **完成内容**：有界 HTTP/2 帧解析、HPACK 静态表/Huffman/按 SETTINGS 协商的方向动态表、prior knowledge 与 h2c Upgrade、流事务、`http.*` 检测缓冲区、话单和缺口降级。新增 cmocka、可再分发的自造 PCAP 与 JSONL 期望、libFuzzer、微基准。
- **验证**：x86_64 `tools/ci_local.sh` 通过 33 / 跳过 5 / 失败 0，退出码 0（`df2009f`，日志 `build/logs/ci-local-20261203-082810.log`）；鲲鹏 79 原生通过 32 / 跳过 3 / 失败 0，退出码 0（`9a3b32e`，日志 `/home/probe-t3a/build/logs/ci-local-20261203-163746.log`）。鲲鹏跳过 aarch64 Meson configure（原生构建覆盖）、T71 热路径性能基准及 Suricata 夜间对照。
- **回归与性能**：代码行覆盖率 83.51%；三个样本在 RTC 与 pipeline3 下均为 4 条话单、60/60 字段匹配。x86_64 上下文 342080 B、92.4 ns/包；鲲鹏 79 上下文 342144 B、226.4 ns/包。
- **x86 长时模糊测试**：`fuzz-http2` 退出码 0，日志 `build/logs/t3a-fuzz-1h.log`，输出 `Done 213689449 runs in 3601 second(s)`；无崩溃或 ASan/UBSan 报错。
- **未完成事项**：生产分发、重组生命周期、检测/话单接线待接口评审。
- **接口变更申请**：[T3A HTTP/2 解析器接线](interface-change/T3A-HTTP2解析器接线.md)；未更改冻结的 `dp/include/` 和 `schema/`。
- **下一步**：T3A 合入后开始 **T40 规则解析器第 1 部分**（`feature/T40-part1`），见 [AI 开发提示词](AI开发提示词.md#t40-规则解析器)。

### 2026-12-03｜T39 第 2 部分基础协议交接

- **任务/分片**：T39 第 2 部分（`feature/T39-part2`，基于 `origin/main` 的 `a07a444`；第 1 部分 #42 已合入）。
- **完成内容**：实现 DHCPv4 租约话单、ARP 首次映射及变化话单、ICMPv4/v6 Echo 和 NTP 请求/应答匹配，以及复用公共有界 BER 的 SNMP 解析（v1/v2c community 掩码、v3 USM 用户名）。新增有界工作核状态、模块局部注册表及处理阶段、话单编码、cmocka、合成 PCAP、JSONL 基线、模糊测试入口和微基准。
- **验证**：`tools/ci_local.sh`：x86 通过 32 / 跳过 5 / 失败 0，退出码 0（`6646e90`，日志 `build/logs/ci-local-20261203-055451.log`）；鲲鹏 79 原生通过 31 / 跳过 3 / 失败 0，退出码 0（跳过 aarch64 Meson configure：原生 ARM 构建覆盖；热路径性能基准：T71 未实现；Suricata 夜间对照）。RTC 和 pipeline3 对 34 个样本的 16 条话单、205 个字段逐字段一致；9 个新增 PCAP 均有对应的 `.pcap.jsonl` 基线。
- **x86 长时模糊测试**：`fuzz-basic` 运行 1 小时，输出 `Done 320064069 runs in 3601 second(s)`，无崩溃或 ASan/UBSan 报错。
- **未完成事项**：生产分流、会话生命周期和检测接线待接口评审。SNMPv3 用户名暂仅通过模块局部接口提供，未写入冻结 XDR。
- **接口变更申请**：[T39 基础协议解析器接线](interface-change/T39-基础协议解析器接线.md)，未修改冻结的 `dp/include/`、`schema/`。
- **下一步**：本分片合入后开始 **T3A HTTP/2**；提示词见 [`docs/AI开发提示词.md`「T3A HTTP/2」](AI开发提示词.md#t3a-http2)。

### 2026-12-03｜T39 第 1 部分认证协议交接

- **任务/分片**：T39 第 1 部分（feature/T39-part1，基于 origin/main d8b3058；T38 #41 已合入）。
- **完成内容**：新增公共有界 BER 读取器（固定栈、12 层深度与节点预算）；LDAP simple/SASL Bind、Kerberos AS/TGS 请求响应与 KRB-ERROR、etype/主体名、NTLMSSP over SMB2/3 Session Setup、RADIUS Access-Request/Accept/Reject/Challenge。新增固定会话池、4 条事务上限、任意字节流式输入、gap/关闭冲刷、字段截断、检测缓冲区和 auth 话单编码；补充各协议合成 PCAP、JSONL 期望、cmocka、模糊测试入口与微基准。
- **验证（`fe2e0c0`）**：4 个协议共 9 个合成 PCAP、18 条话单；RTC 和 pipeline3 各自逐字段一致，LDAP 67/67、Kerberos 106/106、NTLM 50/50、RADIUS 79/79（合计 302/302，100%）。cmocka 6/6 通过。x86_64 每会话固定 39616 B，四协议微基准分别为 186.16、1187.50、145.23、43.09 ns/包。评审前覆盖率（`8df5c0c`）为 666/784 行（84.95%），未重新测量。
- **x86 全量门禁（`fe2e0c0`）**：`tools/ci_local.sh` 通过 32 / 跳过 5 / 失败 0，退出码 0（日志 `build/logs/ci-local-20261203-025932.log`）；包含 ASan/UBSan 单测及 PCAP 回归、aarch64 Meson 配置检查。跳过 protoc、clickhouse-local、鲲鹏原生运行、T71 热路径性能门禁及 Suricata 夜间对照。
- **x86 长时模糊测试（`fe2e0c0`）**：四个 ASan/UBSan libFuzzer 入口各运行 3601 秒。LDAP 29,071,163 次、Kerberos 22,146,155 次、NTLM 60,531,108 次、RADIUS 35,565,361 次；均退出 0，无崩溃或 sanitizer 报告。
- **未完成事项**：鲲鹏原生门禁待执行；生产 T23/T28/T30/T36/T40/T41 接线待接口评审；本分片未实现 DHCP/ARP/ICMP/NTP/SNMP。
- **接口变更申请**：[T39 认证解析器接线](interface-change/T39-认证解析器接线.md)，未修改冻结的 dp/include/、schema/。
- **下一步**：本分片合入后，开始 **T39 第 2 部分**（DHCP、ARP、ICMP、NTP、SNMP，feature/T39-part2）；提示词见 docs/AI开发提示词.md「T39 认证与基础协议」→「续接提示词（第 2 个会话）」。

### 2026-12-02｜T38 第 2 部分数据库协议交接

- **任务/分片**：T38 第 2 部分（`feature/T38-part2`，基于 `origin/main` `577cfb1`，含已合入的第 1 部分 #40）。
- **完成内容**：Oracle TNS/TTC、Redis RESP2/RESP3、MongoDB OP_MSG（兼容 OP_QUERY/OP_REPLY）流式解析，接入 `db_registry`、会话池、事务、检测缓冲区和 DB 话单编码。提取服务名/库名、用户名、命令文本、错误码/消息和可见影响行数；Redis AUTH/HELLO 口令、MongoDB 凭据字段与 SASL 载荷、Oracle 认证键值脱敏；TLS、Oracle ANO 只记加密握手元数据。修复 1 小时 fuzz 发现的问题：加密握手前先以 `incomplete` 冲刷待应答事务，保证序号单调。
- **评审修复**：处理 Devin Review 13 项意见：Redis 引号 inline `AUTH`、`HELLO` 任意位置 `AUTH` 脱敏，口令不留会话缓冲；请求/应答长度状态分离；`SELECT` 请求时生效、被拒恢复；RESP3 订阅确认完成命令。MongoDB 截断命令不再只剩 `{`；未见 `ok` 时只有 `$err` 或顶层截断 `writeErrors` 判失败；TLS 首包按操作码确认，790 B 明文首包不再误判。TNS 多块 CLR SQL 拼接。
- **验证**：13 个项目自有 PCAP、36 条数据库话单，RTC 与 pipeline3 各自 473/473 字段一致（第 2 部分 7 个 PCAP、24 条话单、318 字段）。cmocka 10 项通过；cmocka 与 PCAP 回归命中六协议及公共层 1771/1968 行（gcov，89.99%），TNS/Redis/MongoDB 分别为 95.24%/92.38%/92.22%。x86_64 46720 B/会话，TNS/Redis/MongoDB 微基准 217.58/70.71/174.42 ns/包。提交 `b8ad0a3` 的 TNS/Redis/MongoDB libFuzzer（ASan/UBSan）各运行 3601 秒，执行 71983990/46302169/128342997 次，退出码 0；评审修复后各再运行 240 秒，无 sanitizer 报错。
- **x86 全量门禁**：`tools/ci_local.sh`（提交 `c32a2a5`，之后仅文档变更）通过 32 / 跳过 5 / 失败 0，退出码 0；日志 `build/logs/ci-local-20261202-125332.log`。
- **鲲鹏原生门禁**：`tools/ci_local.sh`（提交 `c32a2a5`）通过 31 / 跳过 3 / 失败 0；日志 `/home/probe-t38p2/build/logs/ci-local-20261202-213723.log`。首轮唯一失败为与本分片无关的 `dp/core` RTC 调度开销微基准 3.16%（阈值 3.00%），安静机器重跑 2.39% 通过。
- **未完成事项**：TNS TTC 为无公开规范的启发式解析，尚缺真实 Oracle 客户端抓包验证；MongoDB OP_COMPRESSED 不解压；生产 T23/T28/T30/T40/T41 接线及 Redis 全局应用 ID 待接口评审。
- **接口变更申请**：[T38 数据库解析器接线](interface-change/T38-数据库解析器接线.md)（新增 Redis 应用 ID、错误码 -1 约定及模块内 `enum db_proto`/`db_statement()`/`db_drop()`/`db_handshake()` 变更）；未修改冻结的 `dp/include/`、`schema/`。
- **下一步**：本 PR 合入后，开始 **T3A HTTP/2**；提示词见 `docs/AI开发提示词.md`「T3A HTTP/2」→「提示词（第 1 个会话）」。

### 2026-12-02｜T38 第 1 部分数据库协议交接

- **任务/分片**：T38 第 1 部分（`feature/T38-part1`，基于 `origin/main` `066aae0`）。T37 #39 已合入；T39 未开始，按本次指定任务先实现 T38 第 1 部分。
- **完成内容**：MySQL Classic、PostgreSQL v3、SQL Server TDS 流式解析；提取明文用户名、库名、可截断 SQL、返回状态和可见影响行数。加密流只记握手元数据。新增固定会话池、有界事务、T11 检测缓冲区适配和 T12 DB 话单编码。
- **验证**：6 个项目自有 PCAP、12 条数据库话单，RTC 和 pipeline3 各自 155/155 字段一致。cmocka 与 PCAP 回归集覆盖协议及公共解析器代码的 794/919 行（86.40%）。x86_64 会话上下文 44864 B，MySQL/PostgreSQL/TDS 微基准分别为 45.36/44.53/37.51 ns/包。各协议包括独立的 ASan/UBSan libFuzzer 入口。
- **x86 全量门禁**：`tools/ci_local.sh` 通过 32 / 跳过 5 / 失败 0，退出码 0；日志 `build/logs/ci-local-20261202-080039.log`。交叉配置通过，不替代鲲鹏原生门禁。
- **未完成事项**：鲲鹏原生门禁和 1 小时 fuzz 结果待补录；生产 T23/T28/T30/T40/T41 接线待接口评审；第 2 部分尚未开始。
- **接口变更申请**：[T38 数据库解析器接线](interface-change/T38-数据库解析器接线.md)；未修改冻结的 `dp/include/`、`schema/`。
- **下一步**：本分片 PR 合入后，开始 **T38 第 2 部分（Oracle/TNS、Redis/RESP、MongoDB/OP_MSG，`feature/T38-part2`）**；提示词见 `docs/AI开发提示词.md`「T38 数据库协议」→「续接提示词（第 2 个会话）」。

### 2026-12-02｜T37 远程访问协议交接

- **任务/分片**：T37（`feature/T37-remote`，单分片，基于 `origin/main` `1a91593`）。
- **完成内容**：SSH 双向标识和 KEXINIT/HASSH、Telnet 提示驱动用户名与显式认证结果、RDP Cookie 和安全协商、VNC 双向版本与可观察认证结果。新增固定上下文池、生命周期注册表、检测缓冲区和 remote TLV 话单，以及 cmocka、PCAP 双调度回归、四个 libFuzzer 目标和微基准。
- **验证**：RTC/pipeline3 共 25 个 PCAP、28 条话单，286/286 字段一致；x86_64 会话上下文 18112 B，SSH/Telnet/RDP/VNC 初版分别 37.08/34.44/33.27/36.98 ns/包。aarch64 交叉编译 + qemu-user（评审修复前）：cmocka 5/5。
- **评审修复**：Telnet 未完成重试不继承上一次认证失败；用户名编辑支持 IAC EC/EL，并在超出缓冲上限后正确处理退格。
- **1 小时 libFuzzer（评审修复前）**：四个目标均在 3601 秒后正常结束，无崩溃或 ASan/UBSan 报错。执行次数：SSH 563,118,530；Telnet 71,486,884；RDP 881,286,940；VNC 903,075,956。
- **全量门禁（`tools/ci_local.sh`）**：
  - x86_64（`b50712a`）：通过 32、跳过 5、失败 0。
  - 鲲鹏 79 原生（`/home/probe-t37`，`33cdcd2`）：通过 31、跳过 3、失败 0，退出码 0。日志：`/home/probe-t37/build/logs/ci-local-20261202-140531.log`。该提交之后、补记本交接前仅修改了 Telnet README，无代码变更。
- **未完成事项**：PR #39 待合入；生产 T30/T23/T28/T40/T41 接线待接口评审。
- **接口变更申请**：[T37 远程访问解析器接线](interface-change/T37-远程访问解析器接线.md)；未修改冻结的 `dp/include/`、`schema/`。
- **下一步**：PR #39 合入后，开始 **T39 认证与基础协议第 1 部分**（`feature/T39-part1`）；提示词见 `docs/AI开发提示词.md`「T39 认证与基础协议」→「提示词（第 1 个会话）」。

### 2026-12-02｜T36 第 2 部分交接

- **任务/分片**：T36 第 2 部分（`feature/T36-part2`，PR #38，基于 `origin/main` `fbc82d3`；第 1 部分 #37 已合入）。
- **完成内容**：跟踪 SMB2/3 Create/Read/Write/Close 与相关复合请求，按打开句柄输出文件名、操作列表和确认读写字节；记录 rename 和 delete-on-close。新增按 FileId 与偏移的流式文件还原钩子及文件名/数据检测缓冲区；补充 cmocka、合成 PCAP 双调度期望输出、fuzz 与微基准。
- **验证（`df8f656`）**：x86_64 `tools/ci_local.sh` 通过 31 / 跳过 5 / 失败 0（SMB 上下文 34112 B，Read + 文件钩子 32.3 ns/包）；鲲鹏 920（192.168.1.79）原生 `tools/ci_local.sh` 通过 30 / 跳过 3 / 失败 0（SMB 上下文 34176 B，Tree Connect 67.5 ns/包，Read + 文件钩子 77.7 ns/包）。SMB PCAP 在 RTC 与 pipeline3 上均为 9 个样本、9 条话单、120/120 字段一致。`fuzz-smb` 1 小时执行 49,144,317 次，无 ASan/UBSan 报告。PR #38 Review 3 个问题（复合 Tree Connect+Create 的 TreeId、分片越界指针、命名管道 STATUS_BUFFER_OVERFLOW 读数据丢失）已修复并补单测。
- **未完成事项**：T30/T23/T28/T40/T41/T44 生产接线待接口评审；文件还原的存储、完整性判断与扫描由 T44 实现。
- **接口变更申请**：[T36-SMB解析器接线](interface-change/T36-SMB解析器接线.md) 已补充文件钩子与检测缓冲区；未修改冻结的 `dp/include/`、`schema/`。
- **下一步**：本分片合入后，开始 **T37 远程访问协议**（`feature/T37-remote`）；提示词见 `docs/AI开发提示词.md`「T37 远程访问协议」。

### 2026-12-02｜T36 第 1 部分交接

- **任务/分片**：T36 第 1 部分（`feature/T36-part1`，基于 `origin/main` `2f07908`；T35 #36 已合入）。
- **完成内容**：新增 `dp/proto/smb`：NetBIOS 流式分帧（含 139 端口会话请求/保活）、SMB2/3 协商版本、复合请求链、多轮 Session Setup 与 NTLMSSP AUTHENTICATE 用户名/域/主机名（UTF-16LE→UTF-8，可配置截断）、Tree Connect 共享路径、SMB3 加密只记元数据；每会话 4 槽事务表、gap 重同步、结束冲刷、模块内检测缓冲区与 TLV 话单。新增 cmocka、3 个自有合成 PCAP 及 8 个样本期望 JSONL（RTC/pipeline3 逐字段 100%）、`fuzz-smb`、`bench-smb`，并接入 `tools/ci_local.sh`。每会话固定 24896 B，x86_64 Tree Connect 27.1 ns/包。
- **验证（`28da9ab`）**：鲲鹏 920 原生 `tools/ci_local.sh` 通过 30 / 跳过 3 / 失败 0（SMB 上下文 24960 B，Tree Connect 87.0 ns/包）；x86_64 通过 31 / 跳过 5 / 失败 0。`fuzz-smb` 1 小时执行 81,666,644 次，无崩溃、ASan 或 UBSan 报告。PR #37 首轮 Review 2 个问题（OEM 非法 UTF-8、重新登录覆盖未完成事务）已修复。
- **未完成事项**：PR #37 待评审；第 2 部分 Create/Read/Write/Close、文件名/操作类型/读写字节、delete/rename 与文件还原钩子；T30/T23/T28/T40/T41/T44 生产接线待接口评审。
- **接口变更申请**：[T36-SMB解析器接线](interface-change/T36-SMB解析器接线.md)；未修改冻结的 `dp/include/`、`schema/`。
- **下一步**：本分片合入后继续 **T36 第 2 部分**（`feature/T36-part2`，Create/Read/Write/Close 跟踪与按 FileId+偏移的文件还原钩子），提示词见 `docs/AI开发提示词.md`「T36 SMB2/3」→「续接提示词（第 2 个会话）」。

### 2026-12-01｜T35 FTP/TFTP 交接

- **任务/分片**：T35（`feature/T35-ftp`，基于 `origin/main` `7b50e55`；T34 第 2 部分 #35 已合入）。
- **完成内容**：FTP 控制流、PORT/PASV/EPSV、跨 Worker 预期会话适配、TFTP RRQ/WRQ 及子流重传去重、REST 和文件还原/检测钩子；新增 cmocka、逐字段 PCAP 预期、libFuzzer 和微基准。
- **验证（`3fd0d3b`）**：鲲鹏 79 原生运行 `tools/ci_local.sh`：通过 29 / 跳过 3 / 失败 0。前两次全量运行的 RTC 调度开销微基准为 3.14%、3.43%，略超 3% 阈值；单独交替 A/B 测试中，main 为 2.68–2.97%，T35 为 2.49–2.83%。T35 未修改 `bench-rtc`；第三次全量运行为 2.51%，通过。x86 通过 30 / 跳过 5 / 失败 0。1 小时 fuzz 执行 65,100,986 次，无崩溃、ASan 或 UBSan 报告。
- **评审**：PR #36 的三轮 Review 共 8 个问题，均已修复。
- **未完成事项**：T22/T30/T40/T41/T44 生产接线需接口评审；PR #36 待评审。
- **接口变更申请**：[T35-FTP解析器及预期会话接线](interface-change/T35-FTP解析器及预期会话接线.md)；未修改冻结的 `dp/include/`、`schema/`。
- **下一步**：T35 合入后开始 **T36 第 1 部分（SMB2/3）**，提示词见 `docs/AI开发提示词.md`「T36 SMB2/3」。

### 2026-12-01｜T34 第 2 部分交接

- **任务/分片**：T34 第 2 部分（`feature/T34-part2`，基于 `origin/main` `ab09a17`；第 1 部分 #34 已合入）。
- **完成内容**：在三协议共用核心中新增 `dp/proto/smtp/mail_mime.c`，实现无递归、固定 8 层嵌套栈的流式 MIME 解析，支持多层 `multipart/*`、`message/rfc822` 转发嵌套、跨任意字节与 BDAT 块切分的 boundary 匹配、Base64/Quoted-Printable 流式解码、RFC 2231 百分号与多段续接（`filename*0*`）、RFC 2047 编码字文件名与超长正文行（>1024 B 无换行）流式解码。新增正文检测缓冲 `<proto>.body`（`MAIL_BUF_BODY`，默认上限 64 KiB）与附件还原同步钩子 `mail_file_fn`（`MAIL_FILE_BEGIN/DATA/END`、递增 offset、单附件默认 64 MiB 上限、单邮件 32 个附件上限、gap/解码错误/超限/提前关闭时保证 `BEGIN/END` 配对并置位标志、`MAIL_FILE_END` 可选同步回填 `md5`/`sha256`）。在 `mail_event.c` 按 `schema/fields.yaml` 编码 `mail_attachments` JSON 文本列表与 `mail_attachments_truncated`；IMAP `BODY[HEADER*]` 不误建附件。新增 `test-mime`（7 例 cmocka 单测）、3 个 SMTP/POP3/IMAP MIME 合成 PCAP 样本及期望 JSONL（共 24 个邮件样本，RTC/pipeline3 逐字段 100%），在 `fuzz-mail` 中校验 `detect_buf` 与文件钩子偏移/配对不变量（ASan+UBSan+libFuzzer 76 万次零崩溃）。每会话固定 40192 B，微基准 x86_64 139 ns/包、鲲鹏 920 281 ns/包。
- **未完成事项**：T30 注册表接线、T37 文件还原模块对接 `mail_config.file` 与哈希计算、T40/T41 全局 buffer ID 注册（均属后续集成任务）；`auth_proto` 枚举待 schema 增加 `smtp/pop3/imap`。
- **验证**：见 PR 描述中的 x86_64 与鲲鹏 920 `tools/ci_local.sh` 汇总（两边 0 失败）。
- **接口变更申请**：已更新 [T34-邮件解析器接线](interface-change/T34-邮件解析器接线.md)（补充 `*.body` 检测缓冲区与 `mail_file_fn` 附件还原回调）；未修改冻结的 `dp/include/`、`schema/`。
- **下一步**：本分片合入后开始 **T35（FTP/TFTP）**，提示词见 `docs/AI开发提示词.md`「T35 FTP/TFTP」一节。

### 2026-12-01｜T34 第 1 部分交接

- **任务/分片**：T34 第 1 部分（`feature/T34-part1`，基于 `origin/main` `e513d66`；T33 第 2 部分 #32 已合入）。
- **完成内容**：新增 `dp/proto/smtp`（SMTP 状态机与三协议共用核心）、`dp/proto/pop3`、`dp/proto/imap`，编译为 `probe-dp-mail`。固定会话池（每会话 33152 B）、任意字节切分的行/点结尾/字面量计数组装、每会话 4 事务上限与最旧提前输出、gap 重同步或放弃、结束冲刷；提取发件人/收件人/抄送/主题（RFC 2047）/Message-ID/Date/X-Mailer、认证用户名（USER/LOGIN/SASL PLAIN、LOGIN、CRAM-MD5、XOAUTH2、OAUTHBEARER，不输出口令）与 STARTTLS/STLS 升级；独立 mail/auth 话单 TLV、模块内检测缓冲区适配。补齐 cmocka 单测、6 个自有合成 PCAP 与 21 个样本的期望 JSONL（RTC/pipeline3 逐字段 100%）、`fuzz-mail`、`bench-mail`，并接入 `tools/ci_local.sh`。
- **未完成事项**：第 2 部分 MIME 多层 multipart、Base64/QP 正文解码、附件还原钩子；T30 注册表、T40/T41 全局 buffer ID 与生产话单装配接线；`auth_proto` 枚举待 schema 增加 `smtp/pop3/imap`。
- **验证**：见 PR 描述中的 x86_64 与鲲鹏 920 `tools/ci_local.sh` 汇总（两边 0 失败）。
- **接口变更申请**：[T34-邮件解析器接线](interface-change/T34-邮件解析器接线.md)；未修改冻结的 `dp/include/`、`schema/`。
- **下一步**：本分片合入后继续 **T34 第 2 部分**（`feature/T34-part2`，MIME 解析与附件还原钩子），提示词见 `docs/AI开发提示词.md`「T34 邮件协议」→「续接提示词（第 2 个会话）」。

### 2026-11-30｜T33 第 2 部分交接

- **任务/分片**：T33 第 2 部分（`feature/T33-part2`，基于 `origin/main` `5164a5f`；第 1 部分 #29 已合入）。
- **完成内容**：按 RFC 9001 派生 QUIC v1 Initial 密钥、移除首部保护、恢复包号并验证 AES-128-GCM；按 CRYPTO 偏移有界重组 ClientHello，复用 TLS 解析提取 SNI 与客户端 ALPN 提议。加入 QUIC 检测缓冲区、话单 TLV、RFC 向量单测、双调度 PCAP 回归、libFuzzer 与微基准。
- **未完成事项**：TLS/QUIC 生产分发、会话生命周期、检测缓冲区注册和话单装配待接口评审；不跟踪已建立状态的 Retry 换钥，也不解析其他 QUIC 版本或解密级别。
- **接口变更申请**：[T33-QUIC 解析器接线](interface-change/T33-QUIC解析器接线.md)，延续 [T33-TLS 解析器接线](interface-change/T33-TLS解析器接线.md)；未修改冻结的 `dp/include/`、`schema/`。
- **下一步**：本分片合入后继续 **T34 邮件协议第 1 部分**（`feature/T34-part1`），提示词见 `docs/AI开发提示词.md`「T34 邮件协议」→「提示词（第 1 个会话）」。

### 2026-11-30｜T30 第 2 部分交接

- **任务/分片**：T30 第 2 部分（`feature/T30-part2`，PR #31，基于 `origin/main` `9cc6f63` 并合入含 T31 `#26`/`#28`、T32 `#30`、T33 第 1 部分 `#29` 的最新 `main`）。
- **完成内容**：
  - 新增 `dp/app/app_sig.h` 与 `dp/app/app_sig.c`：实现自研域名/SNI 特征库（精确匹配优先于最长后缀匹配，热路径无分配提取 TLS ClientHello SNI、HTTP/1.x Host、DNS QNAME）、IPv4/IPv6 CIDR 最长前缀匹配（LPM）、用户自定义应用（IPv4/IPv6 CIDR、L4 协议、端口范围、域名/SNI、有界载荷字面量/十六进制多条件 AND 与优先级排序）、yyjson JSON 加载与严格边界校验、以及基于冻结 `dp_rcu_domain` 的不可变快照原子发布与宽限期延迟回收。
  - 将自研特征库与 RCU 快照集成进 `app_ndpi_stage`（每批一次 RCU 读锁，优先级：自定义应用 → 域名/SNI → nDPI 6.0 → IP 前缀兜底），提供 `app_ndpi_worker_attach_sig()` 与 `app_ndpi_resolve_app()`。
  - 补齐 `test-app-sig`（含多线程 RCU 热更新压测）、`t30-sig-custom.pcap` 与 `app-sig-pcap-rtc`/`app-sig-pcap-pipeline` 回归、`fuzz-app-sig` libFuzzer 冒烟与 `sig-bench` 微基准，均已接入 `tools/ci_local.sh`；更新 `dp/app/README.md` 并新增 [T30 第 2 部分测试报告](reports/T30-part2-sig.md)。
- **未完成事项**：生产主链装配、控制面特征库热更新下发通道及最终话单名称/分类/识别依据接线待接口评审；商业 2,000+ 应用规模与真实流量 ≥ 95% 准确率依赖运营特征库数据与标准测试集。
- **验证**：
  - x86_64 `tools/ci_local.sh`：**27 通过、5 跳过、0 失败**（`app_sig sni+rcu 98.79 ns/pkt`、`custom+rcu 80.57 ns/pkt`、`ip_lpm+rcu 21.78 ns/pkt`；`app_ndpi classify 1915.92 ns/pkt`、`complete 4.60 ns/pkt`）。
  - 鲲鹏 920 原生 `tools/ci_local.sh`（`/home/probe-t30-part2`）：**26 通过、4 跳过、0 失败**（`app_sig sni+rcu 166.58 ns/pkt`、`custom+rcu 124.88 ns/pkt`、`ip_lpm+rcu 37.08 ns/pkt`；`app_ndpi classify 3649.99 ns/pkt`、`complete 5.55 ns/pkt`）。
- **接口变更申请**：延续并补充 [T30 应用识别阶段接入](interface-change/T30-应用识别阶段接入.md)（补充自研/自定义应用 ID 命名空间与 RCU 热更新/名称解析过渡说明）；未修改冻结的 `dp/include/`、`schema/`。
- **下一步**：T30 全部完成。当前 `main` 已合入 T31（#26/#28）、T32（#30）与 T33 第 1 部分（#29）；待本 PR 合入后，按主序列继续 **T33 第 2 部分**（`feature/T33-part2`，QUIC Initial 解密与 SNI/ALPN），提示词位于 `docs/AI开发提示词.md`「T33 TLS 与 QUIC」→「续接提示词（第 2 个会话）」。

### 2026-11-28｜T31 第 2 部分交接

- **任务/分片**：T31 第 2 部分（`feature/T31-part2`，基于 `origin/main` `7cb051a`，含 T31 第 1 部分 #26）。
- **完成内容**：
  - `dp/proto/http/http_uri.c`：URL 多重解码（`%XX` 大小写不敏感、`%uXXXX`、过长 UTF-8、全角 ASCII，最多 3 轮）与路径归一化（`\`→`/`、合并 `/`、RFC 3986 去点段、越根丢弃），固定工作区、单遍线性；逃逸标志 `uri_flags` 与统计 `uri_normalized/uri_evasion/uri_traversal`；结果写入 `http_uri_path`。
  - `http.*` 检测缓冲区 16 个（method/uri/uri.raw/uri_path/host/host.raw/user_agent/cookie/referer/content_type/header/request_body/stat_code/server/location/response_body），推送 `http_config.detect` + 拉取 `http_session_buffers()`/`http_parser_ops.buffers`，描述表 `http_buffer_descs[]`；归一化缓冲区带 `DETECT_BUF_F_NORMALIZED`，超限带 `DETECT_BUF_F_TRUNCATED`。
  - 文件还原钩子 `http_config.file`（BEGIN/DATA/END）：Content-Type/Length/Range、Content-Disposition `filename*`/`filename`、uri_path/host、解压后数据、缺口/限制/截断/错误标志；文件 ID 输出到 `http_file_ids`。
  - 测试：新增 `test-proto-http-norm`（10 组）；PCAP 新增 `t31-uri-evasion`、`t31-file-download`，回归工具输出 `http_detect`/`http_file` 记录，14 个样本字段准确率 100%；`fuzz-http` 接入检测/文件钩子与快照，新增 `fuzz-http-uri`（不变量检查），均接入 `tools/ci_local.sh` 1000 次冒烟。
  - 评审修复：`http.uri.raw` 保留原始字节（xDR 输出时再整理 UTF-8）；归一化路径与原始 URI 相同时共用字段区；无法解码的消息体不建文件；压缩流未到结尾时文件 END 带 `TRUNCATED`；消息体检测截断只上报一次；`filename*` 支持 ISO-8859-1。
- **长时模糊测试**（x86，`4e51a8e`）：`fuzz-http` 3600 秒执行 39,319,376 次，`fuzz-http-uri` 3600 秒执行 160,405,163 次，均无崩溃或 ASan/UBSan 报错。长跑中发现并修复 1 个 URI 查询长度下溢（`3b8f939`）。
- **门禁**（合并 main 后 `45011ec`）：x86 `tools/ci_local.sh` 为 27 通过、5 跳过、0 失败（退出码 0，`ci-local-20261130-035226.log`）；鲲鹏 920 原生（openEuler 24.03 SP1，GCC 12.3.1）为 26 通过、4 跳过、0 失败（退出码 0，`ci-local-20261130-115247.log`），RTC 调度开销最大 2.70%。
- **未完成事项**：解析阶段装配仍依赖 T30 注册表；文件落盘/哈希由 T44 消费 `http_config.file`；检测阶段（T40）尚未消费 `http.*` 缓冲区；Zlib 许可证登记仍待评审。
- **接口变更申请**：[T31-解析器扩展回调](interface-change/T31-解析器扩展回调.md) 新增“第 2 部分补充”：`buffers` 带方向签名与缓冲区描述表、检测推送出口、`DETECT_BUF_F_EVASION`、通用文件还原 ops；均以模块内 `http_parser_ops`/`http_config` 过渡，未修改 `dp/include/`、`schema/`。
- **下一步**：T31 完成；T32（#30）与 T33 第 1 部分（#29）已合并，下一任务 **T33 第 2 部分**（`feature/T33-part2`），提示词见 `docs/AI开发提示词.md`「T33 TLS 与 QUIC」→「续接提示词（第 2 个会话）」。
### 2026-11-28｜T33 第 1 部分交接

- **任务/分片**：T33 第 1 部分（`feature/T33-part1`，基于 `origin/main` `e722f36`）。
- **完成内容**：双向流式解析 TLS ClientHello、ServerHello 和明文 X.509 DER 叶证书；
  提取 SNI、ALPN、JA3/JA3S/JA4、证书指纹和有效期，冷路径验签判断自签名；
  TLS 检测缓冲区、单事务冲刷、T12/T28 话单 TLV 适配。补齐 cmocka、PCAP、fuzz
  harness、微基准和模块说明。
- **验证**：8 个 TLS PCAP 样本在 RTC 与 pipeline3 下 **288/288** 字段一致；
  TLS 模块生产源码行覆盖率 **87.45%**；aarch64 交叉编译、QEMU 4 项 cmocka 全过。
  x86 每会话 **83,008 B**，ClientHello **1124.93 ns/包**、有保护记录 **15.31 ns/包**。
  `88a6fd0` 的 x86 `tools/ci_local.sh`（libFuzzer 单独绑核）：**26 通过、5 跳过、0 失败**（退出码 0）。
  同一提交在鲲鹏 72（openEuler 24.03 SP1、GCC 12.3.1、DPDK 24.11.3）原生运行
  `tools/ci_local.sh`：**25 通过、4 跳过、0 失败**（退出码 0）。
  跳过项：ClickHouse DDL（未安装 `clickhouse-local`）、aarch64 Meson configure（由原生构建覆盖）、
  热路径性能基准（T71 未实现）、Suricata 夜间对照。
  TLS libFuzzer 持续 **3601 秒、90,521,823 次执行**，无崩溃或 ASan/UBSan 报错。
- **未完成事项**：T30 第 1 部分已提供应用识别阶段，
  尚无生产解析器分发及生命周期接线；检测 ID 和冷路径验签/T28 话单装配待接入。QUIC 不在本分片。
- **接口变更申请**：[T33-TLS 解析器接线](interface-change/T33-TLS解析器接线.md)；
  未修改 `dp/include/` 或 `schema/`。
- **下一步**：第 1 部分合入后，继续 **T33 第 2 部分**（`feature/T33-part2`，
  QUIC Initial 解密与 SNI/ALPN），提示词见 `docs/AI开发提示词.md`
  「T33 TLS 与 QUIC」→「续接提示词（第 2 个会话）」。

### 2026-11-28｜T32 DNS 交接

- **任务/分片**：T32（`feature/T32-dns`，从 `e722f36` 开发，同步 `origin/main` `ce06ece`）；依用户的并行开发指令推进，不实现其它任务。
- **完成内容**：DNS UDP/TCP（TCP 长度前缀跨段、双方向、T23 重组适配）；向低偏移的有界压缩指针；常见 RR、EDNS 和未知 RR 保留；事务配对、重传、超时、满表淘汰、缺口与关闭冲刷；T11 检测缓冲、解析器注册适配及 T12 话单事件编码。新增 cmocka、RTC/三级 pipeline PCAP 逐字段回归、ASan/UBSan libFuzzer 和微基准。
- **x86_64 验证**：同步 main 后，`tools/ci_local.sh` 为 27 通过、5 跳过、0 失败（退出码 0，`ci-local-20261128-075730.log`），包含 DNS libFuzzer 1000 次冒烟。6 个 PCAP、7 条话单、121/121 字段吻合；生产源码行覆盖率 595/759（78.39%）。本次 UDP 微基准 175.09 ns/包；固定会话上下文 UDP 2368 B / TCP 133504 B。
- **鲲鹏验证**：73 设备（aarch64，openEuler 24.03 SP1，GCC 12.3.1-67），在 `e7e0602` 上原生运行 `tools/ci_local.sh`：25 通过、4 跳过、0 失败（退出码 0，`ci-local-20261128-152115.log`）。RTC 调度开销最大 2.66%，pipeline 每跳 13.35 ns。DNS UDP 微基准 224.20 ns/包，固定会话上下文 UDP 2432 B / TCP 133632 B。因 `atmoz/sftp:alpine` 只有 amd64 镜像，鲲鹏以 `XDRUP_SKIP_DOCKER=1` 跳过 Docker SFTP 测试；该测试已在 x86 覆盖。
- **长时模糊测试**：x86 DNS libFuzzer 连续运行 3601 秒，执行 58,120,895 次，无崩溃或 ASan/UBSan 报错（`build/logs/t32-fuzz-1h.log`）。
- **未完成事项**：主链 stream/gap/close 与检测注册装配待接口评审。
- **接口变更申请**：[T32-DNS解析器接入](interface-change/T32-DNS解析器接入.md)；冻结的 `dp/include/`、`schema/` 未改。
- **下一步**：**T33 第 1 部分**（`feature/T33-part1`）；提示词见 `docs/AI开发提示词.md`「T33 TLS 与 QUIC」→「提示词（第 1 个会话）」。

### 2026-11-28｜T31 第 1 部分交接

- **任务/分片**：T31 第 1 部分（`feature/T31-part1`，PR #26，基于 `origin/main` `e722f36`，已合入含 T30 第 1 部分 `#25` 的最新 `main`）。
- **完成内容**：
  - 新增 `dp/proto/http`：HTTP/1.x 双向流式状态机（任意字节切分）、请求/状态行与头部解析，提取 method/host/uri/version/status/UA/referer/XFF/cookie/请求与响应 Content-Type/体长度/location/server/auth_user（Basic/Digest，不存口令），字段截断可配置并输出 `*_truncated`。
  - chunked（含扩展与 trailer）、CL/TE 判定（RFC 9112 §6.3，走私类异常计数）、HEAD/1xx/204/304/CONNECT/101 处理；每会话 8 个事务表，满时最旧事务提前输出并计数；会话结束冲刷 `incomplete`/`gap`；缺口跳过或重新同步。
  - gzip/x-gzip/deflate（zlib 封装与裸 deflate）流式解压：zlib-ng 原生 API（缺失时退回系统 zlib），每 Worker 16 个预分配槽位、zalloc 走固定内存区，限制每消息输出（默认 8 MiB）与解压比（默认 100）。
  - 事务编码为 `DP_EVENT_XDR` TLV（`http_txn_encode`），经 T25 `dp_output_serialize` 输出 JSON；消息体回调作为文件还原钩子基础。
  - 测试：cmocka 12 组、PCAP 回归 12 个样本（含 T30 新增样本；新增 6 个构造样本 + `tests/pcap/gen/make_http.py`，字段准确率 100%）、`fuzz-http`（已接入 `tools/ci_local.sh`）、`bench-proto-http` 微基准。
- **未完成事项**：URL 多重解码与路径归一化（`http_uri_path`）、`http.*` 检测缓冲区、文件还原钩子接入、fuzz 1 小时长跑（第 2 部分）；解析阶段装配依赖 T30 注册表。zlib-ng/zlib 为 Zlib 许可证，不在 `DEPENDENCIES.yaml` 白名单内，待评审确认后登记。
- **接口变更申请**：[T31-解析器扩展回调](interface-change/T31-解析器扩展回调.md)（probe/session_init/gap/session_free/buffers/session_size、注册表与事件出口）；模块内以 `http_parser_ops` 过渡，未修改 `dp/include/`、`schema/`。
- **下一步**：**T31 第 2 部分**（`feature/T31-part2`），提示词位于 `docs/AI开发提示词.md`「T31 HTTP/1.x」→「续接提示词（第 2 个会话）」。

### 2026-11-28｜T30 第 1 部分交接

- **任务/分片**：T30 第 1 部分（`feature/T30-part1`，基于 `origin/main` `e722f36`）。
- **完成内容**：新增 `dp/app` 的 nDPI 6.0 动态封装；每会话最多提交前八个载荷包，分类完成或退出时释放状态，结果写入 flow 和当前包；预分配有界内存并对容量不足降级计数。加入 cmocka、RTC/pipeline3 PCAP 回归、libFuzzer 和微基准，数据见 [T30 测试与调优报告](reports/T30-part1-ndpi.md)。
- **未完成事项**：自研域名/SNI/IP 前缀特征库、RCU 热更新及自定义应用留给第 2 部分；生产主链及最终话单接线待接口评审。
- **验证**：x86 `tools/ci_local.sh` 26 通过、5 跳过、0 失败；aarch64 交叉编译及 qemu-user 下 T30 单测、RTC/pipeline3 PCAP 验证通过；鲲鹏 920 原生（70 设备，提交 `579c827`）`tools/ci_local.sh` 25 通过、4 跳过、0 失败，应用识别微基准 3558.36 ns/包、已识别快速路径 5.02 ns/包。该结果同时补齐 T28 鲲鹏原生门禁。
- **鲲鹏门禁修复**：T28 话单文件 sink 先在局部缓冲区格式化路径，检查长度后再复制到 sink，避免 openEuler GCC 12.3.1 的 `-Wrestrict` 编译失败；文件命名和边界不变。
- **接口变更申请**：[T30 应用识别阶段接入](interface-change/T30-应用识别阶段接入.md)，需要在最终话单读取和会话回收前收尾识别；未修改冻结的 `dp/include/`、`schema/`。
- **下一步**：本分片合入后继续 **T30 第 2 部分**（`feature/T30-part2`）；提示词位于 `docs/AI开发提示词.md`「T30 应用识别」→「续接提示词（第 2 个会话）」。

### 2026-11-28｜T28 第 2 部分交接

- **任务/分片**：T28 第 2 部分（`feature/T28-part2`，PR #24，基于 `origin/main` `d9b6d18` 并合入含 T27 第 2 部分 `#23` 的最新 `main`）。
- **完成内容**：
  - `dp/xdr` 话单文件 sink（`file_sink.h`/`file_sink.c`）：支持 JSON Lines 与带 `#schema_version` 表头的 CSV（支持模板字段重排/重命名与 RFC 4180 转义），按时间（默认 60 秒）与大小（默认 64 MiB）切分；临时文件写入 + `fdatasync` + 原子改名；生成同名 `.ok` 清单（记录数、首末 `out_seq`、格式/schema 版本、压缩类型、文件大小与 SHA-256）；独立压缩线程（有界环形队列，支持 gzip 与可选 libzstd）；目录容量上限满时按 mtime 淘汰最旧已完成文件（先删 `.ok` 再删数据文件）。新增 `test-xdr-file-sink`、`bench-xdr-file`（已接入 `tools/ci_local.sh`），并扩展 `xdr-pcap` 与 `compare_pcap.py` 验证 `.ok` 与文件内容 SHA-256。
  - `ctl/xdrup` 上传进程 `probe-xdr-up`（Go 1.22）：仅处理带 `.ok` 清单的完整文件并校验大小与 SHA-256；支持 SFTP（密码/私钥、`known_hosts` 主机校验、远端临时名、偏移续传、`PosixRename`/安全备份改名）与 FTP（`PASV` 同源对端 IP、`TYPE I`、`SIZE`/`REST` 续传、`RNFR`/`RNTO` 改名）；I/O 超时与上下文取消；指数退避重试；Redis RESP2（可选 TLS、回复限长、`HSET`/`HDEL`）状态写入；支持成功后删除/保留/TTL 本地保留策略（重启持久化标记校验 SHA-256）。覆盖单元测试、进程内 SFTP 故障注入测试及 Docker `atmoz/sftp:alpine` 断连恢复续传测试。
  - 更新 `dp/xdr/README.md`、`ctl/xdrup/README.md` 与 `DEPENDENCIES.yaml`（记录 `libzstd`、`golang.org/x/crypto`、`github.com/pkg/sftp`）。
- **未完成事项**：鲲鹏 920 原生 `tools/ci_local.sh` 与 ARM64 话单文件写入微基准因本次未连接鲲鹏机器暂未执行（用户指示直接合入），待连接鲲鹏后补跑验证；主链装配与上游/管理汇总接线延续第 1 部分接口变更申请。
- **验证**：x86 `tools/ci_local.sh` 为 25 通过、5 跳过、0 失败（退出码 0，日志 `ci-local-20261128-043929.log`），单输出线程话单文件写入微基准 `bench-xdr-file` 为 1,017,101 条/秒（983.19 ns/条，阈值 ≥ 100,000 条/秒），`ctl/xdrup` 含 Docker SFTP 断连恢复测试全部通过。鲲鹏原生门禁：未执行（待补测）。
- **接口变更申请**：无新增；延续 [T28-话单输出衔接](interface-change/T28-话单输出衔接.md)，未修改冻结的 `dp/include/`、`schema/`。
- **下一步**：T28 与阶段 2 全部完成。按主序列继续 **T30 第 1 部分**（`feature/T30-part1`，应用识别），提示词位于 `docs/AI开发提示词.md`「T30 应用识别」→「提示词（第 1 个会话）」。

### 2026-11-28｜T27 第 2 部分交接

- **任务/分片**：T27 第 2 部分（`feature/T27-part2`，基于 `origin/main` `0327401`，第 1 部分已由 #21 合入；合入前已合并含 T28 第 1 部分（#22）的 main）。
- **完成内容**：每 Worker 对源/目的 IP、源/目的端口、会话、域名维护 256 项 Space-Saving TopN（最小堆加开放寻址，无热路径分配），管理线程按键合并并带误差界，分钟 JSONL 升为版本 2 输出 `topn`（含应用 TopN）。新增可配置摘要窗口（整除 60 秒）：按源 IP 的目的 IP/端口 HyperLogLog（p=8）与失败连接计数，按目的 IP 的包/字节/SYN Count-Min Sketch（4×1024），跨 Worker 合并后输出 `traffic_sketch` 版本 1 JSONL（含寄存器、全部行和哈希种子），供 probe-ana 消费或再合并。
- **未完成事项**：DNS/HTTP/TLS 域名生产者、统计/摘要到 Kafka 和 probe-ana 的传输、摘要容量与窗口配置项、生产主链装配；行为检测逻辑属 probe-ana（T51）。
- **验证**：两平台 `tools/ci_local.sh` 汇总见本 PR 描述；本模块 cmocka 扩到 11 项，RTC/三级 pipeline PCAP 对独立离线脚本逐字段对照 TopN、HLL 寄存器与 CMS 行，另有 ASan/UBSan、libFuzzer 和微基准。
- **接口变更申请**：在 [T27-流量统计接入](interface-change/T27-流量统计接入.md) 追加第 2 部分（域名生产者、摘要记录的传输与落表、配置项）；未修改 `dp/include/` 或 `schema/`。
- **下一步**：T27 完成。串行序号更早的 **T28 第 2 部分**（`feature/T28-part2`）待做，提示词见 `docs/AI开发提示词.md`「T28 dp/xdr 话单框架」→「续接提示词（第 2 个会话）」；T27 的直接后继为 **T30 第 1 部分**（`feature/T30-part1`），提示词见同文件「T30 应用识别」→「提示词（第 1 个会话）」。
### 2026-11-28｜T28 第 1 部分交接

- **任务/分片**：T28 第 1 部分（`feature/T28-part1`，基于 `origin/main` `43392d7`）。
- **完成内容**：输出线程话单标识、通道序号、会话累计/增量口径、RCU 补充表、类型/条件过滤、采样、字段裁剪与掩码、质量和完整性计数。T22 回放接入 T25 输出插件并比较 JSONL、会话结束数及连续的 out_seq。
- **未完成事项**：第 2 部分的话单文件切分/清单/压缩与 SFTP/FTP 上传；内建全部目的地、上游数据源及管理质量汇总装配见接口变更申请。
- **验证**（`a0d7a92`）：x86 `tools/ci_local.sh` 为 24 通过、5 跳过、0 失败（退出码 0，日志 `ci-local-20261128-024144.log`）；鲲鹏 920 原生为 23 通过、4 跳过、0 失败（退出码 0，日志 `ci-local-20261128-112001.log`，RTC 调度开销最大 2.52%）。两端均通过话单完整性/out_seq 回归。单输出线程 `bench-xdr`：x86 为 253,782 条/秒（3940.39 ns/条），鲲鹏为 116,517 条/秒（8582.45 ns/条），均不含文件写入。鲲鹏跳过 ClickHouse DDL（无 `clickhouse-local`）、aarch64 Meson configure（原生构建覆盖）、T71 热路径性能基准和 Suricata 夜间对照。
- **接口变更申请**：[T28-话单输出衔接](interface-change/T28-话单输出衔接.md)；未修改冻结的 `dp/include/`、`schema/`。
- **下一步**：本 PR 合入 main 后启动 **T28 第 2 部分**（`feature/T28-part2`），提示词见 `docs/AI开发提示词.md`「T28 dp/xdr 话单框架」→「续接提示词（第 2 个会话）」。

### 2026-11-28｜T27 第 1 部分交接

- **任务/分片**：T27 第 1 部分（`feature/T27-part1`，基于 `origin/main` `43392d7`）。T11、T20 已合入，T26 第 2 部分由 #20 合入；T28 未开始，按并行开发指令推进。
- **完成内容**：新增 `dp/stats`，覆盖物理端口、L2/L3/L4、应用、包长和 TCP 标志直方图，TCP、HTTP 和 DNS 性能指标，本地计数与管理线程分钟归并、版本化 JSONL，以及秒级端口计数差值适配。
- **未完成事项**：生产主链、解析器和存储输出接线待接口评审；第 2 部分的 Space-Saving TopN、HLL 与 Count-Min Sketch。
- **验证**：两平台 `tools/ci_local.sh` 汇总见本 PR 描述；本模块另有 cmocka、RTC/三级 pipeline PCAP 离线逐字段对照、ASan/UBSan、libFuzzer 与微基准。
- **接口变更申请**：[T27-流量统计接入](interface-change/T27-流量统计接入.md)；未修改 `dp/include/` 或 `schema/`。
- **下一步**：本 PR 合并后启动 **T27 第 2 部分**（`feature/T27-part2`）；提示词在 `docs/AI开发提示词.md`「T27 dp/stats 流量统计」→「续接提示词（第 2 个会话）」。

### 2026-11-27｜T26 第 2 部分交接

- **任务/分片**：T26 第 2 部分（`feature/T26-part2`，从 `origin/main` `1e65d27` 分出，第 1 部分已由 #18 合入）。
- **完成内容**：归档进程读取已关闭分片的 v1 `.idx`，校验身份、记录和偏移，批量 RowBinary 入 ClickHouse `pcap_index`。热区按字节水位覆盖旧分片，按存储原因和最小分片年龄迁移到 NFS/iSCSI 挂载目录，温区独立按容量覆盖。支持在挂载或数据库恢复后重试；稳定 `pcap_ref` 在热温迁移后仍可按偏移读取。
- **未完成事项**：告警记录 `pcap_ref` 回填、检测触发标志与主链装配待下游接入；实机 NFS/iSCSI 与生产数据规模的一小时查询性能待部署验证。
- **验证**：双平台 `tools/ci_local.sh` 汇总见本 PR 描述。
- **接口变更申请**：补充 [T26-PCAP 策略标志](interface-change/T26-PCAP策略标志.md) 中告警与稳定 PCAP 引用的延迟关联，沿用已定义的 schema 字段。
- **下一步**：T25 第 2 部分已由 #16 合入，主序列继续 **T28 第 1 部分**（`feature/T28-part1`），提示词位于 `docs/AI开发提示词.md`「T28 dp/xdr 话单框架」→「提示词（第 1 个会话）」。T26 的直接后继为 T27，提示词位于同文件「T27 dp/stats 流量统计」。

### 2026-11-27｜T25 第 2 部分交接

- **任务/分片**：T25 第 2 部分（`feature/T25-part2`，基于 `origin/main` `101ce13`）。
- **完成内容**：通过 HTTP 向 T12 各话单表批量写入 RowBinary；Kafka 按交付回调、ClickHouse 按最终 HTTP 响应确认。两者共享可配置磁盘溢出队列，失败数据重启续传，容量不足先淘汰会话、再淘汰元数据，保护已缓存告警并按事件类型计数。新增 IPv4/IPv6 IPFIX/UDP 导出、T28 可注册的目的地插件接口与 cmocka、HTTP 模拟服务、Docker 集成测试。
- **未完成事项**：已升级 ClickHouse 慢插入问题：等待 HTTP 响应时可阻塞唯一输出线程至多 1 秒，Worker 环满时会丢事件；建议后续实现非阻塞 HTTP 状态机，保留最终响应确认和磁盘续传语义。通用 HTTP(S) 推送及 CEF/LEEF/Protobuf 输出未实装。统计指标/设备状态生产者和格式仍受 T11/T12 合同限制。T28 实现全局话单标识、话单文件 sink 及 SFTP/FTP 上传。
- **验证**（`203e456`）：x86 `tools/ci_local.sh` 为 22 通过、6 跳过、0 失败；单输出线程 1,526,235 条/秒（655.21 ns/条，SPSC → JSON → 本地文件）。鲲鹏 920 原生（aarch64、openEuler）为 21 通过、5 跳过、0 失败（退出码 0，日志 `ci-local-20261127-164509.log`），RTC 调度开销最大 2.61%；同一输出微基准 890,459 条/秒（1123.02 ns/条）。鲲鹏跳过 ClickHouse DDL 执行（无 `clickhouse-local`）、aarch64 Meson configure（原生构建覆盖）、话单完整性/out_seq（T28）、热路径性能基准（T71）和 Suricata 夜间对照。Kafka/ClickHouse Docker 断连恢复仅在 x86 验证（原生与 ASan/UBSan）；鲲鹏无 Docker，ClickHouse 使用本地 HTTP 模拟服务测试。
- **接口变更申请**：无新增；延续 `docs/interface-change/T25-统计与状态事件.md`。插件接口位于 `dp/output/output.h`，未修改冻结的 `dp/include/` 与 `schema/`。
- **下一步**：T25 第 2 部分合入后启动 T28 第 1 部分（`feature/T28-part1`）；提示词位置：`docs/AI开发提示词.md`「T28 dp/xdr 话单框架」的「提示词（第 1 个会话）」。

### 2026-11-27｜T26 第 1 部分交接

- **任务/分片**：T26 第 1 部分（`feature/T26-part1`，基于 `origin/main` `101ce13`，按并行开发指令推进）。
- **完成内容**：新增 `dp/pcap` 与 `dp_pcap_stage`：每会话预触发缓存（最近 N 个报文的 mbuf 引用，逐段引用计数、全局持有预算、空闲有界回收）；存储策略（告警触发含触发前缓存回放、IOC、指定 IP/端口会话与 PIN、过滤 `detect_store`、会话前 N 包，`snaplen` 截断、触发后包数与单会话字节上限、SUPPRESS）；不可变策略快照 acquire/release 发布与文本解析；独立写盘线程经每 Worker SPSC 环接收请求，写 PCAPNG 分片（纳秒时间戳、4 KiB 对齐 `O_DIRECT`、`posix_fallocate` 预分配、默认 256 MiB 轮转、`.part` 改名）与每片 80 B/包定长 `.idx` 索引；环满/写错误丢弃并计数，Worker 不阻塞。覆盖 cmocka、合成 PCAP 回归（RTC 逐字段 + pipeline 一致）、libpcap 读回、libFuzzer 与微基准，已接入 `tools/ci_local.sh`。
- **未完成事项**：第 2 部分的索引写入 ClickHouse、本地热区环形覆盖、按策略迁移到 NFS/iSCSI 目录及 `pcap_ref` 回填；检测阶段（T40/T41）尚需按申请在触发包上置 `PKT_META_F_PCAP_CANDIDATE`；阶段尚未装配进 `probe-dp` 主链。
- **验证**：见 PR 描述中 x86 与鲲鹏 `tools/ci_local.sh` 汇总。x86 微基准：缓存路径 40.0 ns/包、触发入环 33.7 ns/包、写盘线程 12.72 Gbps（1500 B）。
- **接口变更申请**：`docs/interface-change/T26-PCAP策略标志.md`：申请正式定义 `dp_flow.cl3.pcap_policy_flags` 位（ALERT/IOC/PIN/SUPPRESS）并明确 `PKT_META_F_PCAP_CANDIDATE` 为逐包触发语义；模块内 `dp_pcap.h` 过渡，未修改 `dp/include/` 与 `schema/`。
- **下一步**：T26 第 2 部分（`feature/T26-part2`）：读取 `.idx` 写入 ClickHouse、热区水位环形覆盖、迁移到网络存储；提示词位置：`docs/AI开发提示词.md` T26「续接提示词（第 2 个会话）」。

### 2026-11-27｜T22 第 2 部分交接

- **任务/分片**：T22 第 2 部分（feature/T22-part2，基于 origin/main ed76851；第 1 部分 #10 已合入）。
- **完成内容**：新增 TCP 状态机（SYN/SYN-ACK/ACK/FIN/RST、仅 SYN、半开、中途接入、SYN-ACK 首包方向纠正，握手和关闭阶段单独超时）。新增 RTT 双向测量、重传、乱序、零窗口、载荷和首包时延统计，计数饱和。建表时用每 Worker 的 session_id 生成器生成 ID，秒数单调，序号耗尽时借用下一秒。`flow_release()` 是唯一释放出口：关闭 CAS 提交成功后输出一条最终话单；出口未就绪时推迟老化和淘汰，停机冲刷计入丢弃。长连接按 `interim_interval`（默认 300 s）输出中间话单，支持累计或增量口径。满表时半开会话优先淘汰。`flow_record_encode()` 按 schema 字段 ID 编为 `DP_EVENT_SESSION` TLV 事件。新增 `test-flow-session`（8 项）、最终话单 PCAP 逐字段回归、fuzz 不变量（最终话单数 = 结束会话数）。
- **未完成事项**：话单出口（预分配 buffer 池和事件环）由 T25/T28 实现，主程序装配仍待接口申请；`record_id`、`community_id`、`l7_proto` 字符串和设备字段由输出侧补齐；暂不解析 TCP 时间戳/SACK。
- **接口变更申请**：补充 [T22-会话阶段接入](interface-change/T22-会话阶段接入.md) 第 3、4 项，内容为话单出口、实例号/lcore/启动 TSC 配置，以及 `dp_flow.cl1` TCP 统计字段由哪个阶段填写。本分片未修改 `dp/include/` 和 `schema/`。
- **下一步**：T22 完成。主序列下一未完成分片为 T25 第 2 部分（`feature/T25-part2`），提示词位置：`docs/AI开发提示词.md` → “T25 dp/output 输出” → “续接提示词（第 2 个会话）”。

### 2026-11-27｜T23 第 2 部分交接

- **任务/分片**：T23 第 2 部分（`feature/T23-part2`，PR #17，基于 `origin/main` `ed76851`）。
- **完成内容**：
  - 缺口处理（DP-TCP-03）：新增 Worker 活跃缺口链表、`gap_timeout_tsc` 超时跳过与 `gap_window_bytes` 乱序窗口跳过，累计 `gap_count` / `gap_bytes` / `gap_timeouts` / `gap_window_skips`；在交付后续连续数据前调用 `output.gap` 回调通知解析器重同步（无回调时方向降级为逐包并累计 `gap_no_cb_degrades`）。
  - 内存预算与降级（DP-TCP-02）：新增单会话字节上限 `flow_max_bytes`（默认 `DP_MEMPOOL_MAX_FLOW_BYTES` = 1 MiB）与跨 Worker 无锁 C11 原子全局预算 `struct tcp_reasm_budget` / `global_max_bytes`（默认 `DP_MEMPOOL_MAX_REASSEMBLY_BYTES` = 16 GiB）；超限时清空双方向缓存、归还预算、释放状态并切换逐包哨兵句柄，累计 `flow_mem_limit` / `global_mem_limit` / `degraded_flows` / `degraded_packets`。
  - 检测深度控制（DP-TCP-04）：新增 `inspect_depth_bytes`（双向流式交付合并计费），达限时截断交付、清空缓存归还预算并释放重组状态，后续报文直接返回 `TCP_REASM_DEPTH_DONE` 并累计 `depth_limit_flows` / `depth_skipped_packets`。
  - 阶段接入与测试：`dp_tcp_reasm_stage` 接入 `pkt_meta.timestamp_tsc` 与 `.timer` 回调（`tcp_reasm_push_ts` / `tcp_reasm_timer`）；新增 Part 2 cmocka 单测（共 15 项）、`tests/pcap/reasm/part2.pcap` 回归及 RTC/pipeline3 一致性验证，扩展 `fuzz_tcp_reasm.c` 覆盖缺口/预算/深度多配置组合，更新 `dp/flow/README.md`。
- **未完成事项**：正式上下游装配（T22 流表、T25+ 协议解析器 `gap` 公共接口、检测引擎与统一告警/统计输出）将在后续对应任务及主程序装配阶段完成；T23 模块本身两个分片已全部完成。
- **验证**：
  - x86_64 `tools/ci_local.sh`：21 通过、6 跳过、0 失败；微基准按序 24.67 ns/包、乱序 31.07 ns/包。
  - 鲲鹏 920（aarch64）原生 `tools/ci_local.sh`：20 通过、5 跳过、0 失败（含原生 cmocka、ASan/UBSan、libFuzzer 1000 次与 Vectorscan 5.4.11）；微基准按序 50.71 ns/包、乱序 82.15 ns/包，RTC 调度开销 2.94%（< 3%），pipeline 每跳 12.81 ns（< 20 ns）。
- **接口变更申请**：沿用并跟踪 `docs/interface-change/T23-重组缺口回调.md`（申请在 `dp/include/proto_parser.h` 增加 `gap` 通知回调）；未修改 `dp/include/` 与 `schema/`。
- **下一步**：T23 已完成，主序列下一未完成分片为 **T25 第 2 部分（`feature/T25-part2`）**（以及并行中的 T22 第 2 部分）；提示词位置：`docs/AI开发提示词.md` → `## T25 dp/output 输出`「续接提示词（第 2 个会话）」。

### 2026-11-27｜T25 第 1 部分交接

- **任务/分片**：T25 第 1 部分（`feature/T25-part1`，基于 `origin/main` `cbc3131`）。
- **完成内容**：新增 `dp/output`：每 Worker 预分配 SPSC 事件环与回收环；输出线程轮转消费并使用 T12 生成描述符进行 yyjson 序列化；按事件类型路由到 JSON Lines、RFC 5424/3164 Syslog（UDP/TCP/TLS）和 Kafka（lz4/zstd、按会话键分区、支持 SASL/TLS 配置）。覆盖 cmocka、固定 PCAP 双调度逐字段回归、TLS 校验证书身份、Docker Kafka 消费回验、libFuzzer 和输出吞吐微基准。
- **未完成事项**：ClickHouse RowBinary、磁盘溢出与断点续传、优先级丢弃与计数、IPFIX 和公开目的地插件接口属于第 2 部分；生产者及 T28 全局话单标识未接入。鲲鹏最终原生门禁待确认，不以 qemu-user 代替。
- **验证**：x86 `tools/ci_local.sh` 通过 21 项、跳过 6 项、失败 0 项，输出微基准 1,835,380 条/秒；新增 C 实现行覆盖率 87.26%。aarch64 全项目交叉编译通过，qemu-user 5 个 cmocka 用例通过、21 条 RTC/pipeline3 PCAP 输出一致，模拟微基准 248,359 条/秒。
- **接口变更申请**：`docs/interface-change/T25-统计与状态事件.md`（统计指标、设备状态的 T11/T12 合同）；未修改冻结的 `dp/include/` 或 `schema/`。
- **下一步**：T25 第 2 部分（`feature/T25-part2`）；提示词位置：`docs/AI开发提示词.md` T25「续接提示词（第 2 个会话）」。
### 2026-11-27｜T23 第 1 部分交接

- **任务/分片**：T23 第 1 部分（feature/T23-part1，基于 origin/main cbc3131）。
- **完成内容**：新增 dp/flow 双向 TCP 重组及 dp_stage 接入：有序段链表、mbuf 引用零拷贝、乱序与重传、五种重叠策略及不一致回调、固定容量保护与逐包降级。新增 cmocka、合成 PCAP 五策略逐字段回归、RTC/pipeline3 一致性、ASan/UBSan、libFuzzer 和微基准。开发时 T22 尚未合入，流表桩仅用于回归工具。
- **未完成事项**：第 2 部分的缺口超时跳过与解析器通知、单会话与全局字节预算、超限降级计数和检测深度控制；正式流表、解析器、检测及告警链路尚未装配。
- **验证**：x86 `tools/ci_local.sh` 通过 21 项、跳过 6 项、失败 0 项；重组 libFuzzer 运行 601 s、执行 16,816,643 次，无崩溃或 sanitizer 报告。aarch64 完整项目交叉编译通过；qemu-user 下 `tcp-reasm-unit` 与 `tcp-reasm-schedules` 均通过（2 通过、0 失败）。x86 微基准：按序 20.01 ns/包、乱序 25.87 ns/包；鲲鹏原生：待补。
- **接口变更申请**：docs/interface-change/T23-重组缺口回调.md：申请解析器缺口回调，以及可选的重组策略配置和统计 ID；未修改 dp/include/ 与 schema/。
- **下一步**：T23 第 2 部分（feature/T23-part2），实现缺口处理、单会话与全局内存上限、降级计数和检测深度控制；提示词位置：docs/AI开发提示词.md T23「续接提示词（第 2 个会话）」。

### 2026-11-27｜T24 交接（dp/filter 过滤与分流）

- **任务/分片**：T24（`feature/T24-dp-filter`，PR #13，基于 `origin/main`，按用户并行开发指令推进）。
- **完成内容**：
  - 新增 `dp/filter` 模块与 `dp_filter_stage`（支持 RTC 与 pipeline 双调度）：
    - `filter_acl.c`：IPv4/IPv6 双栈 `rte_acl`（五元组 CIDR/端口范围、VLAN 存在位与掩码、TCP 标志自动限定 TCP、端口掩码）+ 独立优先级排序 MAC 约束规则表，支持 64K+ 软件规则（上限 128K）。
    - `filter_bpf.c`：`pcap_open_dead` + `pcap_compile` → `rte_bpf_convert` → `rte_bpf_load` / `rte_bpf_exec_burst` 批量执行，冷路径有界校验与释放。
    - `filter_hw.c`：`rte_flow` 能力探测（`rte_flow_validate`）、硬件规则/大象流下沉（上限 4K）及不支持/失败时自动退回软件过滤；支持 ops 注入用于无物理网口 CI 单测。
    - `filter_elephant.c`：大象流默认 1 MB 阈值识别旁路为 `STATS_ONLY`、无锁 SPSC 候选环（256 槽、C11 acquire/release）、核间负载不均衡监测（默认 30% 阈值）。
    - `filter_mgr.c`：不可变规则集快照 + `_Atomic` acquire/release 原子热切换 + `dp_rcu_domain` 宽限期延迟回收。
    - `filter_parse.c`：有界文本规则解析器；`filter_stage.c`：热路径零 malloc/锁/syscall/日志，`STATS_ONLY` 支持跳过检测阶段，`DETECT_STORE` 置 `PKT_META_F_PCAP_CANDIDATE`。
  - 测试与门禁：cmocka 单测（含 64,000 条 ACL 构建/匹配/热更新 ≤ 5 s、多线程 RCU 并发热切换与 MAC/VLAN0/TCP flags 回归）、21 包 PCAP JSONL 逐字段回归、RTC vs pipeline3 一致性测试、libFuzzer `fuzz-filter`、64K ACL 热路径微基准；已接入 `tools/ci_local.sh`。
- **未完成事项**：`dp_filter_stage` 尚未装配至 `probe-dp` 主阶段链（待 T21 第 2 部分、T22 合入后统一集成）；鲲鹏 hns3 实卡 `rte_flow` 下沉待 T02/T71 接线后验证。
- **验证**：
  - x86 `tools/ci_local.sh`：20 通过、6 跳过、0 失败；64K ACL 微基准构建 972.96 ms、匹配 31.63 ns/包（31.61 Mpps）。
  - 鲲鹏 920 原生 `tools/ci_local.sh`：17 通过、5 跳过、2 失败（原生构建与 7/7 cmocka 单测、clang-format、clang-tidy、134 样本 PCAP、net_pcap 三模式、ASan/UBSan 7/7 + PCAP、libFuzzer 含 `fuzz-filter` 均通过；`bench-rtc`/`bench-pipeline` 因同机 T23/T25 并行 CI 争抢抖动，本分支未改动 `dp/core` 调度热路径，单独复测 `bench-pipeline` 已通过；64K ACL 微基准构建 1141.14 ms、匹配 27.87 ns/包 / 35.87 Mpps）。
- **接口变更申请**：`docs/interface-change/T24-过滤元数据.md`：申请正式分配 `pkt_meta->reserved[24..31]` 为过滤决策区及 `drop_reason` 的 `0x2400..0x24FF` 编码区间；当前通过 `dp/filter/filter.h` 模块内适配层过渡，未修改 `dp/include/` 与 `schema/`。
- **下一步**：T25（`dp/output` 输出与 XDR 写盘）；提示词位置：`docs/AI开发提示词.md` 的 T25 小节（分支 `feature/T25-dp-output`）。

### 2026-11-27｜T21 第 2 部分交接

- **任务/分片**：T21 第 2 部分（feature/T21-part2，基于 origin/main cbc3131）。
- **完成内容**：dp/decode 新增 GRE、ERSPAN I/II/III、VXLAN、GTP-U、IP-in-IP、IPv6-in-IPv4/IPv6、Geneve 解封装，最多 8 层（第 9 层计超限丢弃），五元组、载荷与对称哈希取最内层，逐层类型/偏移/ID 经 `dp_decode_packet_detail()` 提供。新增 Worker 独占四路组相联 IPv4/IPv6 分片重组表（容量、片数、超时可配，淘汰/超时/停机释放），外层分片重组后继续解封装；重叠一致、重叠冲突、末片长度矛盾生成逃逸事件（Worker 本地有界队列）。pipeline 模式直接按内层哈希分发；RTC 模式新增 workers×workers SPSC ring 重分发矩阵。新增 39 包隧道/分片/逃逸 PCAP 逐字段回归、`test-decode-reasm` 单测、`fuzz-decode-reasm` harness，并接入 `tools/ci_local.sh`。
- **未完成事项**：T20 主入口尚未装配解码阶段、重组表与重分发矩阵；逃逸事件尚未写入公共事件环；重组/重分发参数尚无 dp/conf 配置项（均属其他任务目录，见接口变更申请）。鲲鹏 hns3 线速未验证。
- **验证**：x86 `tools/ci_local.sh` 20 通过、6 跳过、0 失败；鲲鹏见 PR #12 描述（pipeline 级间微基准受同机并行 CI 干扰）。
- **接口变更申请**：docs/interface-change/T21-隧道重组事件.md：申请公开隧道类型枚举、新增分片逃逸事件类型、增加重组/重分发配置项并由主入口装配；本分片未修改 dp/include/、schema/ 与 dp/core。
- **下一步**：T22 第 1 部分已由 #10 合入，继续 T22 第 2 部分（`feature/T22-part2`），提示词见 `docs/AI开发提示词.md` 的 T22 小节第 2 会话。

### 2026-11-27｜T22 第 1 部分交接

- **任务/分片**：T22 第 1 部分（`feature/T22-part1`，基于 `origin/main` `b796f6b`）。按用户更新后的安排并行开发；开工时 T20 第 4 部分已在 main、T21 第 1 部分尚未合入。
- **完成内容**：每 Worker NUMA 预分配流表，`rte_hash` 批查与预取、IPv4/IPv6 双向键与方向、分层时间轮、满表 LRU 淘汰、单源令牌桶，以及经 `flow_release()` 汇聚的关闭和 QSBR 回收。加入 cmocka 1000 万会话容量用例、PCAP 元数据回归、fuzzer 和微基准。
- **未完成事项**：TCP 状态机及半开优先、RTT/重传/乱序、session_id、中间/最终话单归第 2 部分；当前主程序未装配会话阶段，待对接 T20/T21。
- **验证**（基于 `93cee2d`）：x86 `tools/ci_local.sh` 为 20 通过、6 跳过、0 失败，含 ASan/UBSan 与 1000 万会话用例；鲲鹏 920 原生 `tools/ci_local.sh` 为 19 通过、5 跳过、0 失败。鲲鹏跳过项：未安装 `clickhouse-local`（ClickHouse DDL）、aarch64 Meson configure（由原生构建覆盖）、话单完整性/out_seq（待 T28）、热路径性能基准（待 T71）、Suricata 夜间对照。另用鲲鹏 920 配置交叉编译 DPDK 24.11.3，QEMU aarch64 上 7 项 cmocka 用例全部通过（含 1000 万会话）。
- **接口变更申请**：[`T22-会话阶段接入.md`](interface-change/T22-会话阶段接入.md)，阶段上下文/定时器/停止顺序及可选 VLAN/VNI 键；未修改冻结的 `dp/include/` 和 `schema/`。
- **下一步**：T22 第 2 部分（`feature/T22-part2`），提示词见 `docs/AI开发提示词.md` 的 T22 小节第 2 会话。
### 2026-11-26｜T21 第 1 部分交接

- **任务/分片**：T21 第 1 部分（feature/T21-part1，基于 origin/main b796f6b）。
- **完成内容**：新增 dp/decode 有界零拷贝解析阶段：Ethernet II、802.3 LLC/SNAP、VLAN/QinQ、MPLS、PPPoE、IPv4、IPv6 扩展头、TCP/UDP/ICMP/SCTP；设置偏移、载荷、五元组、分片和 RX 校验和标志。新增 Worker 独占的固定容量 CRC32C+64 位指纹去重窗口和分类丢弃计数。新增 cmocka 单测、合成 PCAP 逐字段回归、ASan/UBSan、libFuzzer harness 和解码微基准；新增 RTC 与 pipeline3 跨级结果一致性回归。
- **未完成事项**：第 2 部分的 GRE/ERSPAN/VXLAN/GTP-U/IPinIP/Geneve 解封装（最多 8 层）、分片重组与重叠逃逸事件、内层五元组重分发；解码阶段尚未替换 T20 主入口的计数/哈希占位阶段，待第 2 部分统一装配。
- **验证**：x86 `tools/ci_local.sh` 通过 20 项、跳过 6 项、失败 0 项；原生及 ASan/UBSan 的 21 包 PCAP 逐字段一致。解码器 libFuzzer 运行 3,601 秒、执行 1,281,610,956 次，无崩溃或 sanitizer 报告。aarch64 完整项目交叉编译通过，qemu-user 解码单测及 RTC/pipeline3 一致性测试均通过；鲲鹏原生门禁待同步后验证。x86 固定 PCAP 微基准：关闭去重 20.99 ns/包，10 ms 去重 40.45 ns/包。
- **接口变更申请**：docs/interface-change/T21-解码元数据.md：申请为冻结 pkt_meta 保留区正式分配 VLAN 列表及统一 drop_reason 编码；本分片使用模块内适配结构，未修改 dp/include/ 与 schema/。
- **下一步**：T21 第 2 部分（feature/T21-part2），继续隧道解封装、IP 分片重组/重叠检测逃逸事件与内层五元组重分发；提示词位置：docs/AI开发提示词.md T21「续接提示词（第 2 个会话）」。

### 2026-11-25｜T20 第 4 部分交接

- **任务/分片**：T20 第 4 部分（`feature/T20-part4`，基于 `origin/main` `b775f07`）。
- **完成内容**：管理线程采样 RX 描述符积压、`imissed` 增量与 pipeline ring 水位，压力下逐级升至 L4，连续无压力 30 秒后逐级恢复；管理协议 v2、共享内存 v2 和退出摘要公开等级、压力来源与状态切换次数。新增 `probe-cli status`、`stats [--per-core]` 与 `config load <文件>`；cmocka 与 net_pcap 覆盖状态机、管理统计、CLI 和配置回滚。
- **Review 修复**：校验 ring 尾指针读数，未知样本暂停恢复计时，并将 RX 队列采样移至 burst 前。
- **未完成事项**：降级策略尚待对应业务阶段接入（PCAP 存储、检测深度、流量旁路与会话采样）；hns3 实卡过载、CLI 在线抓包及会话查询不在本分片。
- **验证**（两架构均基于提交 `ba1f7d3`）：x86 `tools/ci_local.sh`：20 通过、6 跳过、0 失败；鲲鹏原生 `tools/ci_local.sh`：19 通过、5 跳过、0 失败。完整汇总见 PR 描述。
- **接口变更申请**：无；未改动冻结的 `dp/include/` 与 `schema/`。管理协议与统计快照布局版本已递增。
- **下一步**：T21 第 1 部分（`dp/decode`）；提示词位置：`docs/AI开发提示词.md` 的 T21 小节（分支 `feature/T21-part1`）。

### 2026-11-25｜T20 第 3 部分交接

- **任务/分片**：T20 第 3 部分（分支 `feature/T20-part3`，基于 `origin/main` `f1c9a8d`）：RCU 配置热切换、管理线程（Unix Socket 控制协议、统计汇总、心跳）。
- **PR**：[#7](https://github.com/dayao307/probe/pull/7)（目标 `main`，待评审）。x86 VM 与鲲鹏 920 原生 `tools/ci_local.sh` 均 0 FAIL（汇总见 PR 描述）。
- **完成内容**：
  - `dp/core/dp_cfgsw.{h,c}`：4 个固定配置槽 + `struct dp_config_store` 原子发布；候选解析（只接受 `runtime.*` 键）→ `dp_config_valid()` → 发布；旧槽经 `rte_rcu_qsbr` 宽限期后回收，`cfg_wait_ms` 内未完成返回 `ok_pending` 并由管理 tick 回收，槽满返回 `busy`；任何失败保持旧版本。Worker 读者 `dp_cfgsw_reader`：每轮心跳 +1、静默点、acquire 读配置、记录已生效版本；RTC 用独立 QSBR，pipeline 复用 `dp_pipeline` 的 QSBR。
  - `dp/core/dp_mgmt_proto.{h,c}`：协议版本 1，有界文本行请求（≤ 256 B）+ `config load <N>` 定长载荷（≤ 64 KiB）+ 一行 JSON 响应（≤ 32 KiB）；命令 `ping`/`version`/`status`/`stats`/`config show`/`config load`/`stop`。
  - `dp/core/dp_mgmt.{h,c}`：主 lcore 管理循环每 10 ms tick：非阻塞 Unix Socket 服务（0600、≤ 8 客户端、活实例冲突检测、残留套接字替换）、配置槽回收、按 `run.stats_interval_ms` 汇总每核 `dp_stats`/心跳/配置版本与端口计数，写入 mmap 文件 seqlock 快照（`run.stats_shm`）；管理心跳与 Worker 卡死检测（2 s）；`stop` 命令优雅退出，退出时清理套接字与快照文件。
  - `dp_conf` 新增 `run.ctl_socket`、`run.stats_shm`、`run.stats_interval_ms`、`run.cfg_wait_ms`、`runtime.*`；`probe-dp` 汇总 JSON 新增 `config_version`、`config_switches`、`config_failures`、`core_config_version_min/max`、`mgmt`。
  - 测试：cmocka `test_dp_cfgsw`（含 3 读者 lcore × 2000 次切换并发一致性）、`test_dp_mgmt`（协议边界、seqlock 双线程、真实套接字端到端）；libFuzzer `fuzz-mgmt` 与种子 `tests/fuzz/corpus-mgmt/`（`fuzz-conf` 同步链接 `dp_cfgsw.c`）；`tests/netpcap/run.py` 新增 rtc / pipeline2 运行中热切换与 `stop` 回归；均接入 `tools/ci_local.sh`。
- **未完成和已知问题**：协议采用文本 + JSON 而非实现方案草图中的 protobuf（理由见 `dp/core/README.md` 设计决策）；热切换参数尚无业务阶段读取（T21/T22 接入）；`stalled` 只上报不处置；套接字只靠 0600 权限，未校验对端 uid；规则/特征库热更新不在本任务。
- **接口变更申请**：无；`dp/include` 与 `schema/` 未改动，复用既有 `struct dp_config`/`dp_config_store`，新增接口均在 `dp/core` 内部。
- **下一会话注意事项**：Worker 每轮轮询（非逐包）调用 `dp_cfgsw_reader_round()`，`dp_stage_run_rtc_trusted`/`dp_rtc_process_burst` 快速路径未改动；管理协议上限与命令以 `dp/core/dp_mgmt_proto.h` 为准，第 4 部分 CLI 与过载等级字段若改协议须递增 `DP_MGMT_PROTO_VERSION`；`dp_mgmt_snapshot` 布局变化须递增 `DP_MGMT_SNAP_LAYOUT`；鲲鹏上运行门禁仍需 `PATH=/usr/local/go/bin:/root/go/bin:$PATH`。
- **下一步**：T20 第 4 部分（过载检测与分级降级状态机、`probe-cli`）；提示词位置：`docs/AI开发提示词.md` 的 T20 小节（第 4 部分，分支 `feature/T20-part4`）。

### 2026-11-25｜T20 第 2 部分交接

- **任务/分片**：T20 第 2 部分（分支 `feature/T20-part2`，基于 `origin/main` `381b2cc`）：pipeline 调度两级（RX 软件对称哈希分发 → Worker）、三级（RX → 会话核 → 检测核池）；级间 `rte_ring`、水位与反压、在途报文计数与 QSBR 延迟回收；三模式输出一致性测试与调度开销微基准。
- **PR**：[#6](https://github.com/dayao307/probe/pull/6)（目标 `main`，待评审）。x86 VM 与鲲鹏 920 原生 `tools/ci_local.sh` 均 0 FAIL（汇总见 PR 描述）。
- **完成内容**：
  - `dp/core/dp_pipeline.{h,c}`：相邻级“生产核 × 消费核”SPSC `rte_ring` 矩阵（EXACT_SZ）；级 1 乘法映射、级 2 CRC32C 混洗后映射，批内按目标分组保序；高水位事件（滞回）与 `dp_pipeline_pressure()`；ring 满 `drop`/`wait`（限时自旋）策略并计 `DP_STAT_RING_FULL`；在途计数“下一跳先加、本跳后减”；全部核注册 `rte_rcu_qsbr`，每轮报告静默点；上游 finished 后下游排空再退出；`dp_pipeline_free` 清空残留。
  - `dp/core/dp_symhash.{h,c}`：软件对称哈希（VLAN ≤ 2 层、IPv4 分片只取地址、IPv6、非 IP 退化 MAC 哈希）。
  - `dp/core/dp_reclaim.{h,c}`：固定容量 QSBR 回收 FIFO、`dp_flow_retire`（先保证队列空位 → CAS 0→CLOSED → 取令牌入队）。
  - `dp_conf`：新增 `dataplane.ring_full_policy`（`auto`/`drop`/`wait`，auto = net_pcap 等待、PCI 丢弃）与 `dataplane.ring_wait_us`；`probe-dp` 支持三种模式，启动时核算 mbuf 是否足以填满全部 ring，汇总 JSON 增加 `pipeline` 对象；计数阶段 `user_data` 改为指向 `dp_count_state`（RTC 与 pipeline 末级共用）。
  - 按用户要求：本分片新增/修改的 API、结构体注释为中英双语，代码中的打印与错误提示为英文（含 `probe-dp` 全部提示，netpcap 回归匹配串同步）。
  - 测试：cmocka `test_dp_symhash`、`test_dp_reclaim`、`test_dp_pipeline`（含 4 lcore QSBR 多核压力，去掉宽限期的变异版本会被检出）；`tests/netpcap/run.py` 三模式一致性（生成的 257 会话样本、Jumbo、前 8 个 PCAP；64 项 ring 制造背压）；`bench-pipeline`（每跳门限 20 ns/包，x86 VM 约 4~5 ns/包，鲲鹏约 11~15 ns/包）；fuzz 种子 `pipeline3.seed`；均接入 `tools/ci_local.sh`。
- **未完成和已知问题**：阶段 `timer` 尚未调度（会话老化随 T22）；高水位只记事件，降级动作属第 4 部分过载状态机；跨核阶段跳转不支持（计 `stage_errors`）；`bench-pipeline` 为单核测量，跨核吞吐需鲲鹏多核实测；鲲鹏上 pipeline 每跳开销距门限余量约 25%，改动级间热路径后须在鲲鹏原生重跑。
- **接口变更申请**：无；`dp/include` 与 `schema/` 未改动，新增接口均在 `dp/core` 内部。
- **下一会话注意事项**：pipeline 改动未触及 RTC 热路径（`bench-rtc` 鲲鹏 64 B 2.73%，仍 < 3%）；鲲鹏上运行门禁需 `PATH=/usr/local/go/bin:/root/go/bin:$PATH`（golangci-lint 在 `/root/go/bin`）；net_pcap 三模式一致性需要 ≥ 6 个 CPU（pipeline3 用 lcore 1-5），不足时 SKIP；`dp_pipe_core_from_ctx` 依赖 `ctx` 为 `dp_pipe_core` 首成员；会话核关闭会话应走 `dp_flow_retire`，且只在批首/定时器中调用，避免关闭本批已绑定但尚未入队的会话（会被计为 `flow_closed` 丢包）。
- **下一步**：T20 第 3 部分（RCU 配置热切换、管理线程与 Unix Socket、统计汇总、心跳）；提示词位置：`docs/AI开发提示词.md` 的 T20 小节（第 3 部分，分支 `feature/T20-part3`）。

### 2026-11-24｜T20 第 1 部分交接

- **任务/分片**：T20 第 1 部分（分支 `feature/T20-part1`）：EAL 初始化与按 NUMA 实例化、端口配置、lcore 角色分配、net_pcap 虚拟口、RTC 调度。
- **PR**：[#5](https://github.com/dayao307/probe/pull/5)（已合入 main，合并提交 `2aad741`）。x86 与鲲鹏 `tools/ci_local.sh` 均 0 FAIL（汇总见 PR 描述）。
- **完成内容**：
  - `dp/core`：扁平配置解析与校验（`dp_conf`，含 `dataplane.sched_mode`）；EAL 参数组装（`--file-prefix probe-dp<实例>`、`--socket-mem/--socket-limit` 只在实例 NUMA、net_pcap vdev、PCI 白名单）；lcore 角色规划（RTC / pipeline2 / pipeline3 按实现方案 3.2）；RTC Worker（批量 ≤ 32、软件时间戳、`pkt_meta` 初始化、计数阶段与 CRC32C 顺序无关摘要、离线空闲退出）；`dp_stage_run_rtc` 线性快速路径；`probe-dp` 主程序与退出汇总 JSON。
  - `dp/io`：能力探测 + 纯计算规划 + 配置；对称 RSS key（`0x6d5a`）、两口相同 RETA 并读回校验；MTU 9600 + SCATTER；RSS/时间戳/MTU/描述符/对称 flow 缺失的软件后备标志。
  - 测试：5 个 cmocka 单测文件；`fuzz-conf`；`tests/netpcap/run.py`（全部 PCAP 样本 + 双口同源 + 9600 B 多段）；`bench-rtc`（交替执行取中位数，门限 3%；x86 约 0%~1%，鲲鹏 64 B 约 1.9%~2.9%，余量小）；net_pcap 回归另含截断 PCAP 非零退出用例；均已接入 `tools/ci_local.sh`。
  - 鲲鹏 DPDK 24.11.3 重建以启用 net_pcap（版本不变）。
- **未完成和已知问题**：pipeline2/3 启动时报错退出（第 2 部分）；RCU 配置切换、管理线程、心跳（第 3 部分）；过载状态机与 probe-cli（第 4 部分）；hns3 实卡 RSS/RETA 配置路径只在规划层单测，待接线后上线验证。
- **接口变更申请**：无；现有 `dp_stage`/`pkt_meta`/`stats` 接口满足本部分。
- **下一会话注意事项**：鲲鹏 RTC 调度开销靠 `dp_stage_run_rtc_trusted` 内联快速路径压到 3% 以下，pipeline 改动勿给 RTC 热路径加逐包检查；`dataplane.burst` 下限 4（hns3 向量收包）；pipeline 软件对称哈希在 `DP_PORT_FB_SW_RSS` 场景接入；三模式一致性直接比对 `probe-dp` 汇总 JSON 的 `packets/bytes/segments/digest`（摘要与报文顺序、核划分无关）；`dp_lcore_plan_build` 已给出 pipeline 角色划分。
- **下一步**：T20 第 2 部分（pipeline 调度）；提示词位置：`docs/AI开发提示词.md` 的 T20 小节（第 2 部分，分支 `feature/T20-part2`）。

### 2026-11-24｜阶段 0/1 收口交接

- **任务/分片**：阶段 0/1 收口。
- **PR**：T10 → #1；T13 → #2；T11 → #3；T12 → #4。
- **完成内容**：T00、T01 已完成；T02 网卡能力查询完成；T10、T13、T11、T12 的实现已提交并进入评审流程。
- **未完成和已知问题**：PR #1~#4 已按序合入 `main`，T11/T12 已冻结（后续变更走 docs/interface-change/）；T02 线速尚未测试；GitHub Actions 未启用；Web 暂缓。
- **接口变更申请**：暂无已记录的未处理申请；发现新问题时按 `docs/interface-change/` 流程提交。
- **下一会话注意事项**：阶段 1 已收口，直接从最新 main 启动 T20。
- **下一步**：启动 T20；提示词位置：`docs/AI开发提示词.md` 的 T20 小节（第 1 部分，分支 `feature/T20-part1`）。
