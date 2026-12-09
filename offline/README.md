# probe-offline：T3 策略 PCAP 回扫

## 设计说明

`probe-offline` 是 Go 1.22 调度器。启动立即执行一批，之后默认每 15 分钟
执行一批。它递归扫描热区或温区挂载目录中已关闭的 `.pcapng` 和 `.pcap`，
跳过 `.part`、索引和符号链接。每片通过受超时约束的独立 `probe-offline-replay`
进程回扫，不访问在线探针的物理端口或占用其隔离核。

`probe-offline-replay` 通过 DPDK `net_pcap` 接收报文，复用 T21 解码、T22
会话表、T40 规则文件解析和 T42 检测运行时。只输出 T3 规则命中；如果 T3
规则读取 flowbits，同一快照中写入 flowbits 的 T1/T2 规则也按原顺序参加检测，
只更新状态，不输出告警。临时副本使用在线编译标记进入现有引擎，不改规则源文件
或在线引擎的 T3 排除条件。使用捕获时间推进会话和阈值时钟，保留实际 UTC 时间。

告警 JSONL 的公共字段名来自 T12 生成的 C 字段表；`detect_mode=offline`、
`rule_rev` 和 `hits` 是本地暂用字段。输出按输入相对路径映射为
`<输入文件名>.jsonl`。仅在子进程成功完成后原子发布，零命中也发布空文件；
失败或超时不发布，下批重试。输出通过结构化日志报告完成或出错。

## 构建与运行

从仓库根目录运行（依赖安装与 `PKG_CONFIG_PATH` 见 `docs/HANDOFF.md` 和环境手册）：

```sh
meson setup build/native
meson compile -C build/native probe-offline-replay
(cd offline && go build -o ../build/native/offline/probe-offline .)
build/native/offline/probe-offline -engine "$PWD/build/native/offline/probe-offline-replay" \
  -rules /etc/probe/rules-v1.rules -pcap-dir /data/probe/pcap \
  -output-dir /data/offline/result-v1 -timeout 10m -once
```

去掉 `-once` 即开始周期调度；`-interval` 可调整默认周期。
`go test -cover ./...`（在 `offline/` 下）验证调度行为；
`meson test -C build/native offline-replay --print-errorlogs` 对同一 PCAP 比较
回扫与 T42 RTC/pipeline3 测试入口的 SID、版本和命中范围，并验证 PCAPNG 与报文
读取错误处理，以及 4,097 个同时活跃的 flowbits 会话均产生预期告警。

## 设计决策与已知限制

- 规则快照及已关闭的 PCAP 在扫描期间应保持不变；规则版本、输入挂载使用独立
  输出目录。已发布文件用于重启后跳过已完成分片，不提供跨输入目录去重。结果目录
  应为本地可信文件系统并支持硬链接；不保证断电后的持久性。
- 单进程顺序扫描，每片独立会话与阈值状态，限 65,536 个并发会话。离线 T42
  worker 的 flowbit 槽数与会话表对齐，在线默认仍为 4,096；跨分片的会话、
  重组、阈值窗口不连续。只处理已留存的报文。DPDK PMD 时间戳为微秒，PCAPNG
  纳秒的低三位会丢失，逆序时间不会让内部检测时钟倒退。
- 当前只提供逐包载荷和五元组、会话方向、TCP 标志。需要应用层缓冲区、TCP
  握手状态或仅流模式的规则，以及含自研引擎未支持关键字的 T3 规则，整批规则
  加载时会明确拒绝，不会静默漏扫。IP 分片重组、TCP 重组、解码丢弃与截短报文
  不在一致性保证范围。现有 `probe-dp` 主入口未装配 T42；一致性验证使用 T42
  现有 RTC/pipeline3 测试入口，不等同于生产线上告警的逐字段比对。
- 如果 T3 读取 flowbits，规则快照还须包含依赖的状态写入规则；为保留间接依赖，
  所有写入 flowbits 的规则都必须可由原生回扫适配器执行。
- 本地输出是 T12 告警投影，不是可直接落库的完整记录。离线生成的会话 ID
  仅在分片内有效；暂不生成跨分片告警 ID 与触发 PCAP 引用。存储回写、Kafka 和
  业务元数据关联留待第三部分。
- 新增第三方依赖：无。Go 仅使用标准库；C 复用仓库已选的 DPDK 24.11 LTS
  （BSD-3）、libpcap 1.x（BSD-3）、Hyperscan 5.4 / Vectorscan 5.4.x
  （BSD-3）、PCRE2 ≥10.39（BSD-3）、yyjson ≥0.10.0（MIT）。
  本分片不引入、拷贝或链接 Suricata。

## 需求对照

| 需求 | 本分片覆盖 |
|---|---|
| 实现方案 §4 T3 规则回扫 | 周期任务、策略 PCAP、T3 选择、自研引擎回扫、本地离线告警 |
| DP-IDS-01 / DP-IDS-03 | 复用 T40/T41/T42 的已支持逐包关键字、快速匹配和正则；Suricata 兼容留待下一分片 |
| DP-IDS-05 | 复用引擎对受支持规则的动作、flowbits 和阈值语义；按规则快照部署 |
| DP-IDS-04 / DP-IDS-06 / DP-IDS-07 | 应用缓冲区、触发抓包引用、重组与抗逃逸链路未接入 |

## 进度记录

- 已完成：第 1 部分的 Go 批处理调度、逐包 T3 回扫和本地告警暂存。
- 未完成：Suricata 7 兼容与新规则回扫；情报回溯、SQL 关联、ClickHouse/Kafka；
  共享检测接线与告警接口评审。
- 下一步：第 2 部分（`feature/T52-part2`），见
  [T52 续接提示词](../docs/AI开发提示词.md#t52-probe-offline)「续接提示词（第 2 个会话）」。
