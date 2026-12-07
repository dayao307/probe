# dp/pcap：策略存储（T26）

本模块实现 DP-PCAP 的“告警触发 + 策略存储”：Worker 侧每会话预触发缓存（最近 N 个报文的 mbuf 引用）与
存储策略判定，独立写盘线程把报文写成 PCAPNG 分片（`O_DIRECT` + 预分配），每片附一个定长二进制索引。
独立归档进程处理已关闭的分片，写入 ClickHouse、回收热区容量，并按策略迁移到网络存储。

## 需求对照

| 需求编号 | 内容 | 本分片实现 |
|---|---|---|
| DP-PCAP-01 | PCAP/PCAPNG 存储，纳秒时间戳 | PCAPNG（SHB/IDB/EPB），IDB `if_tsresol=9`，时间戳为纳秒；libpcap 读回校验，Wireshark 可打开 |
| DP-PCAP-02 | 写盘速率、不阻塞采集 | 独立写线程 + 每 Worker SPSC 环；环满丢弃并计数；x86 VM 实测 12.7 Gbps（1500 B） |
| DP-PCAP-03 | 告警 / 规则 / 截断策略；环形覆盖 | 告警、IOC、指定会话、过滤规则及前 N 包存储，支持包长截断和会话限额。热区及温区按容量覆盖最老分片，温区归档可选原因与最小分片年龄 |
| DP-PCAP-04 | 时间 + 五元组 + session_id 索引 | 每包定长索引经 RowBinary 入 ClickHouse，查询返回稳定的分片引用和报文偏移 |
| DP-PCAP-05 | 回溯预览与下载 | 未涉及（依赖第 2 部分索引与 T5x 后端） |
| DP-PCAP-06 | 加密与访问审计 | 未涉及 |

## 设计说明

### 数据流

```
detect 等前序阶段 ──pkt_meta/flow──▶ dp_pcap_stage（Worker，热路径）
                                       │ 每会话预触发缓存（mbuf 引用环）
                                       │ 策略判定 → dp_pcap_req{mbuf 引用, session_id, 原因, snaplen}
                                       ▼
                         每 Worker rte_ring（SP/SC，定长元素，非阻塞）
                                       ▼
                         dp_pcap_writer 线程：对齐缓冲 → PCAPNG 分片 + .idx
                                       │ 分片关闭并改名
                                       ▼
                         probe-pcap-archive：ClickHouse 索引、热区覆盖、温区迁移及覆盖
```

### 设计决策

1. **报文引用而非复制**：缓存和写盘请求只持有 mbuf 引用（对链上每段 `refcnt+1`，与 `rte_pktmbuf_free`
   逐段释放对称）。流水线末端照常释放，最后一个引用由缓存挤出或写线程写完后释放。
2. **引用预算**：缓存长期持有 mbuf 会消耗收包内存池，`held_budget` 限制每 Worker 缓存持有的引用总数，
   超出时不缓存并计 `cache_budget_drop`；默认建议不超过 RX 池的 1/8。
3. **会话表归本阶段私有**：`rte_hash`（键为 flow 指针 + 首包 TSC，防止 flow 槽复用串话）+ 预分配条目与
   `sessions × pre_capacity` 槽位数组；表满时退化为无状态判定（不缓存，前 N 包按 flow 计数）并计数。
   空闲会话由 `timer` 有界扫描回收（每次最多 `sweep_budget` 条）。
4. **前 N 包用本阶段自计数**：pipeline 下 flow 阶段可能已处理后续报文，flow 包计数会超前；本阶段按
   会话条目自计数，RTC 与 pipeline 结果一致。
5. **逐包触发点**：有会话条目时，告警/IOC 只由带 `PKT_META_F_PCAP_CANDIDATE` 的触发包启动（理由同上，
   flow 标志可能被后续报文提前置位）；触发包到来时按到达顺序回放缓存（原因 `pre_trigger`），之后该会话
   报文沿用触发原因持续写入。T24 对 `detect_store` 报文也置该位，本阶段读过滤决策将其归为 `rule`。已写入的报文（如前 N 包）不进缓存，回放不会重复。详见接口变更申请。
6. **原因优先级**：告警 > IOC > 指定会话（PIN 位 / `DP_FLOW_F_PCAP` / IP·端口规则）> 过滤 `detect_store`
   > 前 N 包。`DP_PCAP_FLOW_SUPPRESS` 优先于一切，直接跳过。
   启用告警抓包时，检测阶段标记的新告警包重启 `post_packets` 窗口，不重置会话字节上限。
7. **策略快照**：`dp_pcap_policy` 为不可变快照，`dp_pcap_policy_store` 以 acquire/release 原子指针发布；
   Worker 每批报文读一次快照，可选挂 `dp_rcu` 读者槽，由控制面在宽限期后回收旧快照。规则匹配结果按
   策略版本缓存在会话条目中，避免每包线性匹配规则。
8. **非阻塞入环**：每批最多 64 个请求一次 `rte_ring_sp_enqueue_burst_elem`；未入环部分立即释放引用并计
   `ring_full_drop`（磁盘慢时的丢弃策略）。热路径无锁、无系统调用、无分配、无日志。
9. **O_DIRECT 写入**：写缓冲 4 KiB 对齐（默认 1 MiB），只提交整块对齐部分；空闲刷盘时尾块补零写出但不
   前移文件偏移，下次覆盖重写；关闭分片时 `ftruncate` 到逻辑长度并把 `.pcapng.part` 改名为 `.pcapng`。
   文件系统不支持 `O_DIRECT`（如 tmpfs，`EINVAL`）时退回缓冲 I/O 并计 `direct_fallback`。打开分片时
   `posix_fallocate` 预分配整片（默认 256 MiB）。
10. **写错误降级**：任一写失败进入错误态，丢弃请求并计 `error_drops`，1 s 后换新分片重试，不影响 Worker。
11. **分片轮转**：达到 `shard_bytes` 或 `shard_seconds` 时关闭并新开；文件名
    `probe-<实例>-<打开时刻 ns>-<序号>.pcapng`，索引同名 `.idx`。
12. **时间戳**：`pkt_meta.timestamp_tsc` 按 `tsc_hz/base_tsc/base_ns` 换算 UNIX 纳秒，避免溢出。
13. **策略文本**（管理面冷路径输入，有 fuzz harness）：`key=value` 行，`first_n`、`pre_packets`、`snaplen`、
    `post_packets`、`session_max_bytes`、`version`、`enable=alert,ioc,session,rule,first_n|none`、
    `session=<IP>[/前缀][,端口[,协议号]]`（最多 64 条）。

### 索引格式（`.idx`，小端）

- 头 64 B：`PRBPIDX1`、版本、记录长度 80、分片序号、实例号、分片打开时刻 ns、记录数（关闭时回填）。
  偏移 40 的 32 位原因掩码在 bit 31 置位时有效。旧版保留字段为 0，归档进程扫描记录得到原因掩码。
- 记录 80 B：`struct dp_pcap_index_record`（`dp_pcap.h`）。

### 索引与分级存储

- `probe-pcap-archive` 通过目录锁保证每个热区只有一个归档进程。它只领取正式命名的 `.pcapng` 分片，
  校验配套索引的分片身份、记录数、EPB 长度和偏移范围。每批最多 8192 包，ClickHouse 同步确认全部批次后
  持久化 `.indexed`。中断后整片重试，查询使用 `FINAL` 去重。
- 热区默认 150 GiB，按已关闭 `.pcapng` 与 `.idx` 的逻辑字节数计量，超限时按打开时间淘汰最老分片。
  温区配置独立容量。只有回收更旧的温区分片即可腾出足够空间时，才迁入待归档分片。
  容量需给活跃分片预分配、元数据及临时文件预留余量。
- 温区直接使用操作系统挂载好的目录。默认归档包含告警、IOC 或预触发记录的整片，混合分片保留全部报文。
  `--warm-reasons` 可选 `first_n,alert,ioc,session,rule,pre_trigger` 的组合、`all` 或 `none`；
  `--warm-after-seconds` 按分片**打开时间**计算最小年龄。写盘器关闭分片后才纳入归档。
- 迁移前在热区写入并同步 `.moving`，温区临时文件逐个同步并改名，最后发布正式 PCAPNG；温区目录同步成功
  才清理热副本。挂载不可用时其余热区分片仍可回收，待恢复的分片保留到挂载恢复后续传。
- 淘汰前持久化 `.evict`，移除文件后同步向 ClickHouse 提交轻量删除。数据库不可用时仍可回收磁盘空间，
  数据库恢复后重放删除请求。按偏移读取时应处理文件已淘汰的情况，ClickHouse 在后台合并时物理清理已删除行。

### 部署与查询

选择 ClickHouse 25.8 LTS，在目标库执行 `pcap_index.sql`。在 25.8.33.6 上，归档账号需要该表的
`INSERT`、`ALTER DELETE` 和 `ALTER UPDATE(_row_exists)` 权限，后两项用于轻量删除。
`--store` 为站点内唯一且稳定的存储 ID。
在 **挂载就绪后** 于该存储独占的温区子目录创建 `.pcap-warm`，写入一行相同的存储 ID。服务每轮校验该文件，
未挂载的本地占位目录应为空。写盘器与归档进程使用相同的热区目录。

```sh
printf '%s\n' sensor-01 > /mnt/pcap/sensor-01/.pcap-warm
probe-pcap-archive --store sensor-01 --hot /data/pcap/sensor-01 \
  --clickhouse 'https://clickhouse.example:8443/?database=probe' \
  --warm /mnt/pcap/sensor-01 --warm-bytes 1099511627776
```

从服务环境读取 `PCAP_CH_USER` 与 `PCAP_CH_PASSWORD`。远程连接须使用 HTTPS，校验证书链和主机名，
可通过 `SSL_CERT_FILE` 指定私有 CA 信任文件。HTTP 仅允许回环地址 `127.0.0.1` 和 `[::1]`。
默认每 1 秒开始一次新扫描（前次完成后计时），
`--once` 执行一轮并用非零退出码报告未完成的操作。仅使用热区时省略 `--warm` 和 `--warm-bytes`。

```sql
SELECT pcap_ref, block_len, session_id
FROM pcap_index FINAL
WHERE ts_ns >= 1700000000000000000 AND ts_ns < 1700003600000000000
  AND ip_version = 4
  AND src_ip = toIPv6('::ffff:10.0.0.1') AND dst_ip = toIPv6('::ffff:192.0.2.10')
  AND src_port = 40000 AND dst_port = 80 AND l4_proto = 6
ORDER BY ts_ns;
```

IPv4 统一映射为 `::ffff:a.b.c.d`，IPv6 保持本身的 16 字节地址，非 IP 报文的 `ip_version=0`。
取到 `pcap://<store_id>/<shard>.pcapng#<packet_offset>` 后，用存储 ID 找对应目录，先尝试热区，再尝试
温区，并按偏移读取 `block_len` 字节的 EPB。按会话查询可用 `session_id` 加时间范围。索引的
`pcap_ref` 可供后续告警输出或查询方关联，告警表本身的回填接入见接口变更申请。

### 容量上限

| 项 | 上限 |
|---|---|
| 会话表 | 2^20（2 的幂） |
| 每会话缓存深度 | 256 |
| 前 N 包 | 1024 |
| 指定会话规则 | 64 |
| 每 Worker 写盘环 | 65536 |
| Worker 数 / 写线程 | 64 |
| 截断长度 | 64..65535 |

## 测试与门禁

- `test-pcap-store`（cmocka）：策略默认/校验/解析/匹配、PCAPNG 编码与校验、前 N 包、告警回放顺序与引用计数、
  环满丢弃、引用预算、SUPPRESS、无会话规则匹配、空闲回收、分片轮转（O_DIRECT 与缓冲两种）、libpcap 读回、
  索引头记录数、写错误降级、内存池无泄漏。
- `pcap-store-regress`：`make_fixture.py` 生成 5 条交错会话（IPv4/IPv6、告警前后、IOC、指定会话、普通流、
  非 IP 帧）→ 桩解码/会话/检测 → RTC 与 pipeline 两种调度 → 读回 PCAPNG 与索引输出 JSONL，与
  `part1.store.jsonl` 逐字段比对，并要求两种调度存储的报文完全一致。
- `bench-pcap-store`：缓存路径与触发入环路径 ns/包，写盘线程 Gbps（门禁阈值 1000 ns/包）。
- `fuzz-pcap-store`：策略文本、PCAPNG 块链校验、EPB 编码回读。
- `pcap-index-unit`（cmocka）与 `pcap-archive`：索引边界、实际分片的 RowBinary 逐字段回读和 EPB 定位、
  批次重试、未关闭及损坏分片隔离、原因/年龄筛选、双区覆盖、挂载失效及迁移恢复。libFuzzer 同时覆盖索引头、
  记录与分片名解析。

## 第三方依赖

归档进程使用 libevent ≥ 2.1.12（BSD-3-Clause，含 `libevent_openssl`，复用既有 OpenSSL ≥ 3.0）。
Ubuntu 安装 `libevent-dev`，openEuler 安装 `libevent-devel`。系统包已列入 `tools/bootstrap_deps.sh`。

## 已知限制

- 桩：会话/检测阶段在回归工具中为桩；检测阶段需按接口变更申请置 `PKT_META_F_PCAP_CANDIDATE`。
- 单 IDB（链路类型以太网）；隧道外层原样存储，不区分入口端口为不同接口。
- 写线程单实例对应一个目录；多块盘需多实例。
- 跨 Worker 不去重：同一会话的报文在 RSS 对称哈希下只会落在一个 Worker。
- 硬挂载发生阻塞时，本轮归档进程可能等待文件系统 I/O；写盘和收包线程仍独立运行。部署时按峰值预留
  热盘空间，可用独立卷或文件系统配额限制物理使用量。故障写入保留的 `.part` 需由运维检查后清理。
- `fsync_on_close` 按写盘器参数配置。断电耐久性要求下应开启它，并为热区和温区使用支持目录同步的文件系统。
- 告警表 `pcap_ref` 回填、生产主链装配、在线预览和下载、加密与审计仍待对应模块接入。一小时查询延迟需用
  实际数据规模验证。

## 进度记录

- 已完成：预触发缓存与策略存储、独立写盘线程、ClickHouse 分片索引、热区覆盖和按策略向温区归档及覆盖。
- 下一步：按主序列继续；下游接入见 `docs/interface-change/T26-PCAP策略标志.md`。
