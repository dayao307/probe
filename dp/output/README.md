# T25：事件输出

## 设计说明

- 生命周期：管理方按 NUMA 实例为每个 Worker 从预分配内存（部署时使用对应 NUMA 的大页）提供两个槽数组和一个连续字节区。调用 `dp_output_queue_init`，再把不重复的队列交给 `dp_output_start`（每线程最多 128 个）。关闭时先停 Worker，再调用 `dp_output_stop` 排空队列和收取最终统计；释放存储由管理方负责。
- 正向环用 T11 `dp_event_spsc_ring` 传待发槽，反向环传已回收槽。两者都是 SPSC；Worker 只执行有界事件拷贝及 acquire/release 队列交接，不分配、阻塞、打印或触碰输出目的地。容量为 2～4096 的二次幂，单槽大小为 32 B～64 KiB，按记录大小配置；满或长度非法时立即返回并记录队列计数。单次扫描每队列至多处理 32 条，再轮转到下一条队列。
- Worker 的会话/协议/检测阶段构造二进制事件后调用 `dp_output_submit`；输出不读取 packet 或 flow，不能当成接收 mbuf 的串行阶段。测试的生产桩实现 T11 `dp_stage`，用原有 RTC/pipeline3 调度回放同一 PCAP。T20 主程序尚未接入话单生产者，本分片不改变其占位阶段。
- 输出线程验证 T11 事件头/TLV，用 T12 C 描述符提供 JSON 键名、类型和大小上限。`make_lookup.py` 在构建时从冻结枚举生成稀疏 ID 查表，包含非连续的 `*_truncated` 字段。只序列化本记录类型已知且不重复的字段；非法编码、超长或无效 UTF-8 记为输出无效事件。
- 同一条 JSON 经按事件类型配置的 mask 路由到任意组合的目的地。文件使用追加 JSON Lines，单输出线程独占一个可读写的普通文件，空闲、成批或关闭时刷新；不做 fsync、切分和多线程文件共享。打开已有文件时补齐缺少的末尾换行；若检查或补写失败，`dp_output_start` 返回失败，不启动消费。线程返回非法输入、各目的地 I/O 错误和 Kafka 交付数量；I/O 错误不等于可用于续传的精确丢失量。
- Kafka 按事件类型配置 Topic，用头部非零会话 ID 的 16 位小写十六进制作为 partition key；使用幂等生产者、`linger.ms=5`、`batch.size=1048576`，默认 lz4、可配 zstd。支持服务端 TLS 认证以及 SASL PLAIN/SCRAM；启用认证的部署建议 `sasl_ssl`。密钥/口令由调用方提供，不打印。librdkafka 生产者内部队列限制为 64 MiB/65,536 条，单条交付超时为 3 秒；关闭时最多等待 5 秒，仍未交付的记录按失败处理并写溢出盘。
- Syslog 支持 RFC 5424 / RFC 3164 及 UDP、TCP、TLS，TCP/TLS 使用 octet-counting framing，TLS 最低 1.2，验证对端证书链和身份。目的地地址在启动时解析并选首地址，重连不重新解析。连接/发送共享 250 ms 等待预算，失败后 1 秒内不重试；本分片报告错误，不缓冲。RFC 3164 超过 1024 B 或 UDP 超过 65,507 B 拒发，不截断 JSON。

## 设计决策与已知限制

- TLV 标量用定宽小端；IP 是 4 或 16 字节网络序地址，MAC 是 6 字节，bytes 以 base64 输出。字符串/枚举为无终止符的 UTF‑8，`list_u16` 是紧凑小端数组，`list_string` 每个元素为 `u16le 长度 + UTF‑8`，数组上限按 T12 字段描述符。除 `record_type` 的分流值外，不校验枚举文本的值域（冻结 C 生成物未提供值表）。
- `DP_EVENT_XDR` 必须带 `record_type` TLV 以选择协议；session/file/alert 类型可省略该字段，自动由事件头推导。统计事件只接受已有 T12 公共字段。正式指标与设备状态 schema 见接口申请；不输出自造 JSON 键。
- 设备 ID、链路标签、绝对 UTC 纳秒时间由生产者提供相应 TLV；原始 TSC 不作为绝对时间。缺少常量格式版本时注入 T12 schema 版本；缺少全局会话 ID 时以头部非零 ID 的十六进制作实例内回退。跨设备全局串与 `record_id/out_seq/boot_id` 仍由 T28 定义。Syslog RFC 5424 输出 UTC（无时间时使用 NILVALUE）；RFC 3164 按探针进程本地时区输出（无时间时将 Unix epoch 转为当地时间）。

## ClickHouse、磁盘续传和 IPFIX

- `clickhouse.mask` 选择具有 T12 表的事件，`host`/可选 `port`（默认 8123）指向本地 ClickHouse HTTP 服务。输出线程按 `schema/gen/clickhouse.sql` 的列顺序编码 RowBinary，IPv4 转 IPv4-mapped IPv6，缺少字段写相应零值或空值；格式版本、事件类型和会话 ID 与 JSON 的默认值一致。每张表每 1 秒或每 10 万行发送，单批另有 16 MiB 上限，停止时刷新。HTTP 连接、发送和读取共用 1 秒超时，仅空的成功响应才确认写入；失败后间隔 1 秒重试。仅支持本地可信网络的明文 HTTP，客户端不依赖 libcurl。
- Kafka 在 librdkafka 的交付回调中确认，入队成功不算交付；入队或交付失败的记录写溢出盘。ClickHouse 失败批次写盘；目标有积压时，该目标的新数据也入盘。两目的地均按各自积压顺序提交可重放的记录，收到正向确认后才删除文件。Kafka 最多同时重放 64 条以加快积压恢复，不必逐条等待确认。同一 topic 下映射到同一分区的消息按 Kafka 分区日志顺序读取，跨分区不保证确认或消费顺序；交付失败后重放也不保证恢复同一 key 的原始事件顺序。文件先写临时文件并同步，原子改名后同步目录；进程重启清理未完成的临时文件并继续已提交的记录。只有溢出队列已落盘的数据能在异常退出后恢复，Worker 环、内存批次和首次 Kafka 在途记录不是 WAL 数据。远端已经写入但确认丢失时可能产生重复，语义为至少一次而非恰好一次。
- `spool.directory` 默认 `/data/spool`（父目录须预先存在），`spool.max_bytes` 默认 50 GB，记录按 4 KiB 对齐计入额度。Kafka 与 ClickHouse 共享额度，目录只能由一个输出实例独占；续传必须使用原目标配置。队列满时先淘汰最旧会话日志，其次元数据；不会用低优先级记录替换高优先级，也不会驱逐已缓存告警或正在交付的记录。若剩余空间只有受保护数据，或磁盘写失败，则拒收新记录并按事件类型计数（包括无法入队的告警）；固定空间不能无条件保证告警永不丢。统计中的 `spool_pending`、`spool_dropped` 以待交付的目的地记录数计，两个目的地的副本各算一次；Worker 满环丢弃仍单独计数。
- `ipfix.host` 开启 RFC 7011 UDP 导出，默认端口 4739；用观测域和数据记录数维护序列。IPv4/IPv6 按 `counter_mode` 分别使用总量或增量计数模板，未指定时按总量处理。模板首次及每 30 秒随下一条数据发送；包含地址、端口、协议、按方向的包/字节计数及毫秒开始/结束时间。缺少同族地址的会话计为跳过；UDP 仅能统计本地发送结果，不走磁盘续传。
- `dp_output_plugin` 可注册最多 8 个带类型掩码的原始事件 sink。注册配置在启动时复制，插件拥有 context；回调借用原事件和 JSON，只在调用期间有效。插件可实现打开、写入、成批刷新和关闭；失败按插件计数，重试和持久化由插件管理。
- T70 用 `config.prepare` 为指定事件类型注册唯一的话单准备器。匹配的事件绕过原始目的地分发，准备器可过滤或同步发射一份 JSON；ClickHouse 与 JSON 目的地只接收该版本。原始插件和 IPFIX 不得订阅同一准备类型，以免绕过过滤或脱敏。未配置准备器的原有路径不变；T28 的轮转文件及 `.ok` 清单仍由其文件 sink 负责。

## 验证

```sh
tools/ci_local.sh
meson test -C build/native --print-errorlogs output-unit output-part2-unit output-pcap output-syslog-tls output-clickhouse-mock output-clickhouse-docker output-kafka-docker
meson test -C build/native --benchmark -v output
python3 dp/output/fuzz_seed.py build/fuzz/t25-corpus
build/fuzz/dp/output/fuzz-output -max_total_time=600 -max_len=65536 build/fuzz/t25-corpus
```

门禁自动跑 cmocka、固定 PCAP 双调度逐字段对比、ASan/UBSan、libFuzzer 冒烟和单输出线程吞吐微基准。微基准用固定 PCAP 构建二进制事件，测 SPSC → JSON → 文件，不代表 Kafka 或整机/真实盘持续吞吐。Docker 集成测试用本机临时 Apache Kafka KRaft broker，消费验证两种压缩配置、Topic 路由、key 与 JSON；无 Docker 或无法拉取镜像时跳过（已启动 broker 后的失败不会跳过）。TLS 测试使用 `openssl` 命令生成测试证书。

续传验证覆盖磁盘淘汰顺序、重启后队列恢复、ClickHouse 本地模拟服务的批次解码及延迟错误、IPFIX IPv4/IPv6 报文和插件生命周期。Docker 验证 Kafka 暂停期间入盘、恢复后消费回验，以及 ClickHouse 断连期间写盘、服务启动后用实际表读回已确认的数据。ClickHouse 25.8 测试镜像为 Apache-2.0，仅用于集成测试，不新增运行时依赖。

依赖（动态链接）：yyjson 0.10.0（已有，MIT）、librdkafka 2.6.1（新增，BSD-2-Clause）、OpenSSL ≥ 3.0（直接使用系统库，Apache-2.0）。Kafka 压缩复用已有系统依赖 liblz4 1.x（BSD-2-Clause）和 libzstd 1.x（按 BSD-3-Clause 使用）。Docker 测试镜像 Apache Kafka 3.9.0（Apache-2.0，仅集成测试）。鲲鹏原生需要 `openssl openssl-devel lz4-devel libzstd-devel zlib-devel`，然后使用 `PROBE_SKIP_PACKAGES=1 tools/bootstrap_deps.sh` 安装固定版本的 Kafka 客户端；运行门禁前保留 `PKG_CONFIG_PATH=/usr/local/lib64/pkgconfig:/opt/probe-deps/lib64/pkgconfig:/opt/probe-deps/lib/pkgconfig`。SASL GSSAPI 和 curl 未编入 librdkafka。

## 需求对照和进度

| 需求 | 已实现 | 后续 |
|---|---|---|
| DP-OUT-01 | session、协议、告警、文件、统计公共字段 | 设备状态/统计指标、生产者接线 |
| DP-OUT-02 / DP-STAT-06 | Kafka（含 SASL/TLS 配置）、Syslog（UDP/TCP/TLS）、JSON Lines、ClickHouse RowBinary、IPFIX | 通用 HTTP(S) 推送和其他流量导出格式未实装；SFTP/FTP 话单文件属 T28 |
| DP-OUT-03 | JSON 使用 T12 字段及类型 | CEF、LEEF、Protobuf 未实现 |
| DP-OUT-04 | 事件类型多路分发、目的地插件接口 | 策略过滤、采样由 T28 等上游处理 |
| DP-OUT-05 | Kafka/ClickHouse 磁盘溢出、确认续传、优先级丢弃与计数 | IPFIX/Syslog/普通文件不做确认续传 |
| DP-OUT-06 | 对公共关联字段按 schema 输出 | T28 生成全局话单标识 |
| DP-OUT-07 | 单输出线程固定 PCAP 微基准 | 鲲鹏原生门禁与整机验收 |

已完成 T25 两部分。下一步：T25 第 2 部分合入后启动 T28 第 1 部分，见 `docs/AI开发提示词.md`「T28 dp/xdr 话单框架」。
