# T25 第 1 部分：事件输出

## 设计说明

- 生命周期：管理方按 NUMA 实例为每个 Worker 从预分配内存（部署时使用对应 NUMA 的大页）提供两个槽数组和一个连续字节区。调用 `dp_output_queue_init`，再把不重复的队列交给 `dp_output_start`（每线程最多 128 个）。关闭时先停 Worker，再调用 `dp_output_stop` 排空队列和收取最终统计；释放存储由管理方负责。
- 正向环用 T11 `dp_event_spsc_ring` 传待发槽，反向环传已回收槽。两者都是 SPSC；Worker 只执行有界事件拷贝及 acquire/release 队列交接，不分配、阻塞、打印或触碰输出目的地。容量为 2～4096 的二次幂，单槽大小为 32 B～64 KiB，按记录大小配置；满或长度非法时立即返回并记录队列计数。单次扫描每队列至多处理 32 条，再轮转到下一条队列。
- Worker 的会话/协议/检测阶段构造二进制事件后调用 `dp_output_submit`；输出不读取 packet 或 flow，不能当成接收 mbuf 的串行阶段。测试的生产桩实现 T11 `dp_stage`，用原有 RTC/pipeline3 调度回放同一 PCAP。T20 主程序尚未接入话单生产者，本分片不改变其占位阶段。
- 输出线程验证 T11 事件头/TLV，用 T12 C 描述符提供 JSON 键名、类型和大小上限。`make_lookup.py` 在构建时从冻结枚举生成稀疏 ID 查表，包含非连续的 `*_truncated` 字段。只序列化本记录类型已知且不重复的字段；非法编码、超长或无效 UTF-8 记为输出无效事件。
- 同一条 JSON 经按事件类型配置的 mask 路由到任意组合的目的地。文件使用追加 JSON Lines，单输出线程独占一个可读写的普通文件，空闲、成批或关闭时刷新；不做 fsync、切分和多线程文件共享。打开已有文件时补齐缺少的末尾换行；若检查或补写失败，`dp_output_start` 返回失败，不启动消费。线程返回非法输入、各目的地 I/O 错误和 Kafka 交付数量；I/O 错误不等于可用于续传的精确丢失量。
- Kafka 按事件类型配置 Topic，用头部非零会话 ID 的 16 位小写十六进制作为 partition key；使用幂等生产者、`linger.ms=5`、`batch.size=1048576`，默认 lz4、可配 zstd。支持服务端 TLS 认证以及 SASL PLAIN/SCRAM；启用认证的部署建议 `sasl_ssl`。密钥/口令由调用方提供，不打印。librdkafka 生产者内部队列限制为 64 MiB/65,536 条；关闭时最多等待 5 秒后清除未交付消息并计数。
- Syslog 支持 RFC 5424 / RFC 3164 及 UDP、TCP、TLS，TCP/TLS 使用 octet-counting framing，TLS 最低 1.2，验证对端证书链和身份。目的地地址在启动时解析并选首地址，重连不重新解析。连接/发送共享 250 ms 等待预算，失败后 1 秒内不重试；本分片报告错误，不缓冲。RFC 3164 超过 1024 B 或 UDP 超过 65,507 B 拒发，不截断 JSON。

## 设计决策与已知限制

- TLV 标量用定宽小端；IP 是 4 或 16 字节网络序地址，MAC 是 6 字节，bytes 以 base64 输出。字符串/枚举为无终止符的 UTF‑8，`list_u16` 是紧凑小端数组，`list_string` 每个元素为 `u16le 长度 + UTF‑8`，数组上限按 T12 字段描述符。除 `record_type` 的分流值外，不校验枚举文本的值域（冻结 C 生成物未提供值表）。
- `DP_EVENT_XDR` 必须带 `record_type` TLV 以选择协议；session/file/alert 类型可省略该字段，自动由事件头推导。统计事件只接受已有 T12 公共字段。正式指标与设备状态 schema 见接口申请；不输出自造 JSON 键。
- 设备 ID、链路标签、绝对 UTC 纳秒时间由生产者提供相应 TLV；原始 TSC 不作为绝对时间。缺少常量格式版本时注入 T12 schema 版本；缺少全局会话 ID 时以头部非零 ID 的十六进制作实例内回退。跨设备全局串与 `record_id/out_seq/boot_id` 仍由 T28 定义。Syslog RFC 5424 输出 UTC（无时间时使用 NILVALUE）；RFC 3164 按探针进程本地时区输出（无时间时将 Unix epoch 转为当地时间）。
- 本分片没有磁盘缓存、断点续传或丢弃优先级。即使 Kafka 自带重试，队列满、交付超时或关机仍可能丢失。ClickHouse、IPFIX 与公开目的地插件 API 均留到第 2 部分。

## 验证

```sh
tools/ci_local.sh
meson test -C build/native --print-errorlogs output-unit output-pcap output-syslog-tls output-kafka-docker
meson test -C build/native --benchmark -v output
python3 dp/output/fuzz_seed.py build/fuzz/t25-corpus
build/fuzz/dp/output/fuzz-output -max_total_time=600 -max_len=65536 build/fuzz/t25-corpus
```

门禁自动跑 cmocka、固定 PCAP 双调度逐字段对比、ASan/UBSan、libFuzzer 冒烟和单输出线程吞吐微基准。微基准用固定 PCAP 构建二进制事件，测 SPSC → JSON → 文件，不代表 Kafka 或整机/真实盘持续吞吐。Docker 集成测试用本机临时 Apache Kafka KRaft broker，消费验证两种压缩配置、Topic 路由、key 与 JSON；无 Docker 或无法拉取镜像时跳过（已启动 broker 后的失败不会跳过）。TLS 测试使用 `openssl` 命令生成测试证书。

依赖（动态链接）：yyjson 0.10.0（已有，MIT）、librdkafka 2.6.1（新增，BSD-2-Clause）、OpenSSL ≥ 3.0（直接使用系统库，Apache-2.0）。Kafka 压缩复用已有系统依赖 liblz4 1.x（BSD-2-Clause）和 libzstd 1.x（按 BSD-3-Clause 使用）。Docker 测试镜像 Apache Kafka 3.9.0（Apache-2.0，仅集成测试）。鲲鹏原生需要 `openssl openssl-devel lz4-devel libzstd-devel zlib-devel`，然后使用 `PROBE_SKIP_PACKAGES=1 tools/bootstrap_deps.sh` 安装固定版本的 Kafka 客户端；运行门禁前保留 `PKG_CONFIG_PATH=/usr/local/lib64/pkgconfig:/opt/probe-deps/lib64/pkgconfig:/opt/probe-deps/lib/pkgconfig`。SASL GSSAPI 和 curl 未编入 librdkafka。

## 需求对照和进度

| 需求 | 第 1 部分 | 后续 |
|---|---|---|
| DP-OUT-01 | session、协议、告警、文件、统计公共字段 | 设备状态/统计指标、生产者接线 |
| DP-OUT-02 | Kafka（含 SASL/TLS 配置）、Syslog（UDP/TCP/TLS）、JSON Lines | 其他目的地后续，SFTP/FTP 话单文件属 T28 |
| DP-OUT-03 | JSON 使用 T12 字段及类型 | CEF、LEEF、Protobuf 未实现 |
| DP-OUT-04 | 事件类型多路分发 | 策略过滤、采样由 T28 等上游处理 |
| DP-OUT-05 | 固定内存容量和基本错误计数 | 第 2 部分：本地溢出、断点续传与丢弃策略 |
| DP-OUT-06 | 对公共关联字段按 schema 输出 | T28 生成全局话单标识 |
| DP-OUT-07 | 单输出线程固定 PCAP 微基准 | 鲲鹏原生门禁与整机验收 |

已完成第 1 部分：Worker SPSC、输出线程、yyjson、文件、Syslog、Kafka 及以上自动化测试。下一步：本 PR 合入后启动 T25 第 2 部分，增加 ClickHouse RowBinary、磁盘溢出与断点续传、丢弃策略、IPFIX 和 T28 目的地插件接口。
