# T28：dp/xdr 话单框架与话单文件 sink

## 设计说明

### 第 1 部分：输出线程话单框架

Worker 继续由 flow / parse 阶段产生 T11 二进制事件，通过 T25 每 Worker SPSC
环提交；不增加 Worker 查表、序列化或内存分配。调用方每进程调用
`dp_xdr_identity_init` 一次，按输出通道创建 `dp_xdr`，并将 `dp_xdr_prepare`
注册到 T25 的 `config.prepare`。同一通道的目的地共用该实例的 boot_id 和
out_seq；准备器在输出线程生成一份不带换行的 JSON，交给文件 write 回调以及
T25 目的地。ClickHouse 用冻结的 T12 描述符投影 RowBinary，省略字段写入列类型
默认值；断连重试重放已编码行，不重新准备或发号。目的地失败各自计数，不回滚或
重新分配序号；无丢失时文件中全类型合计的序号连续。回调必须复制要保留的数据；
停产、排空并停止 T25 后才允许释放配置、通道或补充表。

- **标识**：会话 ID 为 `<device>-<boot>-<16位本地会话ID>`；最终会话记录尾缀
  为 `-session-0`，中间记录为 `-session-0-<interim_seq>`。非会话记录为
  `<session_id>-<record_type>-<txn_seq>`；提供不回绕的解析器侧事务计数器。
  同一通道从 1 开始顺序发号，刻意过滤、采样及构建失败不占号；交付失败后不复用号。
- **口径**：T22 的 `flow_worker_params.interim_delta` 在生成二进制事件时选择
  口径，默认累计；T28 透传六个包数/字节/载荷计数与 `counter_mode`。
- **补充**：单写者将地理 CIDR、资产 IP、内网 CIDR、账号 IP 及应用分类
  作为类型化行提交，加载复制并排序，发布后使用 T11 RCU、最多保留一个退役快照。
- **策略**：先按记录类型开关，再按网段、端口、应用、方向允许列表过滤；按会话 ID
  稳定哈希采样，告警、`alert_count > 0` 或二进制标志 `0x8000` 跳过采样；按 T12
  字段规则裁剪、UTF-8 边界截断与敏感掩码（`***` / `Kioq`）。
- **质量**：按类型统计已生成、已输出、禁用/过滤/采样、无效、序号耗尽和目的地失败，
  每 1000 条抽样统计协议关键字段填充率。

### 第 2 部分：话单文件 sink（`file_sink.h` / `file_sink.c`）

- **按类型分文件与命名（DP-XDR-09/10）**：15 种 `enum dp_xdr_kind` 各自维护
  独立当前打开文件，文件名格式为
  `<device_id>_<record_type>_<yyyyMMddHHmmss>_<seq6>.<ext>[.<comp>]`（UTC 时间，
  6 位单调序号避免同秒切分重名）。
- **格式与输出模板**：支持 JSON Lines（`jsonl`）与 CSV（`csv`）。无模板 JSONL
  走零 DOM 解析快路径，使用 256 KiB 用户态写缓冲合并 `write()` 系统调用；CSV
  首行写 `#schema_version=1.0.0`，次行写表头，随后按 RFC 4180 转义写数据行。
  可选按类型配置 `dp_xdr_template`，自定义字段顺序、字段名映射与 CSV 分隔符。
- **切分、原子改名与 `.ok` 清单**：按时间（默认 60 s，支持写时检查与周期
  `dp_xdr_file_sink_tick`）或大小（默认 64 MiB）切分。写入先落隐藏临时文件
  `.<final_name>.tmp`（压缩模式为 `.<final_name>.raw.tmp`），切分时刷缓冲并
  `fdatasync` 后原子 `rename` 为最终文件名；同步流式计算最终文件 SHA-256，
  原子生成同名 `<final_name>.ok` JSON 清单（含 `file`、`device_id`、`record_type`、
  `format`、`compression`、`schema_version`、`record_count`、`first_out_seq`、
  `last_out_seq`、`file_size`、`sha256`、`start_ts_ns`、`end_ts_ns`）。
- **独立压缩线程**：启用 `DP_XDR_COMP_GZIP` 或 `DP_XDR_COMP_ZSTD` 时启动独立
  `pthread` 压缩线程与有界队列（默认 64）。输出线程只提交原始临时文件路径即返回，
  队列满时不阻塞并计入 `compress_queue_full`；压缩线程在非隔离核完成流式压缩、
  最终文件 SHA-256 计算、原子改名与 `.ok` 生成。
- **目录容量上限**：配置 `max_dir_bytes` 后，每次文件落盘检查目录总字节数，
  超限时按最旧已完成文件依次淘汰（先删 `.ok` 再删数据文件，避免上传进程读到孤儿
  `.ok`），并累计 `evicted_files` / `evicted_bytes`。

## 设计决策与已知限制

- CSV 首行固定输出 `#schema_version=1.0.0`，次行输出列名表头，确保即使自定义
  模板未包含 `schema_version` 列，文件本身仍显式携带格式版本；`.ok` 中
  `record_count` 只计数据行。
- 无压缩时在输出线程刷写 256 KiB 缓冲时同步增量计算 SHA-256，避免切分时重读磁盘；
  压缩模式下由独立压缩线程对压缩后字节流计算 SHA-256，保证 `.ok` 中校验值与最终
  落盘文件一致。
- `libzstd` 为可选系统依赖（检测不到时自动关闭 zstd 编解码），`zlib` 与 OpenSSL
  EVP 为标准系统库。
- Avro / Protobuf 文件格式为 P1，未在本任务实现；主链装配与管理端汇总延续
  `docs/interface-change/T28-话单输出衔接.md`。

## 第三方依赖

- `yyjson`（0.10.0，MIT，动态链接，复用 T25）
- `OpenSSL`（>= 3.0，Apache-2.0，动态链接，SHA-256，复用 T25）
- `zlib`（系统库，zlib 宽松许可证，动态链接，gzip 压缩）
- `libzstd`（系统库，BSD-3-Clause，动态链接，可选 zstd 压缩）

## 需求对照与进度

| 需求 | 进度 |
|---|---|
| DP-XDR-01~04 | 已完成（第 1 部分） |
| DP-XDR-05/06/11 | 已完成（第 1 部分） |
| DP-XDR-07/08、DP-OUT-04、DP-META-02/03 | 已完成（第 1 部分） |
| DP-XDR-09/10 | 已完成（第 2 部分：JSONL/CSV、模板、时间/大小切分、原子改名、.ok 清单、独立 gzip/zstd 压缩线程、目录容量上限；上传见 `ctl/xdrup`） |
| DP-XDR-14 | 已完成输出端计数与关键字段抽样；管理端周期写 ClickHouse 待装配 |
| DP-XDR-12/13 | 单输出线程话单文件写入微基准在 x86 与鲲鹏均超过 10 万条/秒；全机 100G 线速待 T71 |

## 验证入口

- `meson test -C build/native xdr-unit xdr-file-sink-unit xdr-pcap-completeness`
- `build/native/dp/xdr/bench-xdr-file 100000`
- `build/fuzz/dp/xdr/fuzz-xdr -max_total_time=600 <可写种子目录>`

进度：T28 第 1、2 部分均已完成。
