# dp/proto/http — HTTP/1.x 解析器（T31）

## 当前进度

| 分片 | 内容 | 状态 |
| --- | --- | --- |
| 第 1 部分（`feature/T31-part1`） | 请求/响应行与头部、字段提取、chunked、gzip/deflate 解压（限解压比与输出大小）、事务表与话单事件 | 已完成 |
| 第 2 部分（`feature/T31-part2`） | URL 多重解码与路径归一化（`http_uri_path`）、检测缓冲区 `http.*`、文件还原钩子接入、libFuzzer 与回归补全 | 未开始 |

## 设计说明

- **文件**：`http_parser.c`（状态机、事务表、字段）、`http_inflate.c`（解压槽位池）、
  `http_event.c`（事务 → `DP_EVENT_XDR` TLV）、`http_proto.c`（解析器接口适配）。
- **流式状态机**：每方向一个状态机（起始行 → 头部 → 定长体 / chunked（size 行、数据、CRLF、
  trailer）/ 读到关闭 → 下一消息），可在任意字节切开；跨包状态全部在 `struct http_session`。
  行累积缓冲 `HTTP_LINE_MAX`=2304 字节，超长行保留前缀并标记截断，剩余字节丢弃到行尾。
- **方向与角色**：默认 `PKT_DIR_C2S` 为请求方；若首条起始行是 `HTTP/1.x` 状态行则角色互换，
  容忍会话方向判反。
- **消息体长度**（RFC 9112 §6.3）：HEAD 请求、1xx/204/304 无体；CONNECT 2xx 与 101 之后两方向
  进入隧道停止解析；TE 末项为 chunked 则 chunked（与 CL 并存计异常，以 TE 为准）；请求的非
  chunked TE 或非法/冲突 CL 视为解析错误并重新同步；响应无长度时读到关闭。
- **事务表**：每会话最多 `HTTP_TXN_MAX`=8 个未完成事务（需求 3.16），满时最旧事务以
  `incomplete` 提前输出并计 `txn_evicted`。响应按顺序归属最旧事务，响应结束时输出话单；
  100 Continue 等临时响应不结束事务。`txn_seq` 写入 `flow->cl2.txn_seq`（无 flow 时用会话内
  计数），从 1 开始单调递增。会话结束（`http_session_end`）时读到关闭的响应按 complete 输出，
  其余按 `incomplete`（受缺口影响为 `gap`）冲刷。
- **字段存储**：请求字段写入 8 KiB 环形区（事务按 FIFO 释放），空间不足先提前输出更旧事务，
  仍不足则截断；响应字段（Content-Type/Location/Server）只需一份，因为同一时刻只解析一个响应。
  `http_auth_user` 取 Basic 解码后冒号前部分或 Digest `username`，**不保存口令**。
- **截断**：`http_config.field_max[]` 可配置，0 取默认（URI/UA/Referer/Cookie 2048，其余取
  schema `max_len`），并夹到 schema `max_len` 与存储上限；截断时输出 `*_truncated=true`。
- **解压**：Content-Encoding 支持单层 `gzip`/`x-gzip`/`deflate`（首字节判别 zlib 封装或裸
  deflate），叠加或其他编码（br、zstd）计 `unsupported_encoding` 且不解码。每 Worker 预分配
  `HTTP_INFLATE_SLOTS`=16 个槽位，每槽 96 KiB 固定内存区，zlib 的 `zalloc` 从中 bump 分配，
  热路径无 malloc；槽位耗尽计 `decomp_no_slot`。**防解压炸弹**：每消息输出不超过
  `max_output`（默认 8 MiB，上限 64 MiB），且累计输出不超过 `输入 × max_ratio + 4096`
  （默认比 100）；超限截断输出、停止解码、计 `decomp_limit` 并在消息体结束分片带
  `HTTP_BODY_F_LIMIT`。单次调用的 inflate 循环次数上限为 `max_output / 16 KiB + 4`。
- **文件还原钩子（基础）**：`http_config.body` 回调按序收到消息体分片（已解压数据带
  `HTTP_BODY_F_DECODED`），消息结束发送 `HTTP_BODY_F_END`（含 LIMIT/GAP/ERROR 标志），第 2
  部分 / T44 在此基础上接文件还原。
- **缺口**：定长体或 chunk 数据内的缺口直接跳过（事务记 `gap`，停止解码）；其他位置的缺口
  放弃当前消息并进入重新同步，只接受已知方法或 `HTTP/1.` 开头的行，最多扫描 64 KiB，
  失败后放弃本方向（`resync_fail`）。
- **输出**：`http_txn_encode()` 按 `schema/gen` 字段 ID 编码 `DP_EVENT_XDR` 事件（`record_type=http`），
  可直接交给 T25 `dp_output_serialize()`；回归工具即走这条路径输出 JSON。

## 设计决策（文档未明确处）

1. `http_req_body_len`/`http_resp_body_len` 统计传输解码（去 chunked）后、内容解码前的字节数。
2. `http_version` 取请求行版本；只有响应的孤立事务取状态行版本。
3. 重复的 Host/UA 等头部保留第一个并计异常；obs-fold 续行忽略并计异常。
4. 无请求的孤立响应（会话中途开始抓包）生成 `has_request=false` 的事务并计 `orphan_responses`。
5. 未取得解压槽位的压缩体不向 body 回调交付原始压缩数据，避免下游把压缩字节当明文检测。
6. `HTTP_APP_PROTO_ID` 暂用 nDPI `NDPI_PROTOCOL_HTTP`=7，T30 注册表落地后以其为准。

## 资源与性能

| 指标 | 值 |
| --- | --- |
| 单会话上下文 `sizeof(struct http_session)` | x86_64 19,864 字节；鲲鹏 920 19,880 字节 |
| 每 Worker 解压池 | 16 × 96 KiB + 16 KiB 输出块 ≈ 1.55 MiB |
| 微基准 `bench-proto-http`（x86，请求 + 16 KiB gzip chunked 响应，1460 B 分段） | 约 2.1 µs/包、0.90 Gbps（含每会话 inflateInit 与解压） |
| 微基准 `bench-proto-http`（鲲鹏 920，同场景，系统 zlib 1.2.13 回退） | 约 6.9 µs/包、0.28 Gbps |

## 解析器接口对照

冻结的 `proto_parser` 只有 parse/reset：`http_proto_parser` 实现这两个回调，可直接
`proto_parser_run()`；`http_parser_ops` 提供 probe、session_init、gap、session_free、
session_size。`buffers` 与注册表见 [T31 接口变更申请](../../../docs/interface-change/T31-解析器扩展回调.md)。

## 需求编号对照

| 需求 | 实现 |
| --- | --- |
| DP-META-01（HTTP 字段，附录 A.4） | method/host/uri/version/status/UA/referer/XFF/cookie/请求与响应 Content-Type/体长度/location/server/auth_user |
| DP-META-03（长字段截断可配置） | `field_max[]` + `*_truncated` |
| 3.16 话单生成规则 | 每事务一条、`txn_seq`/`txn_state`、会话结束冲刷、事务表上限 8 与提前输出计数 |
| 3.7 解码（chunked、gzip/deflate） | 状态机内 chunked；zlib-ng 流式解压 + 解压比与输出上限 |
| DP-META-02 URL 解码/路径归一化、3.10 检测缓冲区 `http.*` | 第 2 部分 |

## 依赖

| 名称 | 版本 | 许可证 | 链接方式 |
| --- | --- | --- | --- |
| zlib-ng（原生 API，`-DHTTP_USE_ZLIB_NG`） | 2.2.4（`/opt/probe-deps`） | Zlib | 动态链接 |
| zlib（zlib-ng 缺失时退回） | 系统（x86 1.2.11 / openEuler 1.2.13） | Zlib | 动态链接 |

Zlib 许可证是宽松许可，但不在 `DEPENDENCIES.yaml` 的白名单里（`dp/xdr` 已在用系统 zlib，同样未登记），
需要评审确认后再登记。

## 测试

- `test-proto-http`（cmocka，12 组）：keep-alive、逐字节切分、gzip/x-gzip/zlib/裸 deflate（含 chunked）、
  解压炸弹（16 MiB 零）、事务表淘汰与会话冲刷、HEAD/100/304/CONNECT 隧道、缺口跳过与重新同步、
  截断与 Basic/Digest 用户名、走私类异常、接口适配与事件编码、孤立响应与读到关闭。
- `proto-http-pcap`：`tests/pcap/protocols/http-1x/` 全部 12 个样本（5 个 T13 样本、1 个 T30 样本、6 个 T31 构造样本，
  生成脚本 `tests/pcap/gen/make_http.py`），期望在 `tests/pcap/expected/protocols/http-1x/app/`，
  逐字段比较，要求准确率 ≥ 99%（当前 100%）。
- `fuzz-http`：`tools/ci_local.sh` 冒烟 1000 次；本地 120 秒 313 万次无崩溃。1 小时长跑与语料扩充在第 2 部分完成。

## 已知限制

- HTTP/0.9、HTTP/2 不解析；多层 Content-Encoding 及 br/zstd 不解码。
- 重新同步可能被消息体中恰好像起始行的内容误导（只在缺口之后生效）。
- 解压在缺口后停止，缺口之后的压缩数据不再还原。
- `resp_time_ms` 依赖调用方提供的 TSC 与 `tsc_hz`；超时（`timeout`）状态由会话老化路径
  在接入阶段框架后产生，本模块只提供 `http_session_end`。
- 解析阶段（dp_stage）装配依赖 T30 注册表，当前以库形式提供。

## 下一步

T31 第 2 部分（`feature/T31-part2`）：URL 多重解码与路径归一化（抗逃逸）、`http.*` 检测缓冲区、
文件还原钩子接入、fuzz 1 小时长跑与回归补全。
