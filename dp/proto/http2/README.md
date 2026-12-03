# T3A HTTP/2 流式解析

解析明文 HTTP/2：支持 prior knowledge（连接前言）、历史 h2c Upgrade（RFC 7540），
以及上游解密后从连接前言开始交付的双向数据。不做 TLS 解密。

## 设计决策

- 帧状态按方向保存。逐字节切分可跨前言、帧头、SETTINGS 元组、填充和 HPACK
  表示；HEADERS、PUSH_PROMISE、CONTINUATION 拼为一个有界块。DATA 直接处理分片，
  不按帧长缓存；扣除填充。支持 RST_STREAM、GOAWAY、1xx 后的最终响应及尾部头。
- HPACK 按 RFC 7541 独立实现整数、静态表、逐方向动态表与 Huffman（树来自附录 B；
  校验 EOS 和填充）。SETTINGS 按顺序等待对向 ACK，避免把还在传输的帧按新值解析。
  表收缩须在下一块开始时更新，且须先同步最小限制；Upgrade 的 HTTP2-Settings 由
  101 隐式确认。协商后若编码端选择的动态表超过本地 4 KiB，则计数并放弃解析。
- 固定 8 个活动流；以观察到的事务起始顺序分配 `txn_seq`。容量满时按最旧序号
  提前输出 `incomplete`，其后不重用该 stream ID，但继续解码该方向的 HPACK。
  两端 END_STREAM 后正常输出；重置、未结束的流关闭时冲刷，超时调用方可指定
  `timeout`。TCP 缺口后不能可靠恢复 HPACK，因此将所有未结束流标记 `gap` 并
  停止解析。压缩/协议帧错误也采用安全放弃，和真实 TCP 缺口分别计数。
- 复用 T31 的 XDR TLV、URI 解码/路径归一化、`http.*` 检测 ID 和 Worker 解压池。
  可选请求体前缀、双向头部 JSON 默认关闭；JSON/通用头检测不交付认证或 Cookie 原文。
  认证字段只输出 Basic/Digest 用户名。XDR 字符串校验 UTF-8，非法字节用 `?` 代替，
  检测原始 URI 不改写。字段截断上限可配，不超过字段字典和固定存储。
- 头块限制为线上 HPACK 编码字节 16 KiB、解码后的头字段列表 64 KiB。会话不做动态分配，
  由调用方的固定池提供；可选 gzip/deflate 使用 Worker 启动时分配的 T31 解压槽，
  保留解码前长度、输出解码后的体缓冲区。槽耗尽、解压越限或不支持的内容编码保留
  元数据和原始长度并计数，不把压缩体当作已解码数据交给检测引擎。热路径无日志、
  系统调用或锁。
- `http2_registry` 适配冻结的 `proto_parser`。扩展回调见 `http2_parser_ops`。
  检测消费者应使用带 `txn_seq` 的同步回调（一次输入可能命中多个流），
  `buffers()` 只提供本方向最近一个头部快照。样本回放在同一解析阶段中检查 TCP
  序号及 FIN，通过 RTC 与 pipeline3 调度；生产解析消费 T23 重组的顺序数据。

## 已知限制

- 不识别中途开始（没有连接前言或 Upgrade 请求）的抓包，不支持 HTTP/1.1 chunked
  Upgrade 请求体，不递归解析 CONNECT 隧道。不做 HTTP/2 流控合规校验或 TLS 解密。
- 声明的 Content-Length 可通过模块局部视图或可选头部 JSON 读取；冻结 schema 的
  `http_*_body_len` 只记实际观察到的 DATA 数据字节。未接入 T44 文件还原，
  不输出 `http_file_ids`。不把 GBK 字符串转换成 UTF-8。
- 全局注册表、T23 生产分流及 T28/T40/T41 接线见
  [接口变更申请](../../../docs/interface-change/T3A-HTTP2解析器接线.md)。
  未修改 `dp/include/` 或 `schema/`。无新增第三方依赖。

## 需求对照

| 需求 | 实现 |
|---|---|
| DP-META-01/03 | HTTP/2 头部、流复用、DATA 字节计数、字段截断 |
| DP-META-02/04 | 可选头/请求体、URI 多重解码、认证 Base64、T31 gzip/deflate |
| DP-XDR-01/02/03/05、附录 A.4 | 每流 `http` 事务（版本 `2`）、会话关联与事务序号、结束/缺口/淘汰冲刷 |
| DP-IDS / T11 | 同步 `http.*` 检测视图，不直接调用正则库 |
| DP-SEC-02 | cmocka、ASan/UBSan 构建、libFuzzer 与双调度合成 PCAP |

## 验证、内存与耗时

三个自造样本由 `tests/pcap/gen/generate_http2.py` 生成；只有 Huffman authority
采用 RFC 7541 C.4.1 的公开测试向量。每个样本都有通用 `.pcap.jsonl` 和协议
`.http2.jsonl` 基线。x86_64 的 RTC 与 pipeline3 均为 **4 条话单，60/60 字段
匹配（100%）**。准确率只代表该回归样本集。

`tools/ci_local.sh` 全量门禁：

| 平台 | 提交 | 通过 / 跳过 / 失败 | 退出码 | 日志 |
|---|---|---|---|---|
| x86_64 | `df2009f` | 33 / 5 / 0 | 0 | `build/logs/ci-local-20261203-082810.log` |
| 鲲鹏 79 原生 | `9a3b32e` | 32 / 3 / 0 | 0 | `/home/probe-t3a/build/logs/ci-local-20261203-163746.log` |

鲲鹏跳过 aarch64 Meson configure（原生构建已覆盖）、T71 热路径性能基准和
Suricata 夜间对照。cmocka 与双调度回归覆盖模块实现的 **1129/1352 行（83.51%）**。
x86_64 `fuzz-http2` 连续运行一小时（`build/logs/t3a-fuzz-1h.log`），
退出码 0，无崩溃或 ASan/UBSan 报错：

```text
Done 213689449 runs in 3601 second(s)
```

`sizeof(struct http2_session)` 在 x86_64 为 **342080 B**，在鲲鹏 79 为 **342144 B**。微基准
`build/native/dp/proto/http2/bench-http2` 重放前言、双向 SETTINGS、
Huffman 请求和响应（一组 5 个输入片段），包含事务回调，不含 DPDK 收包及 JSONL
序列化；x86_64 门禁实测 **92.4 ns/包**，鲲鹏 79 实测 **226.4 ns/包**。可选 T31 解压池为独立的每 Worker 内存，
不是每会话开销。

```sh
meson test -C build/native http2-unit http2-pcap-regression --print-errorlogs
tools/ci_local.sh
python3 tests/pcap/gen/generate_http2.py --fuzz-corpus build/fuzz/corpus-http2-1h
build/fuzz/dp/proto/http2/fuzz-http2 -max_total_time=3600 build/fuzz/corpus-http2-1h
```

## 进度

- 已完成：有界流式分帧、HPACK（含 Huffman/动态表）、明文双入口、并发流话单、
  检测缓冲区，及 cmocka、双调度回归、双架构门禁、一小时 libFuzzer 和微基准。
- 未完成：生产分发接线待接口评审。
- 下一步：T3A 合入后开始 T40 规则解析器第 1 部分，
  见 [开发提示词](../../../docs/AI开发提示词.md#t40-规则解析器)。
