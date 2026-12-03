# T3A HTTP/2 解析器接线

## 原因

冻结的 `proto_parser` 只有 `parse/reset`；重组缺口、检测回调、事务冲刷和
解析器跨阶段分发不能单靠该结构表达。HTTP/2 检测必须逐流交付：一个重组片段
可能结束多个头块或携带多个流的 DATA，不可只读取最后一组快照。
`schema/fields.yaml` 的 HTTP 话单没有单独的声明 Content-Length 字段。

## 建议

1. 沿用 T31 扩展回调申请：统一注册表登记 HTTP/2（nDPI 349），独立于 HTTP/1.x
   识别但复用 `http.*` buffer ID。h2c Upgrade 由分发器在收到完整 Upgrade 请求时
   优先于 HTTP/1.x 匹配；TLS 解密后的明文由上游标记并交付。
2. 在 T23 回调中交付顺序数据和 gap；从本 Worker 固定池取得 `session_size`，并在
   FIN/RST、超时和淘汰时通知解析器冲刷，再归还池。T28 接收 `http2_encode` 的
   HTTP TLV，T40/T41 同步消费带 `txn_seq` 的检测缓冲区。
3. 如需输出单独的声明长度，评审后在 HTTP 话单中增设可选请求/响应 Content-Length；
   现行 `http_*_body_len` 保留其实际观察字节数语义，不复用。

## 影响及当前过渡

涉及 T22/T23/T28/T30/T40/T41；不修改冻结接口。当前用 `http2_registry`、
`http2_parser_ops`、只消费顺序数据的 `http2_stage` 及模块内事务视图适配，
声明长度可通过视图和可选头部 JSON 读取。生产分发、重组生命周期和话单装配
须在接口评审后接入。
