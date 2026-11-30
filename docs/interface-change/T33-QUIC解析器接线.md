# T33 第 2 部分：QUIC Initial 解析器接线申请

## 原因

T11 冻结的 `proto_parser.parse()` 不区分 TCP 字节流和完整 UDP 数据报，
也没有 Worker 级工作区初始化或解析器注册/会话生命周期接口。QUIC 的
合包边界来自 UDP，不能按 TCP 流拼接；RFC 9001 Initial 密钥派生还需要
客户端方向和第一个可验证的客户端 Initial。

## 建议

- 分发层保留 UDP 数据报边界，提供会话方向与时间，按应用归类注册 QUIC 解析器。
- 生命周期适配支持每 Worker 冷路径建立/释放独占解密工作区，按套接配置
  固定大小的 QUIC 会话池，最后一个在途包处理后再关闭/回收会话。
- 为 `quic.sni` 分配全局检测缓冲区 ID；ALPN 是客户端提议列表，走 QUIC
  话单 TLV。补齐生产话单公共字段的装配。

## 影响范围

分发与会话管理、检测缓冲区注册、话单输出装配。过渡实现用
`quic_parser_registry`、`quic_worker_create()`、`quic_detect_sni()`
和 `quic_event_encode()`，未修改 `dp/include/` 或 `schema/`。
