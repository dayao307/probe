# T33：TLS 解析器生命周期、检测和话单接线

## 原因

- 冻结的 `dp/include/proto_parser.h` 仅有 `parse/reset`；没有统一的协议注册表、
  流式探测、会话池初始化/销毁和检测缓冲区枚举接口。缺口通知沿用
  [T23 的申请](T23-重组缺口回调.md)。
- 证书过期需要 UTC 抓包时间；`pkt_meta.timestamp_tsc` 不是 UTC。
  自签名不能用 Subject/Issuer 名称相同代替签名验证，且密码库的验签不能放在 Worker 热路径。

## 建议和当前适配

- T30 建立统一注册表时接入 TLS 的 `tls_parser_registry`，由应用识别分配全局 app ID。
  会话归属核从有上限的 DPDK mempool 获取上下文，对 T23 交付的双向连续字节调用 `parse`，
  将缺口转给模块的 `gap`，在 FIN/RST/淘汰/停止/超时时调用 `session_free`。
  建议统一生命周期区分正常结束与超时，保留对现有 `parse/reset` 接口的兼容。
- 由接线层用抓包时钟锚点换算 UTC 并通过 `tls_session_time` 传入；
  不使用 Worker 内时钟系统调用。未知时间时不输出 `tls_cert_expired`。
- T40/T41 分配全局检测 buffer ID；目前 buffer ID 是本模块局部值，并通过名称查询
  `tls.sni`、`tls.ja3`（规则关键字 `ja3.hash` 可映射到此名称）、`tls.ja3s`、
  `tls.ja4` 以及 `tls.cert_*`。检测必须同步消费或复制到经队列交接的只读快照，不能借用
  下一个包仍可修改的会话内存。
- 话单回调应把记录和必要的叶证书 DER 同步复制到预分配的有界对象，再交给输出线程；
  在输出线程调用 `tls_cert_verify_signature`，随后用 `tls_event_encode` 生成 T28
  的 `DP_EVENT_XDR`。未完成验签时省略自签名字段，不将未知写成 false。
  PCAP 回放用固定槽验证这条链路；正式事件池、队列、输出线程和耗尽计数的装配需要接线。

涉及 T23、T30、T40/T41、T28，未修改任何冻结头文件或 schema。
