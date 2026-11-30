# T32：DNS 解析器

## 设计决策

- UDP 每个数据报携带一条 DNS 消息；UDP 阶段只处理已解码且完整的候选报文（端口 53 或应用 ID 为 DNS）。多段 mbuf 读到 Worker 的预分配缓冲区。TCP 由 T23 连续流喂入；两个方向各自维护前缀、已读长度和最多 65535 B 的缓冲，前缀可在两包间切开，一个片段也可携带多个消息。完整消息直接读入，不复制到会话缓冲。缺口或无效短前缀后不盲猜字节流边界，冲刷后放弃该 TCP 会话。
- 遵循 RFC 1035 §4.1.4，把“向前引用”理解为引用**同一 DNS 消息中此前出现的低地址偏移**（不包含 TCP 前缀）。拒绝自指、指向更高地址、指向头部、越界和超过 32 次跳转的链；每跳收紧读取上界。限制展开名为 255 B、每消息问题和 RR 合计为 4096 项。不把标点和非打印字节误作标签分隔符，使用十进制转义。
- 每个流只由一个解析 Worker 独占。UDP/TCP 分别预分配 NUMA 本地固定池；默认 1024 UDP、64 TCP，会话上限可配。池用尽计数；UDP 可在后续报文重试，TCP 因丢失 framing 放弃到流关闭。解析、计时、释放流不分配、不打印、不加锁，模块不修改 Flow CL2 以外的字段。下游回调必须同步、非重入、非阻塞，不能保留借用指针。
- 请求用 ID、方向、操作码、首个问题的类型/类别/完整展开名配对；仅 DNS ASCII 大小写不敏感。话单保留请求的大小写。无问题的请求（如仅含 EDNS COOKIE 的查询）保留空问题字段；无问题的响应优先配对空问题请求，否则仅在 ID/方向/操作码唯一时配对。其它未匹配响应只计数。重传保留首次时间，不重开超时窗口。超时默认 3 秒，从完整请求可见时开始；响应时延也在完整消息边界计算。每流 8 个待应答事务，满时输出最旧事务（`incomplete`）并计数；关闭 FLUSH 未过期事务，已过期输出 `timeout` / `dns_unanswered`。TCP 缺口未过期事务为 `gap`。事务序号从 1 开始、不回绕。
- 默认最多输出 32 个应答和 32 个 IP（分别计数）；域名文本 253 B、单项 RDATA 文本 1024 B，均可配。截断不改变配对键。A/AAAA、CNAME、NS、PTR、MX、SOA、TXT/SPF、HINFO、AFSDB、RT、KX、SRV、DNAME、NAPTR、CAA、URI、SVCB/HTTPS、DS/CDS、DNSKEY/CDNSKEY、RRSIG、SSHFP、TLSA/SMIMEA 解析为文本；OPT 校验选项边界并合并扩展 RCODE；未专门解释的 RR 保留 RFC 3597 风格十六进制数据。SVCB 参数及 DNSSEC 二进制部分用十六进制保留，不验证签名。只输出 Answer 区，Authority 和 Additional 用于边界校验及 EDNS，不加入 `dns_answers`。
- `dns_parser_lookup` 注册 T11 的 `parse/reset`，模块内补齐 `probe/session_init/gap/session_free/buffers`。通过 T11 `detect_buf` 暴露 `dns.query`；按 T12 将 `dns_answers` 编作字符串列表，每项为包含 `type/data/ttl` 的 JSON 文本。调用方以预分配缓冲区编码 `DP_EVENT_XDR` 和提交到 T25 输出队列；`ts_ns` 由装配层从包时间转换，T28 补充通用标识和输出序号。输出拒绝计入 `output_dropped`。
- 鲲鹏 920 的 openEuler GCC 12.3.1 将 T28 `dp/xdr/file_sink.c` 的同对象路径格式化报为 `-Werror=restrict`。同步 main 后沿用上游的兼容修复：先在独立栈缓冲区格式化，再按已校验的长度复制；文件命名、查重、切分和压缩流程不变。

## 需求对照与限制

| 需求 | 实现 |
|---|---|
| DP-META-01/03，附录 A.4 | UDP/TCP DNS 元数据，T12 字段、应答 TTL、可配置截断及标记 |
| DP-IDS-04 | `dns.query` 检测回调 |
| DP-XDR-01/02/03/05 | 按事务编码并关联流；超时、淘汰、缺口、关闭发出话单 |
| DP-SEC-02 | 有界名称展开/流读取，cmocka、RTC/三级 pipeline 回归及 ASan/UBSan libFuzzer |

- DoT/DoH 解密、mDNS 多播、AXFR/IXFR 多应答序列、DNSSEC 签名验证不在本次范围。多问题消息可以遍历，但只输出、匹配首个问题。流中间接入时不保证 TCP framing 可恢复。
- 定时器每次最多扫描 256 个会话槽；装配层须保证完整轮巡周期符合话单延迟预算。后续包到达时也检查该流的超时。只有关闭事件在流回收前交给解析 Worker，才能保证关闭冲刷。跨核 stream/gap/close 与全局检测缓冲区注册待主链装配，详见 [接口申请](../../../docs/interface-change/T32-DNS解析器接入.md)。
- 没有新增第三方依赖；PCAP 来自 T13 项目自有样本和 `tests/pcap/gen/generate_dns.py` 合成（RFC 保留地址，无生产流量）。回归以这 6 个样本为基准，不将合成数据的通过率外推到现网。

## 验证与进度

```sh
meson test -C build/native dns-unit dns-pcap-regression --print-errorlogs
build/native/dp/proto/dns/bench-dns
python3 tests/pcap/gen/generate_dns.py --fuzz-corpus build/fuzz/dns-corpus
build/fuzz/dp/proto/dns/fuzz-dns -max_total_time=3600 -max_len=65538 build/fuzz/dns-corpus
```

- 已完成：模块、适配接口、单测、PCAP 回归、libFuzzer 和微基准；6 个样本、7 条事务、121/121 字段吻合（RTC、三级 pipeline 各自独立比对）。
- x86_64 微基准：**175.09 ns/包**（同步 main 后的门禁测量）；单会话固定上下文 **UDP 2368 B / TCP 133504 B**（不含通用 `dp_flow` 与共享 Worker 暂存区）。重复处理内存中的 UDP 查询及其单个 A 应答，包含解析、配对、话单视图构建，不含 EAL 收包、跨核调度、事件编码或 I/O。
- 鲲鹏 920（aarch64）同一微基准：**224.20 ns/包**；单会话固定上下文 **UDP 2432 B / TCP 133632 B**。原生门禁 25 通过、4 跳过、0 失败；因 `atmoz/sftp:alpine` 只有 amd64 镜像，以 `XDRUP_SKIP_DOCKER=1` 跳过 Docker SFTP 测试，x86 已覆盖。
- cmocka + PCAP 运行覆盖 DNS 生产源码 595/759 行（78.39%，gcov）。
- 长时模糊测试：libFuzzer 运行 3601 秒、执行 58,120,895 次，无崩溃或 ASan/UBSan 报错。
- 未完成：接入生产主链；解析器全局接线按接口变更申请处理。
- 下一步：T33 第 1 部分（TLS 与 QUIC）。
