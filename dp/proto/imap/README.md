# T34：IMAP 解析

IMAP 状态机源码位于本目录，与 SMTP、IMAP/POP3 共用 `../smtp` 下的邮件核心（会话池、行组装、
事务表、认证话单、信头提取、话单编码）并编译进静态库 `probe-dp-mail`。共用部分的设计、
内存和性能数据见 [../smtp/README.md](../smtp/README.md)。

## 设计决策

- RFC 3501/7888/4959：tag 表配对命令与 tagged 应答；`LOGIN` 用户名支持 atom、带转义的 quoted string 和字面量 `{n}`/`{n+}`；`AUTHENTICATE` 支持 SASL-IR 与 `+` 续行；`STARTTLS`。未标记 `* n FETCH` 中 `BODY[]`、`BODY[HEADER*]`、`BINARY[]`、`RFC822`、`RFC822.HEADER` 字面量建立事务并提取信头，`RFC822.SIZE` 作为 `mail_size`；对应 FETCH tag 的完成应答输出话单（文本为 `mail_status`），未完成的以 `incomplete` 冲刷。客户端/服务器其余字面量按字节跳过。客户端同步字面量 `{n}` 在收到服务器 `+` 续行许可后才计数，命令被 tagged 拒绝时取消；`{n+}` 立即计数。无 tag 的 FETCH 应答归属最早未完成的 FETCH 命令；同一 FETCH 的多个信头字面量逐段提取（地址去重），字面量之后的 `RFC822.SIZE` 也会读取；支持 `~{n}` literal8。
- 口令、`PASS` 命令和 SASL 应答行不进入话单，也不推送到检测缓冲区。
- STARTTLS 成功后输出 `mail_starttls=true` 的 `incomplete` 话单并停止解析该会话后续字节。
- gap 后丢弃半行、清空待应答队列，从下一行重新同步；受影响事务为 `gap` 状态。

## 需求对照与限制

| 需求 | 实现 |
| --- | --- |
| DP-META-01 | IMAP 命令与应答解析 |
| DP-META-03 | 发件人/收件人/抄送/主题/Message-ID/Date/X-Mailer、认证用户名、STARTTLS |
| DP-META-04 / 3.16 | 每事务一条话单，`txn_seq/txn_state/resp_time_ms`，事务上限、结束冲刷 |
| DP-FILE-01 | 第 2 部分：MIME 与附件还原钩子 |

已知限制：

- 同一 FETCH 应答中多个邮件数据项合并为一封邮件；`ENVELOPE`/`BODYSTRUCTURE` 不解析。
- IDLE/NOTIFY 推送的未标记应答只跳过；`COMPRESS=DEFLATE` 后的数据不解码。
- 不解析 MIME 结构；隐式 TLS 端口不解析。

## 验证与进度

- 单测 `test-imap`；PCAP 回归覆盖 `tests/pcap/protocols/imap` 全部样本（RTC 与 pipeline3 逐字段一致）。
- 单会话上下文与单包耗时同 SMTP 共用核心：x86_64 33152 B、125 ns/包；鲲鹏 920 ARM_B B、ARM_NS ns/包（SMTP 事务基准）。
- 已完成：第 1 部分命令与应答、字段提取、认证用户名、STARTTLS。
- 未完成：MIME、Base64/QP 正文解码、附件还原钩子（第 2 部分）；T30/T40 接线。
- 下一步：T34 第 2 部分。
