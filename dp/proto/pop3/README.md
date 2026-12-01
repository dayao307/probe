# T34：POP3 解析

POP3 状态机源码位于本目录，与 SMTP、IMAP/POP3 共用 `../smtp` 下的邮件核心（会话池、行组装、
事务表、认证话单、信头提取、话单编码）并编译进静态库 `probe-dp-mail`。共用部分的设计、
内存和性能数据见 [../smtp/README.md](../smtp/README.md)。

## 设计决策

- RFC 1939/2449/5034/2595：`USER/PASS/APOP/AUTH`（含 `+ ` 续行）、`RETR`、`STLS`；`TOP/CAPA`、无参 `LIST/UIDL/AUTH` 的多行应答只跳过不建事务。`RETR` 成功后以首行 `+OK ...` 为 `mail_status`，点结尾多行内容结束时输出邮件话单，`-ERR` 计数 `rejected` 不输出。USER 被拒绝时输出失败认证话单。
- 口令、`PASS` 命令和 SASL 应答行不进入话单，也不推送到检测缓冲区。
- STARTTLS 成功后输出 `mail_starttls=true` 的 `incomplete` 话单并停止解析该会话后续字节。
- gap 后丢弃半行、清空待应答队列，从下一行重新同步；受影响事务为 `gap` 状态。

## 需求对照与限制

| 需求 | 实现 |
| --- | --- |
| DP-META-01 | POP3 命令与应答解析 |
| DP-META-03 | 发件人/收件人/抄送/主题/Message-ID/Date/X-Mailer、认证用户名、STARTTLS |
| DP-META-04 / 3.16 | 每事务一条话单，`txn_seq/txn_state/resp_time_ms`，事务上限、结束冲刷 |
| DP-FILE-01 | 共用核心提供多层 MIME multipart、Base64/QP 解码与附件还原钩子 |

已知限制：

- POP3 不区分 AUTHORIZATION/TRANSACTION 状态，命令按顺序与应答配对；流水线（RFC 2449 PIPELINING）同样适用。
- `TOP` 只返回部分信头时不建事务。
- 隐式 TLS 端口不解析；MIME 嵌套深度上限 8 层、附件元数据上限 32 个。

## 验证与进度

- 单测 `test-pop3` 与 `test-mime`（含 POP3 RETR 附件）；PCAP 回归覆盖 `tests/pcap/protocols/pop3` 全部 8 个样本（含 `mime.pcap`，RTC 与 pipeline3 逐字段一致）。
- 单会话上下文与单包耗时同 SMTP 共用核心：x86_64 40192 B、139 ns/包；鲲鹏 920 40192 B、281 ns/包（SMTP 事务基准）。
- 已完成：第 1 部分（命令与应答、字段提取、认证用户名、STARTTLS）与第 2 部分（MIME 与附件还原钩子）。
- 未完成：T30/T37/T40 接线（属后续集成任务）。
- 下一步：T35（FTP/TFTP）。
