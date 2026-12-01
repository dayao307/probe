# T34：邮件协议解析（SMTP，含 SMTP/POP3/IMAP 共用核心）

本目录包含 SMTP 状态机和三种邮件协议共用的核心：会话池、行组装、事务表、认证话单、信头提取、
话单编码、PCAP 回放、单测、fuzz 与微基准。POP3、IMAP 状态机分别位于 `../pop3`、`../imap`，
三者编译为同一个静态库 `probe-dp-mail`。

## 设计决策

- **生命周期适配**：冻结的 `proto_parser` 只有 `parse/reset`，模块内 `struct mail_parser_entry`
  补充 `probe/session_init/gap/session_free/buffers`，由 `mail_parser_lookup(app_id)` 注册查询。
  app ID 采用 nDPI 6.0 协议号（POP3=2、SMTP=3、IMAP=4），见
  `docs/interface-change/T34-邮件解析器接线.md`。
- **固定内存**：`mail_worker_create` 在控制路径用 `rte_zmalloc_socket` 一次性分配会话池；
  每会话固定 33152 字节，热路径无动态分配、锁、系统调用或日志。池耗尽时标记流不可用并计数
  `pool_full`，后续报文返回 `PROTO_PARSE_LIMIT`。
- **流式行组装**：每方向一个 1024 字节行缓冲，数据可在任意字节切开；超长行截断并计数
  `long_lines`。内容分三种模式：命令行、点结尾多行（SMTP DATA、POP3 RETR/多行应答，处理透明点）、
  按字节计数（SMTP BDAT、IMAP 字面量 `{n}`/`{n+}`）。每轮循环至少消费 1 字节，无递归。
- **事务**：每会话最多 4 个并发事务（SMTP 流水线、IMAP 多封 FETCH），每事务 6144 字节字符串区
  （为状态字段预留 64 字节）。表满时最旧事务提前输出并计数 `evicted`。`txn_seq` 使用
  `dp_flow.cl2.txn_seq`，邮件与认证话单共用递增序号。
- **命令配对**：每会话 16 项命令队列，流水线中同事务连续 `RCPT` 合并为一项计数。队列满时新命令不入队并记为丢失，其后命令一并丢失直到队列排空，丢失命令的应答按顺序计为未配对，已入队命令的配对不错位。
- **BDAT 分块**：非末块结束时保留信头组装状态，下一块继续；块边界切开的信头行由下一块首行续接（若切在信头名中间，该信头丢失）。
- **输出时机**：SMTP 在 DATA/BDAT LAST 结束后的最终应答输出；MAIL FROM 或 DATA 被拒绝时以
  `complete` 输出拒绝应答（计数 `rejected`）；RSET/QUIT/新 MAIL 打断的事务以 `incomplete` 输出。
  POP3 在 RETR 多行应答结束时输出；IMAP 在 FETCH 对应 tag 的完成应答时输出。会话结束时冲刷剩余事务。
- **字段**：SMTP 发件人和收件人以信封 `MAIL FROM`/`RCPT TO` 为准，没有信封收件人时取信头 `To`；
  信头 `From/To/Cc/Subject/Message-ID/Date/X-Mailer` 支持折行，地址列表处理引号、注释、组名。
  主题和 X-Mailer 解码 RFC 2047 编码字（B/Q；UTF-8/US-ASCII 原样、ISO-8859-1 转 UTF-8，
  其他字符集保留原文），所有字符串非法 UTF-8 替换为 `?`。截断长度由 `struct mail_config` 配置，
  上限与 `schema/fields.yaml` 一致，截断时输出 `*_truncated`。
- **认证**：SMTP `AUTH`、POP3 `USER/APOP/AUTH`、IMAP `LOGIN/AUTHENTICATE` 生成独立 auth 话单。
  SASL 支持 PLAIN、LOGIN、CRAM-MD5、XOAUTH2、OAUTHBEARER 的用户名提取（含初始应答和续行）；
  口令、SASL 应答行和 `PASS` 命令不进入话单，也不推送到检测缓冲区。失败时输出服务器应答为失败原因。
- **STARTTLS**：SMTP `STARTTLS`→220、POP3 `STLS`→`+OK`、IMAP `STARTTLS`→tagged `OK`
  成功后输出 `mail_starttls=true` 的 `incomplete` 话单，冲刷其余事务并停止解析该会话后续字节。
- **gap**：命令模式下丢弃半行并从下一个 LF 重新同步，清空待应答队列；计数内容中小于剩余长度的
  gap 直接扣减，否则放弃会话并以 `gap` 状态冲刷。受影响事务的 `txn_state` 为 `gap`。
- **检测缓冲区**：通过 `detect_buf` 暴露 `<proto>.command/response/header/auth_user`
  （局部 ID 1..4，`entry->buffers[id - 1]`），经配置的 `inspect` 回调同步交付。
- **话单编码**：`mail_record_event`/`mail_auth_event` 生成 T28 `DP_EVENT_XDR` TLV；
  未提取到的字符串字段省略，`mail_attachments` 暂为空列表（第 2 部分填充）。

## 需求对照与限制

| 需求 | 实现 |
| --- | --- |
| DP-META-01 | SMTP/POP3/IMAP 识别后解析，三协议共用会话池 |
| DP-META-03 | 命令/应答配对、发件人/收件人/抄送/主题/Message-ID/Date/X-Mailer/认证用户名、STARTTLS |
| DP-META-04 / 3.16 | 每事务一条话单，带 `txn_seq/txn_state/resp_time_ms`；事务上限与提前输出；结束冲刷 |
| DP-FILE-01 | 第 2 部分：MIME 多层 multipart、Base64/QP 正文解码、附件还原钩子 |

已知限制：

- 不解析 MIME 结构，`mail_size` 为 DATA 去除透明点后的字节数、BDAT 累计字节数、IMAP
  `RFC822.SIZE`（缺省为字面量长度）或 POP3 RETR 内容字节数。
- IMAP 只将 `BODY[]`、`BODY[HEADER*]`、`BINARY[]`、`RFC822`、`RFC822.HEADER` 字面量视为邮件；
  `ENVELOPE` 等结构化响应不提取。`COMPRESS=DEFLATE` 后的数据不解码。
- 隐式 TLS 端口（465/993/995）不在本模块解析。
- `auth_proto` 的 `smtp/pop3/imap` 取值待 schema 变更（见接口变更申请）。
- 尚未接入 T30 注册表与 T40/T41 全局 buffer ID，当前通过 PCAP 回放和单测驱动。

## 验证与进度

- 单测：`test-smtp`（10 例）、`test-pop3`（4 例）、`test-imap`（3 例），覆盖逐字节切分与整段输入一致、
  认证不泄露口令、STARTTLS、拒绝、流水线事务淘汰、gap 重同步、BDAT、截断、会话池耗尽、编码字。
- PCAP 回归：`compare_mail.py` 覆盖 `tests/pcap/protocols/{smtp,pop3,imap}` 全部 21 个样本，
  RTC 与 pipeline3 输出与期望 JSONL 逐字段一致（15 条话单，173/173 字段，100%）。新增 6 个样本由
  `tests/pcap/gen/generate_mail.py` 合成（项目自有，含跨段乱序）。
- fuzz：`fuzz-mail` 首字节选择协议、方向、切分与 gap，0xff 切换方向；CI 冒烟 1000 次，
  另行连续运行 1 小时。
- 微基准 `bench-mail`（完整 SMTP 事务，8 包/轮）：

| 平台 | 单包耗时 | 单会话上下文 |
| --- | --- | --- |
| x86_64 | 125 ns/包 | 33152 B |
| aarch64 鲲鹏 920 | ARM_NS ns/包 | ARM_B B |

- 已完成：第 1 部分（命令与应答、发件人/收件人/主题/认证用户名、STARTTLS）。
- 未完成：MIME 解析、多层 multipart、Base64/QP 正文解码、附件还原钩子；T30/T40 接线。
- 下一步：T34 第 2 部分，在 `content_line`/信头结束后接入 MIME 流式解析，填充 `mail_attachments`
  并通过附件还原钩子交付 T37 文件还原。
