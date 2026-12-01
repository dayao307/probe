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
  每会话固定 40192 字节，热路径无动态分配、锁、系统调用或日志。池耗尽时标记流不可用并计数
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
- **MIME 与附件还原**：`mail_mime.c` 在三协议共用内容管线中执行流式 MIME 解析（无递归、固定 8 层嵌套栈），
  支持多层 `multipart/*`、`message/rfc822` 转发嵌套、跨任意字节与 BDAT 块切分的 boundary 匹配、
  Base64/Quoted-Printable 流式解码、RFC 2231 百分号与多段续接（`filename*0*`）、RFC 2047 编码字文件名与
  超长正文行（>1024 B 无换行）流式解码。解码后的文本正文经 `MAIL_BUF_BODY`（上限 `body_detect_max`，默认 64 KiB）
  交付检测；附件经同步 `mail_file_fn` 钩子（`MAIL_FILE_BEGIN/DATA/END`）交付下游文件还原，支持 `attach_max_bytes`
  （默认 64 MiB）与 `attach_limit`（最多 32 个）上限控制，在 gap、解码错误、超限或会话提前结束时保证 `BEGIN/END` 配对并置位相应标志，
  并在 `MAIL_FILE_END` 支持同步回填 `md5`/`sha256` 到 `mail_attachments` JSON 列表。
- **检测缓冲区**：通过 `detect_buf` 暴露 `<proto>.command/response/header/auth_user/body`
  （局部 ID 1..5，`entry->buffers[id - 1]`），经配置的 `inspect` 回调同步交付。
- **话单编码**：`mail_record_event`/`mail_auth_event` 生成 T28 `DP_EVENT_XDR` TLV；
  未提取到的字符串字段省略，`mail_attachments` 按 `schema/fields.yaml` 编码为 JSON 文本列表项
  （`name/size/mime/md5/sha256/file_id`），超限时输出 `mail_attachments_truncated`。

## 需求对照与限制

| 需求 | 实现 |
| --- | --- |
| DP-META-01 | SMTP/POP3/IMAP 识别后解析，三协议共用会话池 |
| DP-META-03 | 命令/应答配对、发件人/收件人/抄送/主题/Message-ID/Date/X-Mailer/认证用户名、STARTTLS |
| DP-META-04 / 3.16 | 每事务一条话单，带 `txn_seq/txn_state/resp_time_ms`；事务上限与提前输出；结束冲刷 |
| DP-FILE-01 | 多层 MIME multipart、`message/rfc822`、Base64/QP 解码、RFC 2231/2047 文件名、`mail_attachments` 与附件还原钩子 |

已知限制：

- `mail_size` 为 DATA 去除透明点后的字节数、BDAT 累计字节数、IMAP `RFC822.SIZE`（缺省为字面量长度）或 POP3 RETR 内容字节数。
- MIME 嵌套深度上限 8 层（超出层安全跳过并计数 `mime_depth_limit`）；单邮件最多记录 32 个附件元数据（超出置位 `mail_attachments_truncated`）；附件哈希由 T37 文件还原模块在 `MAIL_FILE_END` 回调回填，本解析器热路径不计算哈希。
- IMAP 只将 `BODY[]`、`BODY[HEADER*]`、`BINARY[]`、`RFC822`、`RFC822.HEADER` 字面量视为邮件（其中 `HEADER` 类只提取信头，不进入 MIME 正文解析）；
  `ENVELOPE` 等结构化响应不提取。`COMPRESS=DEFLATE` 后的数据不解码。
- 隐式 TLS 端口（465/993/995）不在本模块解析。
- `auth_proto` 的 `smtp/pop3/imap` 取值待 schema 变更（见接口变更申请）。
- 尚未接入 T30 注册表、T37 文件还原与 T40/T41 全局 buffer ID，当前通过 PCAP 回放和单测驱动。

## 验证与进度

- 单测：`test-smtp`（10 例）、`test-mime`（7 例）、`test-pop3`（4 例）、`test-imap`（3 例），覆盖逐字节切分与整段输入一致、
  多层 multipart、`message/rfc822`、Base64/QP、RFC 2231/2047 文件名、BDAT 跨块 boundary、超长正文行、深度/字节/数量上限、
  拒绝/gap/提前关闭配对、POP3/IMAP 附件、认证不泄露口令、STARTTLS、流水线事务淘汰、会话池耗尽。
- PCAP 回归：`compare_mail.py` 覆盖 `tests/pcap/protocols/{smtp,pop3,imap}` 全部 24 个样本（含新增 SMTP/POP3/IMAP MIME 样本），
  RTC 与 pipeline3 输出与期望 JSONL 逐字段一致。新增 9 个样本由
  `tests/pcap/gen/generate_mail.py` 合成（项目自有，含跨段乱序）。
- fuzz：`fuzz-mail` 首字节选择协议、方向、切分与 gap，0xff 切换方向，校验 `detect_buf` 与文件钩子 `BEGIN/DATA/END` 偏移与配对不变量；
  ASan+UBSan+libFuzzer 连续运行 76 万次零崩溃。
- 微基准 `bench-mail`（完整 SMTP 事务，8 包/轮）：

| 平台 | 单包耗时 | 单会话上下文 |
| --- | --- | --- |
| x86_64 | 139 ns/包 | 40192 B |
| aarch64 鲲鹏 920 | 281 ns/包 | 40192 B |

- 已完成：T34 第 1 部分（命令与应答、发件人/收件人/主题/认证用户名、STARTTLS）与第 2 部分（多层 MIME multipart、Base64/QP 解码、正文检测缓冲、附件还原钩子与 `mail_attachments`）。
- 未完成：T30 注册表接线、T37 文件还原对接、T40/T41 全局 buffer ID 注册（均属后续集成任务）。
- 下一步：T35（FTP/TFTP）及后续 T37/T40 接线。
