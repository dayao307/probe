# SMB2/3 解析模块（T36）

本目录实现 SMB2/3 协议解析，当前完成第 1 部分：NetBIOS 会话头、SMB2/3 协商、Session Setup
（NTLMSSP 提取用户名/域/主机名）与 Tree Connect。依据 MS-SMB2、MS-NLMP 及 RFC 1002 公开规范独立实现。

## 设计决策

- **生命周期适配**：冻结的 `proto_parser.h` 只有 `parse/reset`。模块内 `smb_parser_registry` 补齐
  `probe / session_init / gap / session_free / buffers`；`reset` 映射到 `smb_gap`。详见
  [接口变更申请](../../../docs/interface-change/T36-SMB解析器接线.md)。
- **固定上下文**：`struct smb_session` 从 Worker 私有 DPDK mempool 分配（`RTE_MEMPOOL_F_SP_PUT |
  SC_GET`），x86_64 为 **24896 B**。池满时 `session_full` 计数并放弃本会话解析。热字段集中在首个
  缓存行，结构体 `__rte_cache_aligned`；不跨核共享，无原子变量。
- **流式分帧**：每方向一个 4 字节 NetBIOS 头状态机，支持 0x00 会话消息及 0x81–0x85（139 端口会话
  请求/应答/保活，按长度跳过）。每条消息只缓存前 `SMB_MSG_MAX`（8192 B）字节，前缀收齐后立即解析，
  其余字节按长度跳过并计 `msg_oversize`。每轮至少消费 1 字节，循环次数不超过输入长度。
- **重同步**：非法 NetBIOS 类型或 `gap()` 后进入重同步，在当前数据块内查找“`00 len24` + SMB 魔数”且
  长度 ≥ 64 的位置；跨数据块拆开的头部会被丢弃，等待下一条消息。`gap()` 先把未完成事务以
  `txn_state=gap` 输出。
- **复合请求**：按 `NextCommand` 逐条处理，最多 `SMB_CHAIN_MAX`（16）条；偏移必须 8 字节对齐且
  前进，否则停止。
- **请求/应答配对**：按 Flags 的 SERVER_TO_REDIR 位而非 TCP 方向区分；以 MessageId 在每会话
  `SMB_TXN_MAX`（4）槽事务表中配对。只有 Session Setup 与 Tree Connect 建立事务；表满时最旧事务以
  `incomplete` 提前输出并计 `txn_full`。异步 `STATUS_PENDING` 中间应答被忽略。
- **多轮登录**：`STATUS_MORE_PROCESSING_REQUIRED` 时保留事务，下一轮 Session Setup 请求（同一
  SessionId）复用同一事务；最终应答时输出 `login` 话单，`resp_time_ms` 取最后一轮请求到最终应答。
- **NTLMSSP**：在安全缓冲区内线性查找 `NTLMSSP\0` 签名（兼容 SPNEGO 封装与裸 NTLMSSP），只解析
  AUTHENTICATE（Type 3）。Domain/User/Workstation 的 offset/length 均以 NTLMSSP 消息长度校验；
  `NEGOTIATE_UNICODE` 时 UTF-16LE 转 UTF-8（非法代理对替换为 U+FFFD，按完整字符截断），否则把 OEM 字节按
  Latin-1 转 UTF-8（保证输出为合法 UTF-8）。Kerberos 登录无 NTLMSSP，只输出状态与版本。
- **身份继承**：成功登录的身份按 SessionId 保存一份；同 SessionId 的 `tree_connect` 话单携带
  `smb_user/smb_domain/smb_host`。
- **版本**：取 Negotiate 应答的 DialectRevision；0x0202/0x0210/0x0300/0x0302/0x0311 分别输出
  `2.0.2/2.1/3.0/3.0.2/3.1.1`，SMB1 升级时的 0x02FF 输出 `2.x`，其它值不输出。
- **SMB3 加密**：不解密。`smb_encrypted` 来自 Session Setup 应答 `SESSION_FLAG_ENCRYPT_DATA` 或
  Tree Connect 应答 `SHAREFLAG_ENCRYPT_DATA`。Transform（0xFD）消息只计 `encrypted_msgs` 并记录
  SessionId；若会话结束时尚无 `smb_encrypted=true` 的话单，补一条只有元数据的 `login`
  （`txn_state` 为结束状态）。压缩 Transform（0xFC）与 SMB1（0xFF）只计数。
- **状态码**：`smb_status` 输出 `0x%08X` 形式的 NTSTATUS（如 `0xC000006D`）。
- **检测缓冲区**：模块内 ID `SMB_BUF_USER/DOMAIN/HOST/SHARE`（0x3601–0x3604），同步回调
  `smb_config.inspect`，数据指向临时记录；无 malloc、锁、系统调用或日志。
- **截断**：`smb_config.user_limit/domain_limit/host_limit/share_limit` 可配置，上限为 schema
  的 256/256/256/1024 B；截断时输出 `*_truncated=true`。

## 与需求对照

| 需求 | 实现 |
| --- | --- |
| DP-META-01 SMB 字段（需求 3.7 / 附录 A.4） | `smb_version/event/user/domain/host/share/status/encrypted`、`resp_time_ms` |
| 3.16 话单生成规则 | 登录在 Session Setup 应答输出，Tree Connect 在应答输出；`txn_seq`、`txn_state`；结束冲刷；事务表上限 |
| 解析器统一要求 | 模块注册表、固定上下文、任意切分、gap 重同步、`detect_buf`、可配置截断 |
| 补充说明：SMB3 加密 | 只记录元数据，不解密 |
| DP-FILE-01 文件还原 | 第 2 部分（Create/Read/Write/Close 与 FileId+偏移拼接） |

## 验证与开销

- `meson test -C build/native smb-unit smb-pcap-regression --print-errorlogs`：8 组 cmocka 用例覆盖
  逐字节切分、多轮登录、重新发起登录、异步中间应答、事务表满、gap 重同步、非法帧、加密元数据、超长消息、自引用复合
  链、UTF-16 代理对及截断；PCAP 回归覆盖 `tests/pcap/protocols/smb-cifs` 全部 8 个样本，RTC 与
  pipeline3 使用同一基线逐字段比较（关键字段 100%）。
- 3 个新增样本（NTLM 登录与复合 Tree Connect、139 端口 NetBIOS 登录失败、SMB3 加密）由
  `tests/pcap/gen/generate_smb.py` 合成，来源与许可证见 MANIFEST。原有 5 个 `sample-0N` 只有无
  NetBIOS 头的占位帧，期望为无话单。
- `build/native/dp/proto/smb/bench-smb`：x86_64 上下文 **24896 B**；Tree Connect 请求/应答
  **27.1 ns/包**，大 Read 应答跳过路径 **5.3 ns/包**（x86_64 VM）；鲲鹏 920 上下文 24960 B，
  分别为 **87.0 / 12.3 ns/包**（均不含解码、重组及输出）。1 小时 fuzz 执行 81,666,644 次，无报错。
- `build/fuzz/dp/proto/smb/fuzz-smb`：libFuzzer + ASan/UBSan，输入按 `[方向/缺口][长度][数据]`
  任意切分，校验话单编码与 `detect_buf` 不变量。`generate_smb.py --fuzz-corpus DIR` 生成种子。
- 未新增第三方依赖；不复制或链接 GPL 代码。

## 已知限制

- 只保存一个已认证身份；同一连接上多个 SessionId 交替时，后登录者覆盖前者。
- 超过 8192 B 的 Session Setup 安全缓冲区只解析前缀；跨数据块拆开的消息头在重同步时会丢一条消息。
- Tree Connect 扩展（`EXTENSION_PRESENT`）按普通 PathOffset 解析，越界时不输出共享名。
- 不解析 SMB1 会话、Kerberos 票据、协商上下文（3.1.1 加密算法）及签名校验。
- 生产接线（T30 分派、T23 缺口、T28 输出、T40/T41 全局 buffer ID）待接口评审。

## 进度记录

- **已完成（第 1 部分）**：NetBIOS 分帧、协商、Session Setup/NTLMSSP、Tree Connect、加密元数据、
  事务表、检测缓冲区、TLV 话单、cmocka、PCAP 回归、fuzz、微基准。
- **未完成**：Create/Read/Write/Close 跟踪、`smb_file_name/smb_action/smb_read_bytes/smb_write_bytes`、
  delete/rename 事件、文件还原钩子。
- **下一步**：T36 第 2 部分（`feature/T36-part2`），按 FileId 与偏移拼接文件还原数据。
