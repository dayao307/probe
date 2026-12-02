# SMB2/3 解析模块（T36）

本目录实现 SMB2/3 协议解析：NetBIOS 会话头、SMB2/3 协商、Session Setup（NTLMSSP 提取用户名/
域/主机名）、Tree Connect、文件访问跟踪与还原钩子。依据 MS-SMB2、MS-NLMP 及 RFC 1002 公开规范独立实现。

## 设计决策

- **生命周期适配**：冻结的 `proto_parser.h` 只有 `parse/reset`。模块内 `smb_parser_registry` 补齐
  `probe / session_init / gap / session_free / buffers`；`reset` 映射到 `smb_gap`。详见
  [接口变更申请](../../../docs/interface-change/T36-SMB解析器接线.md)。
- **固定上下文**：`struct smb_session` 从 Worker 私有 DPDK mempool 分配（`RTE_MEMPOOL_F_SP_PUT |
  SC_GET`）。池满时 `session_full` 计数并放弃本会话解析。热字段集中在首个
  缓存行，结构体 `__rte_cache_aligned`；不跨核共享，无原子变量。
- **流式分帧**：每方向一个 4 字节 NetBIOS 头状态机，支持 0x00 会话消息及 0x81–0x85（139 端口会话
  请求/应答/保活，按长度跳过）。每条复合命令只缓存前 `SMB_MSG_MAX`（8192 B）字节，前缀收齐后解析。
  超长命令计 `msg_oversize`，其余字节流式提交有效文件数据范围或按长度跳过。
- **重同步**：非法 NetBIOS 类型或 `gap()` 后进入重同步，在当前数据块内查找“`00 len24` + SMB 魔数”且
  长度 ≥ 64 的位置；跨数据块拆开的头部会被丢弃，等待下一条消息。`gap()` 先把未完成事务以
  `txn_state=gap` 输出。
- **复合请求**：按 `NextCommand` 逐条处理，最多 `SMB_CHAIN_MAX`（16）条；偏移必须 8 字节对齐且
  前进，否则停止。
- **请求/应答配对**：按 Flags 的 SERVER_TO_REDIR 位而非 TCP 方向区分；以 MessageId 在每会话
  `SMB_TXN_MAX`（4）槽事务表中配对。表满时最旧事务以 `incomplete` 提前输出并计 `txn_full`。
  异步 `STATUS_PENDING` 中间应答被忽略；复合 Create 后的相关操作支持继承 SessionId、TreeId
  和全 1 FileId。
- **文件跟踪**：Create 成功后登记完整 16 字节 FileId（按 SessionId、TreeId 隔离），打开表为
  `SMB_FILE_MAX`（4）槽。表满时冲刷最早打开的句柄并计 `file_full`。成功 Close 或冲刷时按打开句柄
  汇总读写字节和操作类型。成功 Rename 单独输出并更新后续文件名；delete-on-close 在成功 Close 时
  输出 delete。失败或未关联的文件操作单独输出其状态，不加入已打开文件的成功计数。
- **文件还原**：`smb_config.file` 同步提供 BEGIN、DATA、WRITE_RESULT、END。读数据来自成功应答；
  写数据按 MessageId 暂存，仅在确认后按 FileId 和绝对文件偏移拼接实际捕获的确认字节。缺口中止暂存并
  结束跟踪中的句柄。读、写数据范围按声明偏移和长度校验，不把封装或复合填充字节交给回调。
  还原存储、去重和文件完整性由 T44 接管；接口细节见上方变更申请。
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
- **检测缓冲区**：模块内 ID `SMB_BUF_USER/DOMAIN/HOST/SHARE/FILENAME/DATA`（0x3601–0x3606），
  同步回调 `smb_config.inspect`；指针只在回调期间有效。无 malloc、锁、系统调用或日志。
- **截断**：`smb_config.user_limit/domain_limit/host_limit/share_limit/file_name_limit` 可配置，上限为
  schema 的 256/256/256/1024/1024 B；截断时输出 `*_truncated=true`。

## 与需求对照

| 需求 | 实现 |
| --- | --- |
| DP-META-01 SMB 字段（需求 3.7 / 附录 A.4） | `smb_version/event/user/domain/host/share/status/encrypted`、`smb_file_name/action/read_bytes/write_bytes`、`resp_time_ms` |
| 3.16 话单生成规则 | 登录、Tree Connect 和 Rename 在应答输出；成功文件读写按句柄汇总；`txn_seq`、`txn_state`；结束冲刷；事务与文件表上限 |
| 解析器统一要求 | 模块注册表、固定上下文、任意切分、gap 重同步、`detect_buf`、可配置截断 |
| 补充说明：SMB3 加密 | 只记录元数据，不解密 |
| DP-FILE-01 文件还原 | Create/Read/Write/Close 暴露 FileId、绝对偏移、确认长度及生命周期钩子 |

## 验证与开销

- `meson test -C build/native smb-unit smb-pcap-regression --print-errorlogs`：cmocka 用例覆盖
  逐字节切分、多轮登录、重新发起登录、异步中间应答、事务表满、gap 重同步、非法帧、加密元数据、超长消息、自引用复合
  链、UTF-16 代理对及截断、分块写入/读取的偏移还原、部分确认及缺口中止；PCAP 回归覆盖
  `tests/pcap/protocols/smb-cifs` 全部 9 个样本，RTC 与
  pipeline3 使用同一基线逐字段比较（关键字段 100%）。
- 4 个自有样本（NTLM 登录与复合 Tree Connect、139 端口 NetBIOS 登录失败、SMB3 加密及复合文件操作）由
  `tests/pcap/gen/generate_smb.py` 合成，来源与许可证见 MANIFEST。原有 5 个 `sample-0N` 只有无
  NetBIOS 头的占位帧，期望为无话单。
- `build/native/dp/proto/smb/bench-smb`：x86_64 门禁测得单会话上下文 **34112 B**；Tree Connect
  **25.0 ns/包**，1 KiB Read 请求/应答及文件数据回调 **32.3 ns/包**（均不含解码、重组及输出）。
- `build/fuzz/dp/proto/smb/fuzz-smb`：libFuzzer + ASan/UBSan，输入按 `[方向/缺口][长度][数据]`
  任意切分，校验话单编码、`detect_buf` 及文件回调不变量。`generate_smb.py --fuzz-corpus DIR` 生成种子。
- 未新增第三方依赖；不复制或链接 GPL 代码。

## 已知限制

- 只保存一个已认证身份；同一连接上多个 SessionId 交替时，后登录者覆盖前者。
- 超过 8192 B 的 Session Setup 安全缓冲区只解析前缀；跨数据块拆开的消息头在重同步时会丢一条消息。
- Tree Connect 扩展（`EXTENSION_PRESENT`）按普通 PathOffset 解析，越界时不输出共享名。
- 不解析 SMB1 会话、Kerberos 票据、协商上下文（3.1.1 加密算法）及签名校验。
- 不跟踪跨 TCP 会话的持久句柄/多通道，不还原 RDMA 外部数据。缺口后需观察到新的 Create 才能重新跟踪
  句柄。文件路径不含共享名；不追踪 Tree Disconnect、Logoff 或其它文件信息类别。
- 生产接线（T30 分派、T23 缺口、T28 输出、T40/T41 全局 buffer ID）待接口评审。

## 进度记录

- **已完成（第 1 部分）**：NetBIOS 分帧、协商、Session Setup/NTLMSSP、Tree Connect、加密元数据、
  事务表、检测缓冲区、TLV 话单、cmocka、PCAP 回归、fuzz、微基准。
- **已完成（第 2 部分）**：Create/Read/Write/Close 跟踪、文件名与操作列表、读写字节汇总、
  delete/rename 事件及按 FileId 与偏移拼接的文件还原钩子。
- **未完成**：生产接线待接口评审，文件存储和检测由 T44 实现。
- **下一步**：合入后开始 T37，见 `docs/AI开发提示词.md`「T37 远程访问协议」。
