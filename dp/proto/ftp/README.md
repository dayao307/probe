# T35：FTP / TFTP

## 设计决策

- FTP：按 RFC 959 / RFC 2428 把 TCP 重组的连续字节分别送入客户端和服务器行状态机。
  任意字节切分、流水线命令、`xyz-…` / `xyz …` 多行应答、1xx 预备应答和最终应答分别处理。
  一个 USER → PASS/ACCT 往返形成一条登录话单。其它非登录/非传输控制命令可逐条输出，默认关闭。
  RETR、STOR、STOU、APPE 生成传输事务。REST 的 350 应答确认续传起始偏移。
  PASS、ACCT、ADAT 参数不进入检测或话单；应答检测仅暴露三位代码，防止服务器回显口令。
- PORT / PASV / EPSV 的端口只有在服务器确认后才生效。跨 Worker 关联使用同 NUMA 的有界预期表，
  以协议、客户端/服务器地址和被动服务器端口或主动客户端端口匹配。已解析的 PORT / PASV
  IPv4 字面地址不参与重定向：只接受控制通道的观测对端，避免误关联第三方地址并兼容同一对端的 NAT。
  EPSV 支持 IPv4/IPv6。建立预期后，即使 TCP 握手已先于传输命令，也可在后续数据报文上认领。
- 同期望槽用 acquire/release 原子状态与代数移交；数据 Worker 复制事务元数据、独占数据流，
  不保存或解引用控制流指针。槽中只记录必要的结束状态与统计，任一侧最后完成时输出一次话单。
  T22 的生产预期会话服务尚不存在，当前表是模块内适配层（详见接口申请），不占用公共结构保留字段。
  派生流通过 `parent` 回调传递父会话 ID，协议话单的 `ftp_data_session_id` 对应子会话 ID。
- TFTP：按 RFC 1350 / RFC 2347 / RFC 2348 按 UDP 数据报解析 RRQ、WRQ、DATA、ACK、
  ERROR、OACK；请求预期从同一服务器 IP 的新 TID 认领，始终校验子五元组；服务器继续用
  原端口也可处理。同一块的重传不推送文件，非预期块忽略，短块（可为空）加最终 ACK 才完成。
  支持 blksize；TFTP ERROR 的值放入 `ftp_reply_code`（包括错误 0），正常传输无 FTP 应答码。
- `ftp_session_init` 从 Worker 启动时创建的固定容量 DPDK mempool 取上下文，缺口冲刷事务并停止解析。
  每方向最多 4096 B 行长、8 条等待应答事务；队列满提前输出最老未完成事务并保留应答跳过计数。
  预期表为 4 路桶结构，容量为 4–65536 的 2 次幂；到期由 `ftp_expect_tick` 有预算地回收。
  默认空闲到期 30 s；有效数据低频续期。容量、竞争、超时、文件截断、输出失败分别计数。
  控制应答遇到槽位竞争时由本 Worker 的 64 项队列暂存，定期 tick 优先重试；满时计数降级。
- `file` 是同步的 BEGIN / DATA / END 回调，传递事务身份、文件名、方向、绝对偏移和原始数据。
  FTP 数据通道正常关闭时，END 等待控制应答或预期超时；可能由控制或回收 Worker 调用，
  使用数据 Worker 注册的回调和参数。调用方须保证参数在预期回收前有效，并支持跨 Worker
  调用。
  默认仅推送每次传输的前 50 MiB，仍完整统计观察到的文件字节数。FTP REST 偏移用于 T44 拼接。
  检测使用 `detect_buf`，局部 ID 提供命令、应答码、文件名和数据（UDP 无应答码缓冲）。
  记录、文件与检测回调参数仅在回调过程中有效；调用方需要自行同步复制或编码。

## 与需求对照

| 需求 | 实现 |
| --- | --- |
| 3.7 / DP-META-01~03 | FTP/TFTP 注册表、元数据、可配置用户名/参数/文件名截断、可选控制命令话单 |
| 3.8.4 / DP-FILE-01 | 数据通道关联、同步文件还原钩子、REST 续传偏移；实际拼接与哈希归 T44 |
| 3.16 / DP-XDR-02/03/05/08、附录 A.4 | 每登录/传输一次、缺口/关闭/超时冲刷、`txn_seq`、`txn_state`、父子会话关联、口令不落盘 |
| 实现方案 3.7、3.9 / T11 | 本地预期表适配、固定上下文、T23 TCP 重组接线、T11 事件与检测缓冲适配 |

## 验证与开销

- `meson test -C build/native ftp-unit ftp-pcap-regression --print-errorlogs`：
  cmocka 和全部 FTP/TFTP PCAP；RTC / pipeline3 双模式使用同一独立基线，逐字段比较。
  样本及期望值位于 `tests/pcap/{protocols,expected/protocols}/{ftp,tftp}`。
  5 个新增样本由 `tests/pcap/gen/generate_ftp.py` 合成，来源和许可证见 MANIFEST。
- `build/native/dp/proto/ftp/bench-ftp`：x86_64 会话上下文 **25664 B**；
  FTP NOOP/200 路径 **49.3 ns/包**，TFTP 512 B DATA 路径 **9.9 ns/包**（x86_64 VM，
  不含解码、重组及输出回调，非 100G 压测）。
- `build/fuzz/dp/proto/ftp/fuzz-ftp -max_total_time=3600 -max_len=16384 CORPUS`：
  libFuzzer + ASan/UBSan；控制/数据分别覆盖切分、选项、缺口及检测/文件回调不变量。
  `python3 tests/pcap/gen/generate_ftp.py --fuzz-corpus CORPUS` 可建立项目自有种子。
- 未新增第三方依赖；依据 RFC 独立实现，不复制或链接 GPL 代码。

## 已知限制

- FTPS 不解密，AUTH 切换后安全停止控制解析。未支持 EPRT、第三方 PORT/PASV、同地址同端口的多路并发
  期待歧义或先于可匹配命令到达的数据；支持网络字节的文件内容，不转换 FTP ASCII 或 TFTP netascii。
- DPDK 预期槽认领是有界的，哈希碰撞、容量或跨核竞争超限会降级而不是等待。
  尚未接入 T22 生产父会话标记、T30 全局解析器分派、T40/T41 检测 ID 或 T44 文件还原消费端。

## 进度记录

- 已完成：FTP 控制与主动/被动数据通道、TFTP 传输、父子关联适配、检测和文件钩子、
  事务事件、cmocka、RTC/pipeline3 PCAP、fuzz harness、微基准。
- 验证（`3fd0d3b`）：鲲鹏 79 原生 `tools/ci_local.sh` 通过 29 / 跳过 3 / 失败 0，
  第三次全量运行的 RTC 调度开销为 2.51%，低于 3% 阈值；前两次运行与交替 A/B 数据见
  [T35 交接记录](../../../docs/PROGRESS.md)。x86 通过 30 / 跳过 5 / 失败 0。
  1 小时 fuzz 执行 65,100,986 次，无崩溃、ASan 或 UBSan 报告。
- 未完成：接口申请中列出的生产接线；PR #36 待评审。
- 下一步：T35 合入后进入 T36 第 1 部分（`docs/AI开发提示词.md`「T36 SMB2/3」）。
