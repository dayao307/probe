# Oracle TNS/TTC（T38 第 2 部分）

## 设计决策

按 8 字节 TNS 包头流式分帧：ACCEPT 协商版本不低于 315 后改用 4 字节包长，DATA 包按 SDU 拼接成完整 TTC 消息（最多保留捕获前缀，其余流式跳过）。CONNECT 描述符中的 `SERVICE_NAME=` 或 `SID=` 作为库名；描述符长于首包时从随后的 DATA 读取。OSESSKEY（0x76）与 OAUTH（0x73）只读取用户名字段，跳过 `AUTH_PASSWORD`、`AUTH_SESSKEY` 等键值；服务端认证成功后才设置后续事务的用户名。

TTC 函数调用（0x03）中，OALL8（0x5e）按 CLR 编码（单段 ≤252 B 或 0xFE 分块，多块拼接到 SQL 上限）提取首个以 SQL 关键字开头的可打印文本；COMMIT（0x0e）与 ROLLBACK（0x0f）记为同名语句，其余函数（TTIPRO、数据类型协商、取数、关闭游标等）只消耗应答而不生成语句记录。服务端应答扫描消息尾部 2048 B 中的 `ORA-NNNNN` 文本：作为错误码和消息输出，ORA-01403（无数据）视为成功。客户端请求与应答按方向交替的 FIFO（16 槽）配对。

TCPS（TLS 首包）以及 ANO（`DEADBEEF` 原生加密协商）后客户端不再发送明文 TTC 时，只记录一条加密握手话单，不解析后续数据。共享机制见 [数据库公共层](../db/README.md)。

## 已知限制

TTC 没有公开规范，SQL 和错误码的定位依赖可见文本与 CLR 结构；不解码绑定变量、列定义、行数据、LOB、游标复用（只发游标号的重复执行不带 SQL，不生成新语句），也不解析 OALL8 的影响行数（`db_affected_rows` 不输出）。CONNECT 重定向（REDIRECT/RESEND）不跟踪新连接。超过 2048 B 尾窗之外的 ORA 文本不可见。

## 需求与进度

- DP-META-01/03/04：服务名、认证用户名、明文 SQL（4 KB 截断）、ORA 错误码与消息；DP-XDR-02/03/05：事务配对、状态与序号，缺口及关闭冲刷。
- 已完成：流式解析、T11/T12 模块局部适配、单测、项目自有 PCAP 双调度回归与独立 libFuzzer 入口。
- 模糊测试：x86_64、Clang 14、ASan/UBSan，测试提交 `b8ad0a3`。日志终态为 `Done 71983990 runs in 3601 second(s)`、`stat::number_of_executed_units: 71983990`；退出码 0，无崩溃、无 ASan/UBSan 报错。首轮 1 小时运行在 `43c7e16` 上发现加密握手早于待应答请求输出时事务序号倒序，已在 `b8ad0a3` 修复并补单测。
- 覆盖：cmocka 与 PCAP 回归命中 `tns.c` 220/231 行（gcov，95.24%）。
- 性能：x86_64 46720 B/会话，固定 OALL8 请求和 ORA 应答 217.58 ns/包（同一连接循环 200000 次，不计 TCP 重组、序列化或回调）。
- 未完成：生产识别、输出和检测接线等待接口评审。下一步：PR 合入后开始 T3A HTTP/2。
