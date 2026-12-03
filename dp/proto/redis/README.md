# Redis RESP2/RESP3（T38 第 2 部分）

## 设计决策

客户端支持 RESP 数组命令和 inline 命令，逐字节跨段解析；每个命令（含管线中的多条）生成一条语句，参数以空格连接成 `db_sql`，按命令表映射 `db_sql_type`（读命令 `select`，写命令 `update`/`insert`，删除类 `delete`，`FLUSHDB`/`FLUSHALL` 为 `ddl`，其余 `other`）。服务端按 RESP2/RESP3 类型（`+ - : $ * % ~ > | _ , # ( = !`）计算嵌套聚合的剩余元素，不保存应答内容；推送（`>`）与属性（`|`）不消耗请求。

`AUTH` 与 `HELLO ... AUTH` 中的口令不进入 SQL、检测缓冲区或会话状态；认证成功后设置用户名（单参数 `AUTH` 为 `default`）。inline 命令的引号不参与命令名匹配，`"AUTH" ...` 同样脱敏；`HELLO` 中 `AUTH` 可位于任意选项位置。`SELECT n` 在请求时即把库名设为 `n`，流水线中后续命令带新库名；服务端拒绝时恢复原库名。请求与应答各自保存长度解析状态，应答插入请求批量参数中间时不破坏帧。错误应答（`-`/`!`）的 `db_ret_code` 为 -1，消息取首行；`DEL`/`UNLINK`/`HDEL`/`SADD`/`HSET`/`EXPIRE` 等写命令的整数应答作为影响行数。`SUBSCRIBE`/`PSUBSCRIBE`/`SSUBSCRIBE`、`MONITOR`、`SYNC`/`PSYNC` 成功后应答不再与请求一一对应，记录该命令后停止解析（RESP3 以 push 帧返回的订阅确认同样完成该命令）。TLS 首包只记加密握手。共享机制见 [数据库公共层](../db/README.md)。

nDPI 6.0 没有 Redis 应用 ID，注册表暂用模块私有 ID `DB_APP_REDIS`（0x3804），见接口变更申请。

## 已知限制

单行（简单字符串、inline 命令、长度行）最长 64 KiB，批量字符串最长 512 MiB，数组最多 2^20 个参数，超限即停止；批量字符串超过截断上限时流式跳过。`MULTI/EXEC` 中的 `QUEUED` 应答按普通应答配对，`EXEC` 的数组结果不分摊到事务内命令；`CLIENT REPLY OFF/SKIP` 会使后续配对错位，需借助缺口或关闭冲刷恢复。不解析 Lua 脚本或模块命令的语义。

## 需求与进度

- DP-META-01/03/04：用户名、库号、命令文本（口令脱敏，4 KB 截断）、错误与影响行数；DP-XDR-02/03/05：管线配对、状态与序号，缺口及关闭冲刷。
- 已完成：流式解析、T11/T12 模块局部适配、单测、项目自有 PCAP 双调度回归与独立 libFuzzer 入口。
- 模糊测试：x86_64、Clang 14、ASan/UBSan，测试提交 `b8ad0a3`。日志终态为 `Done 46302169 runs in 3601 second(s)`、`stat::number_of_executed_units: 46302169`；退出码 0，无崩溃、无 ASan/UBSan 报错。
- 覆盖：cmocka 与 PCAP 回归命中 `redis.c` 279/302 行（gcov，92.38%）。
- 性能：x86_64 46720 B/会话，固定 RESP 命令和应答 70.71 ns/包（同一连接循环 200000 次，不计 TCP 重组、序列化或回调）。
- 未完成：生产识别（需全局应用 ID）、输出和检测接线等待接口评审。下一步：PR 合入后开始 T3A HTTP/2。
