# MongoDB OP_MSG（T38 第 2 部分）

## 设计决策

按 16 字节消息头流式分帧，支持 OP_MSG（2013，含 kind 0 正文和 kind 1 文档序列）以及兼容旧驱动的 OP_QUERY（2004）/OP_REPLY（1）。请求正文 BSON 以迭代方式（深度 ≤16）渲染为紧凑的 relaxed Extended JSON 作为 `db_sql`；省略顶层 `$db`、`lsid`、`$clusterTime`、`$readPreference`、`apiVersion`、`signature` 等传输元数据，`pwd`、`password`、`payload`、`key`、`digestPassword` 渲染为 `"***"`。首个字段名决定命令和 `db_sql_type`（`find`/`aggregate`/`count`/`distinct`/`getMore` 为 `select`，`insert`、`update`/`findAndModify`、`delete`，`create`/`drop`/`createIndexes`/`dropIndexes`/`dropDatabase`/`renameCollection`/`collMod` 为 `ddl`，其余为 `other`）。

`$db`（OP_QUERY 取集合全名前缀）设置库名。`hello`/`isMaster`、`saslStart`/`saslContinue`、`authenticate` 等握手命令不生成语句；从 SCRAM 的 `n=` 属性、PLAIN 的 authcid 或 `authenticate.user` 提取用户名，服务端 `ok:1` 后生效，SASL 载荷本身不输出。应答按 `responseTo` 与 16 槽请求 ID 队列配对，提取 `ok`、`code`、`errmsg`、首个 `writeErrors` 以及 `n`/`nModified` 影响行数。捕获前缀内未见 `ok` 时，只有 `$err` 或顶层被截断的 `writeErrors` 判为失败。请求带 `moreToCome` 时无应答，立即完成；应答带 `moreToCome`（exhaust）时保留该请求。首个客户端帧形如 TLS 记录且操作码不是 MongoDB（或服务端以 TLS 记录应答）时只记加密握手。共享机制见 [数据库公共层](../db/README.md)。

## 已知限制

OP_COMPRESSED（2012）与其他操作码整帧跳过，不解压、不生成语句。超过 48 MB 的消息拒绝；渲染只覆盖捕获前缀（默认 8448 B），超长命令截断并标记。Decimal128、DBPointer、带作用域的 JavaScript 代码输出为 `"<opaque>"`。二进制字段只输出长度（`{"$binary":N}`），不输出内容。不关联 `getMore` 与原查询，也不解析结果文档内容。

## 需求与进度

- DP-META-01/03/04：用户名、库名、命令文本（凭据脱敏，4 KB 截断）、错误码与消息、影响行数；DP-XDR-02/03/05：请求 ID 配对、状态与序号，缺口及关闭冲刷。
- 已完成：流式解析、T11/T12 模块局部适配、单测、项目自有 PCAP 双调度回归与独立 libFuzzer 入口。
- 模糊测试：x86_64、Clang 14、ASan/UBSan，测试提交 `b8ad0a3`。日志终态为 `Done 128342997 runs in 3601 second(s)`、`stat::number_of_executed_units: 128342997`；退出码 0，无崩溃、无 ASan/UBSan 报错。
- 覆盖：cmocka 与 PCAP 回归命中 `mongodb.c` 427/463 行（gcov，92.22%）。
- 性能：x86_64 46720 B/会话，固定 OP_MSG 命令和应答 174.42 ns/包（同一连接循环 200000 次，不计 TCP 重组、序列化或回调）。
- 未完成：生产识别、输出和检测接线等待接口评审。下一步：PR 合入后开始 T3A HTTP/2。
