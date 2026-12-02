# PostgreSQL v3（T38 第 1 部分）

## 设计决策

接受协议主版本 3 的 StartupMessage（含 3.0、3.2），解析 `user`、`database`；未指定数据库时按 PostgreSQL 默认值使用用户名。忽略认证材料。SSL/GSS 接受或直接 TLS 只输出握手；拒绝协商后继续启动解析。普通查询按 ReadyForQuery 完成；支持一组 Parse/Bind/Execute/Sync 的语句模板，跳过参数值。跟踪空 Sync，避免把它的 ReadyForQuery 错配给下一个普通查询。成功编号为 0；纯数字 SQLSTATE 按十进制，含字母的有效 SQLSTATE 取负的 36 进制值，缺少有效 SQLSTATE 时为 -1。受影响行数取 CommandComplete 标记。共享机制及复现方法见 [数据库公共层](../db/README.md)。

## 已知限制

只跟踪最近一个预处理语句和一个 portal、每个 Sync 至多一个 Execute；最多排队 16 个待回包的请求组。COPY 数据、通知、参数绑定和结果集内容不输出。漏采启动握手后不猜测 PostgreSQL 会话。非 UTF-8 服务端文本不做特定字符集转码。

## 需求与进度

- DP-META-01/03：启动身份、SQL、返回状态、影响行数、可配截断；DP-XDR-02/03/05：请求分组配对、事务序号/状态、缺口及关闭冲刷。
- 已完成：流式解析、T11/T12 模块局部适配、单测、项目自有 PCAP 双调度回归与独立 libFuzzer 入口。
- 模糊测试：x86_64、Clang 14、ASan/UBSan，测试提交 `ff33943`。日志终态为 `Done 398898628 runs in 3601 second(s)`、`stat::number_of_executed_units: 398898628`；退出码 0，无崩溃、无 ASan/UBSan 报错。
- 性能：x86_64 44864 B/会话，固定查询和响应 44.53 ns/包。
- 未完成：生产接线及原样 SQLSTATE 字段待评审。下一步：PR 合入后开始 T38 第 2 部分（TNS、Redis、MongoDB）。
