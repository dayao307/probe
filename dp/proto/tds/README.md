# SQL Server TDS（T38 第 1 部分）

## 设计决策

支持 PRELOGIN 及明文 LOGIN7，提取 SQL 登录用户和初始数据库，并从 ENVCHANGE 更新连接库名；不读取口令或集成认证数据。TLS（含 PRELOGIN 约定加密、封装 TLS 及直接 TLS）只记握手。SQL Batch 跨 TCP 分段和 TDS 包组装，按 LOGIN7 版本处理 AllHeaders，SQL 从 UTF-16LE 转成 UTF-8。服务端按 TDS token 解读 ERROR、DONE、常见列元数据和行边界，不搜索裸字节猜测结果结束。客户端 ATTENTION 取消后等待服务端 DONE_ATTN 再完成事务；若没有原生错误码，则记录 -1，随后继续解析下一批。共享机制及复现方法见 [数据库公共层](../db/README.md)。

## 已知限制

这是 SQL Batch、非加密 LOGIN7 和常见有界结果的实现，不做 RPC/预处理句柄、MARS 多路复用、SSPI 身份或复杂/PLP 列类型解析。响应超过 8448 B 捕获前缀、列数超过 128 或出现未知 token/列类型时保守停止，未完成事务留待关闭冲刷；不从大响应尾部猜测 DONE。登录阶段出现 TLS 即降级为握手元数据，即使 TCP 流随后返回明文。

## 需求与进度

- DP-META-01/03/04：明文登录、SQL、错误和影响行数、可配截断及 UTF-16LE 转码；DP-XDR-02/03/05：事务状态、序号和关闭冲刷。
- 已完成：流式解析、T11/T12 模块局部适配、单测、项目自有 PCAP 双调度回归与独立 libFuzzer 入口。
- 模糊测试：x86_64、Clang 14、ASan/UBSan，测试提交 `ff33943`。日志终态为 `Done 365745269 runs in 3601 second(s)`、`stat::number_of_executed_units: 365745269`；退出码 0，无崩溃、无 ASan/UBSan 报错。
- 性能：x86_64 44864 B/会话，固定 SQL Batch 和响应 37.51 ns/包。
- 未完成：生产识别、输出和检测接线等待接口评审。下一步：PR 合入后开始 T38 第 2 部分（TNS、Redis、MongoDB）。
