# RADIUS 认证

- **性能**：x86_64 每会话固定 39616 B，RADIUS 解析微基准 43.09 ns/包（[测试方法](../auth/README.md#验证)）。

- **设计决策**：依据 RFC 2865，按数据报长度解析认证请求与回复；通过 Identifier 配对，待应答重复请求还比较 Request Authenticator。Access-Challenge 用 `State` 连接下一轮。提取账号/域、Calling-Station-Id 和 Access-Accept 中的 Framed-IP-Address；不输出用于自动/用户分配的特殊值。
- 等待 `State` 续接时释放该轮 Identifier，允许 NAS 复用；等待续接的事务仍保留在有界表中。保留最近 4 条已关联挑战的 Identifier 与响应 Authenticator，避免迟到的重复挑战绑定到新请求。
- **已知限制**：保留 Calling-Station-Id 原样，不假定总是 MAC。没有共享密钥，不验证响应 Authenticator；不支持 RadSec、Accounting、IPv6 前缀和厂商属性。
- **需求**：3.7 DP-META-01/03、3.16、附录 A.4；检测缓冲区：用户、域、主叫标识。
- **进度**：已完成第 1 部分；生产接线待接口审核，之后进入 T39 第 2 部分。
