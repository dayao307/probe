# LDAP 认证

- **性能**：x86_64 每会话固定 39552 B，LDAP 解析微基准 119.14 ns/包（[测试方法](../auth/README.md#验证)）。

- **设计决策**：依据 RFC 4511 和 RFC 4514，按 LDAPMessage BER 边界还原 TCP 流，按 messageID 关联 BindRequest/BindResponse。支持 simple Bind、SASL 多轮 Bind（结果码 14 继续）。保留完整 Bind DN 视图；从 CN/UID、DC、UPN 或 `域\\账号` 提取账号和域。只输出协议返回的结果与映射后的失败原因。
- **已知限制**：SASL 内的安全令牌不解析，匿名或未提供明文标识时用户字段可为空。DN 不展开十六进制 BER 形式的属性值。TLS/StartTLS 后不解密；LDAP 搜索等非认证操作不生成 auth 记录。
- 只有 mechanism 相同的 SASL Bind 才续接挑战；更换机制时结束旧事务并独立记录新 Bind 的身份与耗时。
- **需求**：3.7 DP-META-01/03、3.16、附录 A.4；检测缓冲区：用户、域和 Bind DN。
- **进度**：已完成第 1 部分；生产接线待接口审核，之后进入 T39 第 2 部分。
