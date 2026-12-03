# NTLM 认证

- **性能**：x86_64 每会话固定 39616 B，NTLM 解析微基准 145.23 ns/包（[测试方法](../auth/README.md#验证)）。

- **设计决策**：依据 MS-NLMP 与 MS-SMB2，从直接承载于 TCP 的 SMB2/3 Session Setup 安全缓冲区识别裸 NTLMSSP 或 BER/SPNEGO。只取 AUTHENTICATE（Type 3）的用户和域，Unicode 转 UTF-8；按 SMB MessageId 关联服务器最终状态，不把挑战或 STATUS_PENDING 认作结果。
- **已知限制**：未覆盖 HTTP、RPC、SMB1、LDAP SASL 等载体；SMB 加密流量不解密。不导出主机名（auth schema 没有该字段）、口令或挑战应答。无 OEM 代码页配置，非 UTF-8 的 OEM 字节替换为问号。生产 SMB 同槽共存等待接口审核。
- **结果**：SMB 会话建立成功但回落为 guest 时，记录请求账号的认证失败（`guest_fallback`），不将其记为已认证账号。
- **需求**：3.7 DP-META-01/03、3.16、附录 A.4；检测缓冲区：用户和域。
- **进度**：已完成第 1 部分目前支持的载体；之后进入 T39 第 2 部分。
