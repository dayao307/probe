# T39 认证解析公共层

## 设计决策

- `auth_registry` 把冻结的 T11 `proto_parser` 与模块局部的探测、会话初始化、缺口、关闭和只读检测缓冲区描述组合。底层 `auth_feed` 允许任意字节分段；TCP 调用方须先重组，UDP 的 `auth_stage` 只接受完整、已分类的 UDP 数据报。方向 0 始终是客户端发往服务端。
- 每方向一个固定 16 KiB 帧槽；有合法长度头的超大 TCP 帧按长度跳过并计数，TCP 缺口冲刷未完成事务并停止本会话的认证解析，UDP 缺口冲刷后可从下一数据报继续。单会话至多 4 个待应答事务，满时先以 `incomplete` 输出到达最早者并计数。输出时分配 `txn_seq`，保证同会话输出顺序严格递增。会话关闭或超时冲刷未完成事务。
- 会话对象从每工作核固定容量的 DPDK 池预分配，流字段只由解析阶段更新；同步回调只暂借视图。完整帧解析后清理缓冲区，口令、票据密文、挑战应答及 RADIUS 密钥材料不进入话单和检测缓冲区。LDAP/RADIUS 仅以可见明文协议字段判定结果，不尝试验证认证材料。
- `auth_config.field_max` 按字段配置截断（0 仅留截断标志）。检测缓冲区包括用户、域、服务主体和主叫标识，按协议公开适用字段。TLV 使用冻结 schema 的 `auth_*` 名称、事务状态、端点和事务序号。
- 本模块回放覆盖两种调度；生产 TCP 重组、分类、话单队列和 SMB 双解析器共存详见 [接口变更申请](../../../docs/interface-change/T39-认证解析器接线.md)。没有新增第三方依赖。

## 验证

- 单测及 PCAP 回归：`meson test -C build/native --print-errorlogs auth-unit auth-pcap-regression`。
- 提交 `fe2e0c0` 的 6 项 cmocka 单测通过；9 个合成 PCAP 共 18 条话单，RTC 和 pipeline3 各自匹配 302/302 字段（100%）：LDAP 67/67、Kerberos 106/106、NTLM 50/50、RADIUS 79/79。
- 样本由 `python3 tests/pcap/gen/generate_auth.py` 生成；期望话单按协议场景独立编写，清单记录来源、许可证与哈希。
- 生成模糊测试种子：`python3 tests/pcap/gen/generate_auth.py --fuzz-corpus build/auth-seeds`。以 Clang、`-Dfuzzing=true` 编译，分别运行 `build/fuzz/dp/proto/auth/fuzz-<协议> -max_total_time=3600 -max_len=65536 build/auth-seeds/<协议>`。
- 微基准：`build/native/dp/proto/auth/bench-auth build/auth-seeds`；统计加载到内存后的解析及事务回调，不包含抓包、重组、XDR 序列化或落盘。一个计数单位是一个完整 TCP 载荷或 UDP 数据报输入。
- x86_64 Intel Xeon 虚拟机，绑单核、Meson `debugoptimized`：固定 39616 B/会话；LDAP 186.16、Kerberos 1187.50、NTLM 145.23、RADIUS 43.09 ns/包。数值仅代表对应合成样本和该测试环境。

## 进度

已完成第 1 部分四协议适配和公共 BER；第 2 部分尚未开始，待本分片合入后按 [续接提示词](../../../docs/AI开发提示词.md#t39-认证与基础协议) 开始。
