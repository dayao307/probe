# T37 远程访问解析器共用层

## 设计决策

- [SSH](../ssh/README.md)、[Telnet](../telnet/README.md)、[RDP](../rdp/README.md)、
  [VNC](../vnc/README.md) 共用 Worker 私有的 DPDK mempool。会话不向堆申请内存；
  池满时增加 `session_full`，不影响下游会话处理。每方向解析状态独立，不改 flow/reasm
  阶段字段。注册适配见 [接口变更申请](../../../docs/interface-change/T37-远程访问解析器接线.md)。
- 一条远程会话只需一个固定事务槽（`txn_seq=1`），不存在并发事务淘汰；能判断认证时
  输出一次快照，结束时输出一次最终统计。首次可判定的认证/握手响应记入 `resp_time_ms`
  （相对于解析器初始化）；最终记录复用该值。未识别的流不生成协议话单。缺口在
  握手尚未完成时停解析，保留已确认元数据并在结束时输出 `gap`；超时输出 `timeout`，
  未完成的普通关闭输出 `incomplete`。模块回调另提供 `is_final` 和 `duration_ms`；
  冻结 schema 不编码这两个字段，接收端需要时可关联最终 session 话单。
- 只提供 schema 中已有字段；`remote_user` 按 T12 标为敏感。明文口令、挑战/应答与加密
  内容既不输出也不提交检测，无法判断的认证结果保留 `unknown`。
- 复用仓库已有的 OpenSSL 3.x 动态 `libcrypto`（测量版 3.0.2，Apache-2.0）；
  MD5 只用于 HASSH 指纹，使用栈上下文，不用于验证或加密。无新增第三方库。

## 验证和复现

- `meson test -C build/native remote-unit remote-pcap-regression --print-errorlogs`：cmocka 和
  RTC/pipeline3 逐字段回放。每协议五份原有合成单向样本和一份 T37 双向握手样本，
  Telnet 另有一份重试未完成样本。
- `python3 tests/pcap/gen/generate_remote.py` 可重建自有 PCAP、T10 流期望和独立协议话单期望；
  许可和来源见 `tests/pcap/MANIFEST.yaml`。
- `build/native/dp/proto/remote/bench-remote tests/pcap/protocols`：预读四份 PCAP 的 TCP
  负载，单核重复握手，只计逐包解析，包含握手指纹计算，不含 DPDK 初始化、池操作、
  TCP 重组或话单输出开销。各协议 README 记录 x86 测量。
- 使用 Clang 配置 `-Dfuzzing=true`，用
  `python3 tests/pcap/gen/generate_remote.py --fuzz-corpus <目录>` 生成语料，再对每个
  `fuzz-{ssh,telnet,rdp,vnc}` 指定 `-max_total_time=3600 -max_len=8192 <该协议语料目录>`。
