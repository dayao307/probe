# T33 第 1 部分：TLS

## 设计决策

- 基于 RFC 5246、RFC 8446、RFC 5280，按方向分别组装 5 字节记录头和 4 字节握手头。
  一个输入片段可以包含多条记录，一个握手可跨多个记录或 TCP 片段。
  输入须为 T23 重组后的连续字节；缺口后输出一条 `gap` 并停止会话解析。
- 固定一槽握手事务。明文 ClientHello 开启事务；重复的 ClientHello 会输出上一条
  `incomplete` 并计数，HelloRetryRequest 后的 ClientHello 除外。明文 Alert、
  可推断的成功完成、流关闭、超时、缺口各走统一冲刷出口；关闭不重复输出。
  解析失败/超限时已开启的事务以 `incomplete` 输出，不再尝试从任意密文字节重同步。
- JA3/JA3S 保留线路顺序、去除 GREASE、以 legacy_version 参与 MD5；
  JA4 采用 [JA4 规范](https://github.com/FoxIO-LLC/ja4/blob/main/technical_details/JA4.md)
  的版本/SNI/数量/ALPN 前缀，排序套件与扩展，保留签名算法顺序。
  TLS 1.2 保留协商 ALPN（没有可见选择时保留客户端提议），TLS 1.3 只记录提议。
  ALPN 是字节串；JSON 话单将不可打印字节及 `%` 转义成 `%xx`，指纹使用原始值。
- ASN.1 DER 只进入 X.509 已知的固定层级（最深为 Certificate → TBSCertificate →
  Extensions 包装 → Extensions → Extension → OCTET STRING → GeneralNames →
  GeneralName）；无递归、禁不定长、最多 3 个长度字节。仅解析叶证书，链长度来自
  Certificate 向量。DN 按 DER 顺序输出属性、分隔符及转义形态；SAN 支持 DNS、IP、
  邮件和 URI，其他 GeneralName 类型跳过。UTC 时间由调用方传入，用于比较 notAfter。
  证书有效期话单字段按 `ts_ns` 钳位至 `INT64_MAX` 纳秒（Go `int64` 和
  ClickHouse `DateTime64(9)` 的上限）；过期判断使用未受此输出钳位影响的解析时间。
  自签名的判断是名称匹配后用证书公钥验证自身签名，不做信任链验证。
- 池、输入和输出均有上限：每方向最多缓存 32 KiB 握手；指纹列表至多 256 项；
  截断设定独立于指纹输入，超上限不会动态扩容。会话池由接线方冷路径创建，池对象用
  cache line 对齐；计数使用 C11 原子 relaxed；逐包解析不分配、不加锁、不查系统时钟。
  OpenSSL 3.x（测试版本 3.0.2、Apache-2.0，仓库已有动态依赖）的栈式 MD5/SHA 上下文
  用于指纹；需要分配的 X.509 签名验证仅在冷路径调用。
- T11 的冻结接口没有注册和生命周期项，由本模块注册表提供适配，真实接线见
  [接口申请](../../../docs/interface-change/T33-TLS解析器接线.md)。
  模块启动时为 TLS 设置按套接资源上限；RTC 和 pipeline3 回归用 T11 阶段接口和
  真实调度器，单流、按序样本用测试适配代替应用识别和运输层生产装配。
  T30 第 1 部分的 `app_ndpi_stage` 写入应用 ID，未提供生产解析器分发或生命周期接线。

## 已知限制

- 不解密 TLS。TLS 1.2 双向 CCS 后有保护握手记录、TLS 1.3 在 ServerHello 后先服务端
  后客户端看到有保护记录时推断成功；不能认证 Finished、识别加密 Alert、区分所有
  0-RTT/失败边界，也不能看到 TLS 1.3 的证书、协商 ALPN 或加密重协商。
  不解析 SSLv2 ClientHello。TLS 1.2 通过回显 session ID 或缩略握手推断恢复，
  TLS 1.3 用 ServerHello 中的 PSK 选择。
- 超过握手/指纹上限会结束解析；ASN.1 时间戳在内部使用无符号纳秒，早于 Unix 纪元记为 0，
  超过内部表示范围饱和。
  `tls_cert_self_signed` 在输出线程验签后才已知；同步回调必须复制借用的 DER，
  不能将会话内的指针直接投到跨核队列。配置、正式生产接线和全局 ID 依赖接口评审。

## 验证与资源

- x86_64 Intel Xeon VM、Meson `debugoptimized`：每会话 **83,008 B**；
  `bench-tls-parser` 100,000 次：含初始化会话状态的 ClientHello **1124.93 ns/包**，
  无待处理握手时的有保护数据记录 **15.31 ns/包**。不含重组、队列和冷路径签名验证。
- `meson test -C build/native tls-unit tls-pcap-rtc-pipeline3 --print-errorlogs`：
  cmocka 覆盖任意 ClientHello 切分点、截断、超时、缺口、逐出和超限；
  5 个 T13 样本和 3 个 T33 自建样本在 RTC 与 pipeline3 下共 **288/288** 字段一致。
  样本来源、许可证、散列见 `tests/pcap/MANIFEST.yaml`；脚本独立构造 JSON 预期和
  PCAP。重生成证书时密钥、日期、指纹会改变，应同时更新样本和清单。
- GCC/gcov 单测和 PCAP 回归合计覆盖模块生产 C 源码 **725/829 行（87.45%）**。
- 提交 `88a6fd0` 的 x86 `tools/ci_local.sh`（libFuzzer 单独绑核）：
  **26 通过、5 跳过、0 失败**（退出码 0）。
- 同一提交在鲲鹏 72（openEuler 24.03 SP1、GCC 12.3.1、DPDK 24.11.3）原生运行
  `tools/ci_local.sh`：**25 通过、4 跳过、0 失败**（退出码 0）。
  跳过项：ClickHouse DDL（未安装 `clickhouse-local`）、aarch64 Meson configure（由原生构建覆盖）、
  热路径性能基准（T71 未实现）、Suricata 夜间对照。
- 模糊测试：`CC=clang meson setup build/fuzz -Dfuzzing=true`，编译 `fuzz-tls`；
  `python3 tests/pcap/gen/tls_fixture.py --fuzz-corpus build/fuzz/tls-corpus` 生成种子。
  执行 `build/fuzz/dp/proto/tls/fuzz-tls -max_total_time=3600 -max_len=65536 build/fuzz/tls-corpus`；
  持续执行 **3601 秒、90,521,823 次**，无崩溃或 ASan/UBSan 报错。

## 需求对照和进度

| 需求 | 第 1 部分 |
|---|---|
| DP-META-01/03、附录 A.4 | TLS 握手、证书元数据和字段截断；通过 T12 字典 ID 生成 TLV |
| 实现方案 §3.9/§3.10、DP-ANO-06 | TLS SNI/指纹/证书检测缓冲区、自签名和有效期 |
| DP-XDR-02/03/05 | 单事务有界表、结束冲刷、`txn_seq`/`txn_state`；输出层补充全局记录 ID |

- **已完成**：TLS 解析、检测缓冲区、TLV 适配、单测、PCAP 回归、fuzz harness、微基准和双架构原生门禁。
- **未完成**：生产接线。

## T33 第 2 部分：QUIC v1 Initial

- 按 RFC 9001 §5 从首个可验证的客户端 Initial 的 DCID、v1 salt 和
  HKDF-SHA256 派生两方向的密钥、IV 和首部保护密钥。AES 首部解掩码后依
  RFC 9000 附录 A.3 恢复包号，AES-128-GCM 验证成功后才读取帧或更新会话。
  Initial 密钥来自公开信息，GCM 校验不等于对端身份认证。
- 逐个完整 UDP 载荷处理；按长首部 Length 遍历合包。客户端 CRYPTO 以
  offset/位图重组，接受乱序与一致的重传，冲突或超限安全终止。按已有 TLS
  ClientHello 解析器读取 SNI 和客户端 ALPN 提议列表，套用字段截断配置。
- 每会话固定 32 KiB ClientHello 正文上限，无热路径分配、加锁或扩容。每
  Worker 冷路径预分配一份固定 UDP 工作区与 OpenSSL GCM 上下文；AES/SHA
  使用仓库已有 OpenSSL 3.x 依赖。解析器模块内注册并通过固定会话池适配。
- 单槽话单的 `complete` 仅表示已提取 ClientHello，不表示 QUIC 握手成功；
  未能重组时在关闭、超时或缺口输出相应状态。未得到可验证 Initial 不建事务。
  `quic.sni` 检测缓冲区与 QUIC 话单 TLV 分别衔接 T11 和 T12。
- **限制**：仅支持 QUIC v1 Initial；不解密 0-RTT、Handshake 或 1-RTT。
  需要调用方正确标记客户端方向。若从 Retry 后开始捕获，可用该客户端 Initial
  建立密钥；已建立 Initial 状态的会话不跟踪 Retry 换钥或跨五元组连接迁移。
  ECH 仅可见外层 ClientHello；不报告协商 ALPN。
- **需求对照**：DP-META-01/03 和附录 A.4（版本/SNI/ALPN 与截断）；
  §3.9/T11（有界解析/生命周期适配）；DP-XDR-02/03/05（事务状态与话单编码）。
- **验证方法**：`meson test -C build/native quic-unit quic-pcap-rtc-pipeline3 --print-errorlogs`。
  cmocka 用 RFC 9001 附录 A.1–A.3 校验两方向密钥和保护包；合成 PCAP 对
  RTC/pipeline3 逐字段检查。微基准 `build/native/dp/proto/tls/bench-quic-parser`
  包含会话初始化、派生密钥、解密及解析；不含 DPDK 收包或话单序列化。
  x86_64 VM（Meson `debugoptimized`）每会话 **41,472 B**，
  1,200 B Client Initial **19,146.80 ns/包**（100,000 次），PCAP **36/36** 字段一致。
  仅重生成合成 PCAP 需要 Python `cryptography`（已验证 3.4.8，Apache-2.0 或
  BSD-3-Clause）；运行回归和生成 fuzzer 种子不需要该依赖。
- **进度**：第 2 部分完成 Initial 解密、元数据和回归；生产接线待
  [接口评审](../../../docs/interface-change/T33-QUIC解析器接线.md)。
- **下一步**：T34 邮件协议第 1 部分，见 `docs/AI开发提示词.md`「T34 邮件协议」
  →「提示词（第 1 个会话）」。
