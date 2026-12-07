# T42 检测运行时（第 1–2 部分）

## 使用与设计

管理面用 T40 `rule_parse()` 生成规则对象，交给 `engine_compile()` 编译成只读检测库。
规则对象须保持有效直到检测库释放。每个检测 Worker 预建一个
`engine_worker`，生产模式用 NUMA 侧 DPDK 大页分配 Worker 工作区；
T41 MPM scratch、PCRE2 JIT 栈、flowbits 池和阈值表也在管理面预建（按规则需求分配）。
释放次序为会话 flowbits、Worker、检测库、规则。
各 Worker 独占工作区，检测库可只读共享；不提供跨核的全局可变状态或热切换协议。

`dp_detect_stage` 实现 T11 `dp_stage`：通过模块内的 `engine_buffers_fn`
适配器读取当前 mbuf 的元数据及会话，获取当前检测单元的缓冲区快照，
宿主通过 `engine_context_fn` 提供当前检测单元的连接状态、流视图标志和单调时钟，
并为每个 Worker 设置 `dp_stage_ctx.user_data`。检测仅写归属 detect 的
`flowbits_handle`、`alert_count` 和当前报文的告警抓包标志，不丢包、不持有报文缓冲区。
符合规则且未被抑制时同步回调 `engine_alert`：规则 SID/rev、动作、msg/classtype、
会话 ID、触发包元数据和正项的命中区间。指针只在回调期间有效，异步出口须复制所需字段；
回调须遵循 Worker 热路径约束，且不能重入同一 Worker。离线驱动可直接调用 `engine_scan()`。

按逻辑缓冲区 ID 调度，T41 提取的正向 fast pattern 只提供候选；
一个规则索引只编译一个模式，T41 单次命中标志限制每规则一次候选。
使用内部索引而不把外部 SID 直接当数组下标。无正向 fast pattern 的
规则（例如纯 PCRE 或否定 content）在所需缓冲区齐全时走有界候选回退。
不支持的规则和 T3 离线规则不参与在线扫描；仅规则头或流条件的规则也走有界回退，
不要求报文存在 payload 视图。

## 设计决策

- 防止不相关报文产生告警：先校验规则头，支持 `ip/tcp/udp/icmp/icmpv6/sctp/http`、
  IPv4/IPv6 CIDR、端口范围、列表/排除和 `<>`；HTTP 依据识别阶段的 app ID，
  暂拒绝未解析的变量或其他应用协议头。
  `flow` 校验会话方向、连接/流快照和分片标志；未知状态不满足 established 或
  not_established；未标注为 stream 的单元视为 packet，stateless 不要求连接状态。
- `flags` 支持 TCP 包的精确标志组合（例如 `S`、`FPU`、`0`），不支持掩码或修饰符。
  检测阶段从解码后的 L4 头读取标志；分片、流单元或标志未知时不匹配。
- flowbits 名称区分大小写，在检测库内映射成最多 256 位。先校验 `isset/isnotset`
  （支持 `&` 全部和 `|` 任一），整条规则通过才按选项顺序执行 `set/unset/toggle`。
  有 flowbits 的检测库按规则输入顺序校验候选；同包后续规则看得到之前规则的更新。
  noalert 和阈值抑制不阻止更新。无会话时不满足位条件；池耗尽则跳过该规则的命中并计数。
  每 Worker 池上限为 4,096 个会话；宿主须保证双向会话检测核亲和，在其拥有
  Worker 上调用 `engine_flow_release()` 后才能复用会话或销毁 Worker。
- 阈值以规则索引和源、目的、无序 IP 对或规则本身为键（不含端口）。
  从第一次命中起开固定时间窗，`limit` 报前 N 次，`threshold` 每 N 次报一次，
  `both` 仅报第 N 次。4,096 组×4 路，每次最多查 4 个槽；只替换过期槽，不驱逐
  活跃计数，组满或无有效时间时保守抑制并计数。每 Worker 使用同一单调时基，
  乱序时间不回退窗口。当前只在 Worker 内聚合，不是跨核的全局阈值。
- `pass` 不生成本规则告警；其他支持的动作标记在事件中，旁路探针不丢包或发送拒绝报文。
  生产动作优先级、XDR 序列化及全局事件 ID 不由本模块实现。
- 仅阶段适配器在确实生成告警后标记当前包，多个规则告警也仅标记一次。
  下游 T26 PCAP 阶段消费专用包标志，不依赖会话告警位，不把 T24 的
  `detect_store` 当作 T42 告警；无会话仍可存触发包，有会话则沿用 T26
  策略的预缓存、触发后包数、字节配额及有界写盘队列。建议告警策略配
  `pre_packets=16`、`post_packets=16` 并预留相应 Worker 缓存和预算。
- 画像默认关闭；启用时在所有者 Worker 停扫后按规则索引预分配计数，
  每 1,024 次有效检查采样一次，记录此检查单元中每个到达校验的候选规则
  的校验次数、通过次数和 TSC 周期。区间包括规则头、流/flowbits 条件和
  内容验证，不含 MPM、状态更新、阈值抑制、告警及 PCAP 出口；
  周期含计时器自身开销。禁用不清空样本。调用方只能在拥有者核读取，
  按规则库版本聚合 SID/rev；周期性流量可能与固定采样间隔对齐，
  样本计数不能当成精确总量使用。
- T41 兼容性修复：旧版 libhs 5.2.1 的字面量编译入口用 `strlen` 检查长度。
  MPM 在编译阶段为每个字面量追加 NUL，并继续传入原始字节长度，既不读取
  字面量之后的未初始化字节，也不截断含内部 NUL 的模式。
- 单次检测接收同一方向、同一检测单元的完整快照，每个逻辑 ID 至多一段。
  部署适配器须把协议模块的实际 ID 转换成 `RULE_BUFFER_*`；同一快照不得
  混合不同事务。未知/无效视图计数并跳过，重复 ID 拒绝整批快照。
  缺失或标记截断的视图不参与校验，不能因缺失内容让否定项或正则尾锚点误命中。
- `offset` 是绝对起点，`depth` 是从该点开始的最大搜索长度。
  `distance` 相对同一缓冲区上一个正命中的末尾，允许负数（下限截在 0）；
  `within` 限制匹配结束不超过上一末尾加该值。绝对限制不得与相对限制混用；
  不支持取自变量的数字。content 按二进制匹配，`nocase` 仅折叠 ASCII。
- 相对项失败时迭代尝试同一逻辑缓冲区内可作为新锚点的其他出现位置，
  否定项不改变锚点。只返回最终成功路径中正项的半开偏移 `[start,end)`，
  坐标属于对应缓冲区，不是 mbuf 偏移，也不逆映射归一化前的字节。
- PCRE 支持标志 `i/s/m/x/A/E/G/R`；`R` 从同缓冲区的上一个正命中末尾开始。
  不支持旧式缓冲区标志，请使用粘滞缓冲区；不支持 UTF 模式、未 JIT 编译的正则
  或解释器回退。相对回溯尝试新的搜索起点，不枚举 PCRE 在同一起点的备选结果。
  JIT 调用每次最多 10,000 次内部匹配步骤并使用固定 64 KiB JIT 栈。
- 上限：65,536 条规则、262,144 个内容项、4,096 个正则、32 MiB
  content 字节、1,024 条无 fast pattern 规则；每个视图最多 1 MiB。
  每次扫描最多 1,024 个候选、16,384 次项检查、4 MiB 字面量输入遍历及
  256 次 JIT 调用。超限无需分配内存，只保留已完成的结果并计数；
  `engine_worker_stats()` 只能由该 Worker 的所有者读取。

## 依赖

新增 PCRE2 8 位库，最低版本 **10.39**，**BSD-3-Clause**，使用系统共享库
`libpcre2-8`（必须启用 JIT）。Ubuntu 22.04 安装 `libpcre2-dev`；
openEuler 安装 `pcre2-devel`。只调用 `mpm_*` 家族：T41 负责字面量候选，
本模块的私有 PCRE2 适配负责最终正则校验。不直接链接或复制 Suricata 代码。
字面量候选需要项目现有的 Hyperscan/Vectorscan 后端。

## 已知限制及需求对照

| 需求编号 | 当前覆盖 |
| --- | --- |
| DP-IDS-01 | 支持规则头子集、content、位置约束、nocase、PCRE2 JIT 子集、flow、flowbits、TCP flags（精确匹配）、threshold |
| DP-IDS-03 | T41 MPM 预筛和 PCRE2 JIT；按规则采样画像；尚未测全量生产规则的性能 |
| DP-IDS-04 | 分逻辑缓冲区调度，禁止不同缓冲区共享相对锚点；真实生产者装配待接口评审 |
| DP-IDS-05 | 支持 Worker 内阈值抑制和规则头的地址排除；生产动作优先级、资产过滤、跨核聚合及 RCU 换代未接入 |
| DP-IDS-06 | 生成含正向命中偏移的告警并通知下游 T26 抓取当前包及策略窗口；未接入 XDR 或下载关联 |
| DP-IDS-07 | 可消费外部重组、归一化后的完整视图；不自行重组，也未接入 T41 增量流扫描 |

生产侧缓冲区传递和增量流接线见
[缓冲区接口变更申请](../../../docs/interface-change/T42-检测缓冲区快照.md)。
连接状态快照、flowbits 回收及告警序列化见
[流状态与告警偏移接口变更申请](../../../docs/interface-change/T42-流状态与告警偏移.md)。
包级抓包标志及画像交接见
[检测抓包与画像接口变更申请](../../../docs/interface-change/T42-检测抓包与画像.md)。
本分片不修改 `dp/include/` 或 `schema/`。

## 测试与进度

- `meson test -C build/native detect-engine-unit detect-engine-pcap --print-errorlogs`：
  cmocka 覆盖位置限制、命中偏移、跨视图校验、候选上限、PCRE JIT、flow 条件、
  flowbits 生命周期、阈值和告警元数据；PCAP 从现有 `sample-01.pcap` 重放，
  使用单会话桩，逐字段核对 RTC 与三级 pipeline 的告警 JSONL 及告警前/触发/告警后
  的 PCAP 入环顺序和窗口上限。该 JSONL 为回归专用，不是告警 schema。
- `meson test -C build/native -v detect-engine-profile`：交替开关画像重放相同
  PCAP，使用线程 CPU 时间，输出两组 ns/包及配对开销中位数，要求 < 2%。
  不包含包解码、出口或日志；不在 ASan/UBSan 构建上执行性能比较。
- [T13 离线评估与 Suricata 对照](../../../tests/detect/README.md)：基于 T13 清单按
  PCAP 统计正确类别检出和负样本误报；对照仅以独立进程运行 Suricata。
- `build/fuzz/dp/detect/fuzz-engine -max_total_time=600`：变异缓冲区数据和调度信息；
  由 libFuzzer、ASan 和 UBSan 构建（`-Dfuzzing=true`）。
- 已完成：规则画像、告警触发 T26 抓包适配和 T13 对照评估工具；此前已交付
  块视图调度、内容/流条件校验、阈值抑制、带偏移告警和测试入口。
- 未完成：T13 全类别检出门槛仍需具备行为证据的样本与授权规则集验证。
  生产装配、增量流、跨核阈值、会话关闭接线、XDR 映射、画像合并和控制面 Top50
  待接口评审。验收通过后下一任务为
  [T43 IOC 引擎](../../../docs/AI开发提示词.md#t43-ioc-引擎)「提示词（第 1 个会话）」。
