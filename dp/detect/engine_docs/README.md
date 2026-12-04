# T42 第 1 部分：检测内容运行时

## 使用与设计

管理面用 T40 `rule_parse()` 生成规则对象，交给 `engine_compile()` 编译成只读检测库。
规则对象须保持有效直到检测库释放。每个检测 Worker 预建一个
`engine_worker`，生产模式用 NUMA 侧 DPDK 大页分配 Worker 工作区；
T41 MPM scratch 和 PCRE2 JIT 栈也在管理面预建。释放次序为 Worker、检测库、规则。
各 Worker 独占工作区，检测库可只读共享；不提供跨核的全局可变状态或热切换协议。

`dp_detect_stage` 实现 T11 `dp_stage`：通过模块内的 `engine_buffers_fn`
适配器读取当前 mbuf 的元数据及会话，获取当前检测单元的缓冲区快照，
不修改会话、不丢包、不持有缓冲区指针。宿主必须为每个 Worker 设置
`dp_stage_ctx.user_data`，视图及其数据须持续有效到本次调用结束。
校验通过后同步回调原规则及正项的命中区间，**仅说明内容条件通过，不是告警**
（不表示规则头、流属性、阈值或动作已经生效）。回调须遵循 Worker 热路径约束，
且不能重入同一个 Worker。离线驱动可直接调用 `engine_scan()`。

按逻辑缓冲区 ID 调度，T41 提取的正向 fast pattern 只提供候选；
一个规则索引只编译一个模式，T41 单次命中标志限制每规则一次候选。
使用内部索引而不把外部 SID 直接当数组下标。无正向 fast pattern 的
规则（例如纯 PCRE 或否定 content）在所需缓冲区齐全时走有界候选回退。
不支持的规则和 T3 离线规则不参与在线扫描；无内容条件的规则留给后续分片。

## 设计决策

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
| DP-IDS-01 | 支持 content、位置约束、nocase、PCRE2 JIT 子集；不执行规则头、flow、flowbits、threshold |
| DP-IDS-03 | T41 MPM 预筛和 PCRE2 JIT；尚未测全量规则的性能指标 |
| DP-IDS-04 | 分逻辑缓冲区调度，禁止不同缓冲区共享相对锚点；真实生产者装配待接口评审 |
| DP-IDS-05 | 不执行动作、阈值、资产/地址排除或 RCU 规则换代 |
| DP-IDS-06 | 未生成告警或抓取触发 PCAP |
| DP-IDS-07 | 可消费外部重组、归一化后的完整视图；不自行重组，也未接入 T41 增量流扫描 |

生产侧缓冲区传递和增量流接线见
[接口变更申请](../../../docs/interface-change/T42-检测缓冲区快照.md)。本分片不修改
`dp/include/` 或 `schema/`。

## 测试与进度

- `meson test -C build/native detect-engine-unit detect-engine-pcap --print-errorlogs`：
  cmocka 覆盖位置限制、命中偏移、跨视图校验、候选上限、PCRE JIT 及错误路径；
  PCAP 从现有 `sample-01.pcap` 重放，逐字段核对 RTC 与三级 pipeline 的 JSONL
  内容命中输出。该 JSONL 为回归专用，不是告警 schema。
- `meson test -C build/native --benchmark -v detect-engine`：重复检测相同 PCAP
  样本，输出 ns/包。它衡量内容检测，不包含包解码、出口或日志。
- `build/fuzz/dp/detect/fuzz-engine -max_total_time=600`：变异缓冲区数据和调度信息；
  由 libFuzzer、ASan 和 UBSan 构建（`-Dfuzzing=true`）。
- 已完成：块视图调度、候选校验和测试入口。生产装配、增量流及工作区生命周期
  需统一接口；尚未运行任务级攻击检出、误报或 Suricata 对照。
- 下一步：本分片合入后，按 [T42 续接提示词（第 2 个会话）](../../../docs/AI开发提示词.md#t42-检测运行时)
  实现 flow、flowbits、threshold 和携带命中偏移的告警事件。第 3 部分再进行
  性能画像、触发报文送 PCAP 以及 T13 评估。
