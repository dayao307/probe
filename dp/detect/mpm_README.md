# T41 MPM 封装与编译（`dp/detect/mpm_*`）

## 设计说明

本模块在不修改冻结公共接口 `dp/include/mpm.h` 的前提下，在 `dp/detect/mpm_engine.h` 与 `dp/detect/mpm_*.c` 中实现生产级多模/正则匹配封装，接口扩展申请见 [`docs/interface-change/T41-MPM接口扩展.md`](../../docs/interface-change/T41-MPM接口扩展.md)。

1. **编译期后端选择（`mpm_backend.c`）**：
   - 通过 Meson `-Dmpm_lib=auto|hyperscan|vectorscan` 与目标架构宏在编译期区分 x86_64 Hyperscan 与 aarch64 Vectorscan；未安装 `libhs` 时退化为 `MPM_BACKEND_NONE` 并返回 `MPM_ERR_UNAVAILABLE`。
   - `mpm_backend_get_info()` 暴露后端类型、架构、`hs_version()` 原始字符串与解析后的主/次/补丁版本号。
2. **按缓冲区分组编译（`mpm_group.c`）**：
   - 支持最多 32 个逻辑检测缓冲区（`buffer_id` 0..31）和最多 65,536 条模式，每个非空缓冲区独立编译为只读 `hs_database_t`。
   - 全字面量缓冲区直走 `hs_compile_lit_multi()`，原生支持含 `\0` 的任意二进制 `content`；含正则模式（`MPM_PAT_F_REGEX`）的缓冲区自动将字面量编码为 `\xHH` 后统一经 `hs_compile_multi()` 编译。
   - 提供 `mpm_group_compile_rules()` 直接从 T40 `struct rule` 提取 `fast_pattern`（优先显式 `fast_pattern` 及子串截取，否则选最长非取反 `content`，自动继承 `nocase` 并跳过 `has_unsupported` 规则）。
3. **序列化与反序列化（`mpm_serialize.c`）**：
   - 固定小端格式：64 B 头部 + `N × 24 B` 缓冲区条目表 + 紧随其后的各缓冲区序列化数据库字节。
   - 反序列化严格校验魔数（`PMPM`）、格式版本（`1`）、目标架构、后端类型（Hyperscan/Vectorscan）、`libhs` 主/次/补丁版本、长度与条目偏移边界以及覆盖表与载荷的 IEEE CRC32，拒绝跨架构、跨后端、跨版本或损坏输入。
4. **每 Worker Scratch 池与热路径扫描（`mpm_scratch.c`）**：
   - `mpm_scratch_pool_create()` 先跨组内所有已编译缓冲区扩展基准 `hs_scratch_t`，再通过 `hs_clone_scratch()` 为每个 Worker 克隆独占 scratch；`struct mpm_worker_scratch` 按缓存行对齐（x86 64 B / ARM64 128 B），热字段集中于首缓存行避免伪共享。
   - `mpm_group_scan_block()` 与 `mpm_group_scan_buf()` 在热路径中零 `malloc/free`、无锁、无系统调用、无日志；空缓冲区 O(1) 跳过；超出 `MPM_GROUP_MAX_SCAN_BYTES`（1 MiB）时走降级路径、递增 `limit_drops` 并返回 `MPM_ERR_LIMIT`；回调返回非 0 可提前中止扫描并正常返回 `MPM_OK`。

5. **流模式与会话流状态（`mpm_stream.c`、`mpm_stream_flow.h`）**：
   - `mpm_group_compile_ex()` 可按缓冲区选择 `MPM_MODE_STREAM`（含 `SOM_LEFTMOST` 时使用 `HS_MODE_SOM_HORIZON_MEDIUM`）。
   - `mpm_stream_pool_create()` 在管理面为每个流模式缓冲区（最多 8 个）一次性 `hs_open_stream()` 预开 `streams_per_buffer` 个流状态，并预分配 `session_capacity` 个缓存行对齐的 `struct mpm_session_stream`，上限 `MPM_STREAM_MAX_SESSIONS`（1,048,576）。
   - 热路径：`mpm_stream_acquire()` O(1) 出栈会话句柄；`mpm_stream_scan()` 首次扫描某缓冲区时 O(1) 取流状态并调用 `hs_scan_stream()`，命中偏移相对该会话该缓冲区的流起点；`mpm_stream_release()` 以 `hs_reset_stream()` 上报流尾（EOD，如 `$` 锚定）命中并重置复用，全程零 `malloc/free`、无锁。
   - 降级与计数：会话句柄耗尽返回 `NULL`（`acquire_fail`）；流状态耗尽返回 `MPM_ERR_LIMIT`（`stream_exhausted`）；`max_stream_bytes` 深度截断（`depth_truncated`）；回调中止后该流不再上报直至释放；`hs` 错误计入 `scan_errors`。
   - 会话挂接：`mpm_flow_stream_attach()` / `mpm_flow_stream_detach()` 把句柄存入 `struct dp_flow.cl3.detect_state`（T11 约定由 detect 阶段独占），会话结束或老化时 detach 归还；池按 Worker 创建，同一会话只由其所属 Worker 访问。
6. **规则文本编译与控制面 cgo（`mpm_rules.c`、`ctl/rulecomp`）**：
   - `mpm_rules_compile_text()` 以 T40 `rule_file_feed()` 流式解析 Suricata 规则文本，经 `mpm_rule_fast_pattern()` 提取 fast pattern 后调用 `mpm_group_compile_ex()`，输出 `struct mpm_rules_stats`（记录、解析、拒绝、不支持、无 fast pattern、模式数、解析与编译耗时）。
   - `ctl/rulecomp` 通过 cgo 直接编译同一份 `dp/detect` C 源文件（`c_*.c` 转发），提供 `Compile` / `Inspect` / `Verify` / `Scan` 与 `Backend`，产出的序列化库即数据面 `mpm_group_deserialize()` 的输入。
7. **x86/ARM 一致性（`mpm_consistency.c`、`mpm_rulegen.h`）**：
   - `mpm_rulegen.h` 只用整数运算生成确定性规则（1,200 条，覆盖 7 个缓冲区、`nocase`、二进制 `|0d 0a|`）与 64 个会话的确定性流量。
   - 两侧各自编译同一规则文本，对排序后的 `(会话, 缓冲区, 规则 ID, from, to)` 求 FNV-1a 摘要，与仓库内 `mpm_consistency.expected` 逐字比对；同时校验流模式（随机分段、8 会话交错）与整块扫描结果逐条一致。数据库不跨架构复用。
8. **3 万条规则编译报告（`mpm_report.c`）**：`mpm-compile-report --count 30000` 输出解析、编译、序列化/反序列化耗时、库/scratch/流状态大小与 RSS；`tools/ci_local.sh` 以 ≤ 30 s、峰值 RSS ≤ 1024 MiB 作为门禁。

## x86/ARM 一致性结果

| 平台 | 后端 | 规则 | 模式 | 命中 | 摘要 |
|---|---|---|---|---|---|
| x86_64 | Hyperscan 5.4.0 | 1,200 | 1,200 | 2,545 | `0xe2b5c9fcd4726f54` |
| aarch64（鲲鹏 920） | Vectorscan 5.4.11 | 1,200 | 1,200 | 2,545 | `0xe2b5c9fcd4726f54` |

## 3 万条规则编译耗时与内存报告

生成规则：30,000 条单 `content` 字面量规则，均匀分布于 payload、`http.uri`、`http.host`、`http.user_agent`、`dns.query`、`tls.sni`、`file.data`；1/3 为 `nocase`，1/7 带二进制后缀。复现：`build/native/dp/detect/mpm-compile-report --count 30000`。

| 指标 | x86_64（Hyperscan 5.4.0） | aarch64 鲲鹏 920（Vectorscan 5.4.11） |
|---|---|---|
| 规则文本 | 3.16 MiB | 3.16 MiB |
| 解析 + fast_pattern 提取 | 39.3 ms | 69.1 ms |
| 块模式编译（7 个缓冲区） | 622.2 ms | 972.1 ms |
| payload/file.data 流模式编译 | 657.8 ms | 947.3 ms |
| 序列化 / 反序列化 | 60.8 / 54.7 ms | 104.7 / 105.6 ms |
| 数据库（= 序列化镜像） | 5.09 MiB | 5.09 MiB |
| 每 Worker scratch | 2.3 KiB | 2.3 KiB |
| 每会话流状态（2 个流缓冲区） | 88 B | 88 B |
| 1,024 会话流状态池 | 0.24 MiB | 0.24 MiB |
| 编译后 RSS 增量 / 进程峰值 RSS | 24.1 / 47.6 MiB | 24.7 / 47.6 MiB |

结论：3 万条规则编译时间小于 1 s、内存小于 50 MiB，满足 DP-IDS-02 的规模要求；真实 ET Open 规则含大量正则，编译耗时会更高，T42 接入真实规则集后复测。

## 设计决策

- **不与冻结 `dp/include/mpm.h` 符号冲突**：所有新增符号采用 `mpm_backend_*`、`mpm_group_*`、`mpm_serial_*`、`mpm_scratch_pool_*`、`mpm_worker_scratch_*` 命名，复用 `enum mpm_status`、`enum mpm_mode` 与 `struct detect_buf`，可与 `probe-dp-interfaces` 直接共链。
- **跨架构严格禁止共用**：数据库在序列化头中显式记录 `arch`、`backend` 与 `ver_major/minor/patch`，并在反序列化阶段强校验，避免隐式依赖底层库的错误码行为。
- **流状态预开 + 重置复用**：热路径不调用 `hs_open_stream()` / `hs_close_stream()`（二者会分配/释放内存），改为管理面预开、会话结束 `hs_reset_stream()`；流状态与会话句柄分离，只有真正出现流缓冲区数据的会话才占用流状态。
- **会话挂接不改冻结结构**：复用 `dp_flow.cl3.detect_state`，无需修改 `dp/include/flow.h`。
- **热更新 scratch 兼容**：提供 `mpm_scratch_pool_grow()` 在管理面为新旧双缓冲数据库预扩展 scratch，配合调用方 C11 `__atomic` release/acquire 指针切换与 RCU 回收，确保热路径无锁。

## 第三方依赖

| 名称 | 版本 | 许可证 | 链接方式 |
|---|---|---|---|
| Hyperscan（x86_64） | 5.4.x | BSD-3-Clause | pkg-config (`libhs`) |
| Vectorscan（aarch64） | 5.4.x | BSD-3-Clause | pkg-config (`libhs`) |

未新增除项目既定 `libhs` 外的第三方依赖；未拷贝或链接任何 GPL 代码。

## 已知限制及需求对照

| 需求编号 | 本分片范围 |
|---|---|
| DP-IDS-02 | 支持最多 65,536 条模式编译与按缓冲区分组；3 万条规则编译 < 1 s、< 50 MiB（见上表与门禁） |
| DP-IDS-03 | 提供编译期 Hyperscan/Vectorscan 加速、每 Worker 独立缓存行对齐 scratch 与热路径零分配块扫描及微基准 |
| DP-IDS-04 | 支持按协议上下文缓冲区（`http.uri`/`http.host`/`dns.query`/`tls.sni` 等）独立分组编译与 O(1) 定点扫描 |
| DP-IDS-05 | 只读不可变数据库、`mpm_scratch_pool_grow()` 与 `ctl/rulecomp` 控制面编译/校验已就绪；RCU 装配与下发通道在 T42 完成 |
| 验收：x86 与 ARM 同一规则集匹配一致 | `mpm-consistency` 两侧摘要一致，纳入 `meson test` |

当前已知限制：
- 流状态池按 Worker 创建且非线程安全；会话迁移 Worker 时须先 detach。流状态池绑定一个数据库版本，热更新后新会话用新池，旧会话在老化时归还旧池（RCU 回收由 T42 装配）。
- 流尾命中统一由 `mpm_stream_release()` 回调上报，不区分缓冲区；需要区分时按缓冲区分别建池。
- 一致性测试与编译报告使用生成规则；真实规则集（含 pcre）的对照与复测随 T42 进行。
- `ctl/rulecomp` 依赖 cgo 与本机 `libhs`（`pkg-config libhs`），产物只能在同架构、同后端、同版本数据面加载。

## 进度

- **已完成（第 1 部分）**：`mpm_*` 统一扩展接口与编译期 Hyperscan/Vectorscan 选择、按缓冲区分组编译（含二进制字面量/正则混合及 T40 `fast_pattern` 提取）、带架构/后端/版本/CRC32 校验的序列化与反序列化、每 Worker 缓存行对齐 scratch 池与热路径零分配块扫描、cmocka 单测、`fuzz-mpm` libFuzzer harness、`bench-mpm` 热路径微基准、接口变更申请。
- **已完成（第 2 部分）**：流模式（`hs_scan_stream`，流状态池与 `dp_flow.cl3.detect_state` 挂接）、规则文本编译、控制面 cgo 编译接口 `ctl/rulecomp`、x86/ARM 匹配一致性测试、3 万条规则编译耗时与内存报告及门禁、`fuzz-mpm` 规则文本与流扫描路径。
- **未完成**：公共声明提升至 `dp/include/mpm.h` 待接口评审；RCU 装配与规则下发在 T42。
- **下一步**：T42 检测运行时，见 [AI 开发提示词](../../docs/AI开发提示词.md#t42-检测运行时)。
