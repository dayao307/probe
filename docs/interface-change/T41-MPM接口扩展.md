# T41 MPM 封装与编译接口扩展

## 原因

冻结的 `dp/include/mpm.h` 为阶段 1 验证后端可用性的最小封装，无法满足 T41/T42 及控制面离线编译的实际需求：

1. **容量与模式受限**：`MPM_MAX_PATTERNS` 仅 256，无法承载 1 万~3 万条规则（DP-IDS-02）；`struct mpm_pattern` 仅接受 NUL 终止的正则字符串与单一 `CASELESS` 标志，不支持含 `\0` 的二进制 `content` 字面量、以及 `DOTALL` / `MULTILINE` / `SINGLEMATCH` / `SOM_LEFTMOST` 等标志。
2. **多 Worker 并发与 RCU 热更新受限**：`struct mpm_ctx` 将单一只读数据库与单一可变 `scratch` 绑定，无法让多个 Worker 并发共享同一份 RCU 发布的只读数据库并各自独占缓存行对齐的 `scratch`。
3. **缺少按缓冲区分组与命中详情**：缺少按 `detect_buf.buffer_id` 分组管理多个数据库的集合结构；`mpm_scan_block` 仅返回 `match_count`，不返回命中模式 ID 与起止偏移（`from`/`to`），无法支撑 T42 候选规则校验与告警高亮。
4. **缺少序列化与平台校验**：规则编译需在 `probe-ctl`（cgo）侧完成并序列化下发，数据面反序列化加载（DP-FLT-07）；现有接口缺少序列化/反序列化以及架构、后端、版本、完整性校验头。

## 建议改法

在后续接口评审窗口中，建议对 `dp/include/mpm.h` 做向后兼容扩展（保留既有 `mpm_ctx` / `mpm_compile` / `mpm_scan_*` 符号不变），新增：

1. 编译期后端与架构自省接口：`mpm_backend_get_info()`（区分 Hyperscan / Vectorscan 与 x86_64 / aarch64）。
2. 按缓冲区分组的只读数据库接口：`mpm_group_compile()` / `mpm_group_compile_ex()` / `mpm_group_destroy()`，支持最多 65,536 条模式、二进制字面量与正则混合、最多 32 个逻辑缓冲区。
3. 序列化与反序列化接口：`mpm_group_serialize()` / `mpm_group_deserialize()`，带固定小端封装头（魔数、格式版本、架构、后端、libhs 版本与 CRC32 校验），拒绝跨架构与损坏数据。
4. 每 Worker 独立 `scratch` 池与热路径零分配扫描：`mpm_scratch_pool_create()` / `mpm_scratch_pool_grow()` / `mpm_scratch_pool_destroy()`、`mpm_group_scan_block()` / `mpm_group_scan_buf()`（回调返回 `id/from/to`）。
5. 流模式（第 2 部分已在 `dp/detect/mpm_engine.h` 实现）：`mpm_stream_pool_create()` / `mpm_stream_pool_destroy()` / `mpm_stream_pool_get_stats()`、`mpm_stream_acquire()` / `mpm_stream_scan()` / `mpm_stream_scan_buf()` / `mpm_stream_release()`。管理面为每个流模式缓冲区预开 `hs_stream_t`，热路径只做 O(1) 出入栈与 `hs_scan_stream()`，会话结束用 `hs_reset_stream()` 上报流尾命中并复用状态，零分配。
6. 会话挂接（`dp/detect/mpm_stream_flow.h`）：`mpm_flow_stream_attach()` / `mpm_flow_stream_detach()` 把 `struct mpm_session_stream *` 存入冻结的 `struct dp_flow.cl3.detect_state`（T22 已预留的检测阶段私有句柄），不改变 `dp_flow` 布局。建议评审时在 `flow.h` 注释中明确 `detect_state` 由 T41/T42 检测阶段独占、会话老化前须调用 detach。
7. 规则文本编译（控制面用）：`mpm_rule_fast_pattern()`、`mpm_rules_compile_text()` 与 `struct mpm_rules_stats`；`ctl/rulecomp` 通过 cgo 直接编译同一份 C 源文件，保证控制面产出的序列化库与数据面加载器格式一致。

## 影响的模块

- `dp/detect/`（T41、T42）：当前与后续检测运行时。
- `dp/core/`（T20）：管理线程反序列化数据库与 RCU 发布、Worker 初始化阶段分配每核 `scratch`。
- `ctl/rulecomp/`（T41 第 2 部分）：控制面规则编译与序列化下发（已实现 `Compile` / `Inspect` / `Verify` / `Scan`）。
- `dp/include/flow.h`（只读）：复用 `cl3.detect_state` 挂接流状态，不改布局。
- `dp/include/mpm.h`：待评审后合并扩展声明。

## 当前过渡方案

不修改冻结的 `dp/include/mpm.h` 与 `schema/`。本分片先在 `dp/detect/mpm_engine.h` 及 `dp/detect/mpm_*.c` 中提供模块内适配实现，复用 `dp/include/mpm.h` 的 `enum mpm_status`、`enum mpm_mode` 与 `dp/include/detect_buf.h` 的 `struct detect_buf`，符号名与现有 `dp/core/mpm.c` 完全无冲突。待接口评审通过后再将公共声明提升至 `dp/include/mpm.h`。
