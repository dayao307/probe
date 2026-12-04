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

## 设计决策

- **不与冻结 `dp/include/mpm.h` 符号冲突**：所有新增符号采用 `mpm_backend_*`、`mpm_group_*`、`mpm_serial_*`、`mpm_scratch_pool_*`、`mpm_worker_scratch_*` 命名，复用 `enum mpm_status`、`enum mpm_mode` 与 `struct detect_buf`，可与 `probe-dp-interfaces` 直接共链。
- **跨架构严格禁止共用**：数据库在序列化头中显式记录 `arch`、`backend` 与 `ver_major/minor/patch`，并在反序列化阶段强校验，避免隐式依赖底层库的错误码行为。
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
| DP-IDS-02 | 支持最多 65,536 条模式编译与按缓冲区分组；3 万条规则编译耗时与内存报告在第 2 部分产出 |
| DP-IDS-03 | 提供编译期 Hyperscan/Vectorscan 加速、每 Worker 独立缓存行对齐 scratch 与热路径零分配块扫描及微基准 |
| DP-IDS-04 | 支持按协议上下文缓冲区（`http.uri`/`http.host`/`dns.query`/`tls.sni` 等）独立分组编译与 O(1) 定点扫描 |
| DP-IDS-05 | 预留只读不可变数据库与 `mpm_scratch_pool_grow()` 支持热加载；完整 RCU 装配与控制面编译下发在第 2 部分及 T42 完成 |

当前已知限制：
- 流模式（`hs_scan_stream` 及挂在会话上的流状态池）尚未实现，留待第 2 部分。
- 控制面 Go/cgo 编译包 `ctl/rulecomp` 尚未创建，留待第 2 部分。
- x86/ARM 跨平台匹配结果一致性对照及 3 万条规则编译耗时/内存报告留待第 2 部分。

## 进度

- **已完成（第 1 部分）**：`mpm_*` 统一扩展接口与编译期 Hyperscan/Vectorscan 选择、按缓冲区分组编译（含二进制字面量/正则混合及 T40 `fast_pattern` 提取）、带架构/后端/版本/CRC32 校验的序列化与反序列化、每 Worker 缓存行对齐 scratch 池与热路径零分配块扫描、cmocka 单测、`fuzz-mpm` libFuzzer harness、`bench-mpm` 热路径微基准、接口变更申请。
- **未完成**：流模式（`hs_scan_stream`，流状态挂在会话上）、控制面 cgo 编译接口（`ctl/rulecomp`）、x86/ARM 匹配结果一致性测试、3 万条规则编译耗时与内存报告。
- **下一步**：本分片合入后在 `feature/T41-part2` 完成第 2 部分，详见 [T41 续接提示词](../../docs/AI开发提示词.md#t41-mpm-封装与编译)。
