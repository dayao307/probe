# dp/filter — 过滤与分流（DP-FLT / T24）

本模块实现探针数据面的报文过滤、规则热更新、网卡硬件规则下沉、白名单仅统计、大象流识别旁路与分流负载不均衡监测，对外提供符合 T11 阶段接口的 `dp_filter_stage`（支持 RTC 与 pipeline 双调度模式）。

## 需求对照

| 需求编号 | 需求摘要 | 实现位置与说明 |
|---|---|---|
| DP-FLT-01 | 五元组、VLAN、MAC、端口、协议、TCP 标志过滤；动作：丢弃 / 仅统计 / 检测 / 检测并存储 | `filter_acl.c`、`filter_stage.c`；支持 `DROP` / `STATS_ONLY` / `DETECT` / `DETECT_STORE`（自动置 `PKT_META_F_PCAP_CANDIDATE`） |
| DP-FLT-02 | IP 地址段、端口范围、掩码匹配；≥ 4K（硬件）/ ≥ 64K（软件） | `filter_acl.c`（IPv4/IPv6 `rte_acl`，上限 128K，单测验证 64,000 条）、`filter_hw.c`（`rte_flow` 上限 4,096 条） |
| DP-FLT-03 | BPF 表达式过滤（tcpdump 语法） | `filter_bpf.c`：控制面 `pcap_compile()` → DPDK `rte_bpf_convert()` → 数据面 `rte_bpf_load()` / `rte_bpf_exec_burst()`（自动启用平台原生 JIT） |
| DP-FLT-04 | 白名单流量"仅统计不检测" | `filter_stage.c`：`STATS_ONLY` 动作计入 `whitelist_bypasses`，支持 `DP_NEXT_STAGE(stats_only_stage_id)` 跳过检测阶段或写入过滤决策元数据 |
| DP-FLT-05 | 对称哈希分流（含隧道内层五元组） | 复用 T20 `dp/io/dp_port.c`（网卡对称 Toeplitz）与 `dp/core/dp_symhash.c`（软件对称哈希）；本模块通过统一 `dp_stage` 无状态适配多核分流 |
| DP-FLT-06 | 分流负载不均衡监测（默认 30%）与大象流识别旁路 | `filter_elephant.c`：`dp_filter_imbalance_check()` 计算核间负载差值占比；`dp_filter_check_elephant()` 按默认 1 MB 阈值识别大象流，旁路为 `STATS_ONLY` 并通过无锁 SPSC 环上报管理线程可选下沉 `rte_flow` |
| DP-FLT-07 | 规则变更热生效，不中断业务、不丢包，生效时间 ≤ 5 s | `filter_mgr.c`：不可变规则集快照 + C11 `_Atomic` acquire/release 原子发布 + `dp_rcu_domain` 宽限期延迟回收；单测实测 64K 规则构建 + 热切换 < 2 s |

## 设计说明与设计决策

1. **双栈 `rte_acl` 字段布局**：
   - IPv4 键固定 20 B（8 字段：`proto`、`src_ip` CIDR、`dst_ip` CIDR、`src_port` 范围、`dst_port` 范围、`vlan_id` 掩码、`tcp_flags` 掩码、`port_id` 掩码），IPv6 键固定 44 B（14 字段，源/目的 IPv6 各拆为 4 段 32 位前缀掩码），严格符合 `rte_acl` 首字段 1 B + 后续 4 B 对齐分组要求。
   - MAC 地址过滤作为 ACL 规则可选扩展字段，仅在命中带 MAC 约束的候选规则时执行 O(1) 6 字节掩码校验，不影响纯五元组 64K 规则的向量化吞吐。
2. **BPF 两段式编译加载**：
   - `dp_filter_bpf_compile()` 供控制面/冷路径调用，通过 `pcap_open_dead(DLT_EN10MB, 65535)` + `pcap_compile()` + `rte_bpf_convert()` 生成独立于 EAL 内存的 `dp_filter_bpf_bytecode`；`pcap_compile` 使用互斥锁序列化以规避部分 libpcap 版本的全局解析器状态竞争。
   - `dp_filter_bpf_load()` 在数据面加载为 `struct rte_bpf *` 并通过 `rte_bpf_exec_burst()` 批量执行，兼容 `RTE_BPF_ARG_PTR_MBUF` 与 `RTE_BPF_ARG_PTR` 两种参数类型。
3. **`rte_flow` 能力探测与自动退回软件**：
   - `dp_filter_hw_probe()` 在安装任何硬件规则前先用 `rte_flow_validate()` 探测端口对 IPv4/IPv6 与 `DROP`/`COUNT`/`MARK` 的支持情况。
   - 遇到端口不支持、非精确端口范围、超过 4K 硬件表上限或 `validate/create` 失败时，自动返回 `DP_FILTER_HW_FALLBACK_SW` 并递增 `hw_fallback_sw`，由软件 ACL 无缝兜底。
   - 底层操作通过 `struct dp_filter_hw_ops` 注入，默认绑定真实 DPDK `rte_flow_*`，无物理网卡的 CI 可注入 mock 验证全部退回路径。
4. **热路径与公共接口约束**：
   - `filter_process()` 仅使用栈上固定数组（上限 `DP_MAX_BURST = 32`），零 `malloc/free`、零锁、零系统调用、零日志。
   - 不修改归属 flow 阶段的 `dp_flow->cl0.flags`，大象流识别只读 `dp_flow` 字节数与标志，旁路结果写入 `pkt_meta->reserved[24..31]` 过渡区并已提交接口变更申请 `docs/interface-change/T24-过滤元数据.md`。

## 第三方依赖

无新增第三方依赖（复用项目已有 DPDK 24.11 LTS `librte_acl`/`librte_bpf`/`librte_ethdev`（BSD-3-Clause）与 `libpcap`（BSD-3-Clause））。

## 已知限制

- 当前 `dp_filter_stage` 尚未接入 `probe-dp` 主程序的默认阶段链（待 T21 第 2 部分、T22 会话阶段合入后统一装配）。
- 网卡 `rte_flow` 下沉的实卡验证（鲲鹏 hns3 FDIR）需等待硬件接线后在 T71 联调。
- 规则文本解析器面向单测与规则导入过渡，控制面完整规则编排与下发协议由后续控制面任务对接。

## 进度记录

- **已完成**：
  - IPv4/IPv6 `rte_acl` 五元组 + VLAN + TCP 标志 + 端口 + MAC 过滤引擎（支持 64K+ 规则）
  - `libpcap` → `rte_bpf_convert` → `rte_bpf_load` / `rte_bpf_exec_burst` BPF 过滤链路
  - `rte_flow` 能力探测、规则/大象流下沉与自动退回软件过滤
  - RCU 不可变规则集原子热切换与宽限期安全回收（64K 规则热更新 ≤ 5 s）
  - 白名单仅统计跳转、大象流 1 MB 旁路与无锁 SPSC 候选环、核间负载不均衡监测（30% 阈值）
  - cmocka 单测、21 包 PCAP 逐字段回归、RTC vs pipeline3 一致性测试、ASan/UBSan、libFuzzer harness、64K ACL 热路径微基准
- **未完成**：
  - 装配至 `probe-dp` 主阶段链（待 T21 第 2 部分与 T22 合入）
  - 鲲鹏 hns3 物理网口实卡 `rte_flow` 联调（待 T02/T71 接线）
- **下一步**：
  - 按 `docs/PROGRESS.md` 推进下一未开始数据面任务（T25 `dp/output` 输出，提示词位于 `docs/AI开发提示词.md` 的 T25 小节）。
