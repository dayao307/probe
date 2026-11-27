#ifndef PROBE_DP_FILTER_H
#define PROBE_DP_FILTER_H

#include <stdatomic.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <rte_acl.h>
#include <rte_bpf.h>
#include <rte_common.h>
#include <rte_flow.h>
#include <rte_mbuf.h>

#include "dp_stage.h"
#include "flow.h"
#include "pkt_meta.h"
#include "rcu.h"

/* 过滤模块容量上限。 / Filter module capacity limits. */
#define DP_FILTER_MAX_ACL_RULES 131072U
#define DP_FILTER_MAX_HW_RULES 4096U
#define DP_FILTER_MAX_BPF_RULES 32U
#define DP_FILTER_BPF_EXPR_MAX 512U
#define DP_FILTER_BPF_MAX_INSNS 4096U
#define DP_FILTER_ELEPHANT_DEFAULT_BYTES (UINT64_C(1024) * UINT64_C(1024))
#define DP_FILTER_IMBALANCE_DEFAULT_PCT 30U
#define DP_FILTER_MAX_CORES 128U
#define DP_FILTER_RETIRE_SLOTS 8U
#define DP_FILTER_ELEPHANT_RING_CAP 256U
#define DP_FILTER_STAGE_NONE 0xFFU
#define DP_FILTER_VLAN_PRESENT_BIT 0x8000U

/* 过滤决策在 pkt_meta->reserved 内的过渡偏移（最后 8 字节）。 /
 * Transitional offset of filter decision inside pkt_meta->reserved (last 8 bytes). */
#define DP_FILTER_META_OFFSET 24U
#define DP_FILTER_META_MAGIC_FLAG (1U << 0)
#define DP_FILTER_META_F_ELEPHANT (1U << 1)
#define DP_FILTER_META_F_WHITELIST (1U << 2)
#define DP_FILTER_META_F_STORE (1U << 3)

/* 模块内丢弃原因编码（高位 0x24xx 避免与解码阶段冲突）。 /
 * Module-local drop reason codes (0x24xx prefix avoids collision with decode). */
#define DP_FILTER_DROP_REASON_ACL 0x2401U
#define DP_FILTER_DROP_REASON_BPF 0x2402U
#define DP_FILTER_DROP_REASON_DEFAULT 0x2403U

/* 过滤动作（DP-FLT-01）。 / Filter actions (DP-FLT-01). */
enum dp_filter_action {
    DP_FILTER_ACT_DETECT = 0, /* 默认检测 / Inspect normally */
    DP_FILTER_ACT_DROP = 1,   /* 丢弃 / Drop packet */
    DP_FILTER_ACT_STATS_ONLY = 2, /* 仅统计不检测（白名单/大象流） / Stats only (bypass) */
    DP_FILTER_ACT_DETECT_STORE = 3, /* 检测并存储 PCAP / Inspect and mark for PCAP store */
    DP_FILTER_ACT_COUNT = 4,
};

/* 过滤命中来源。 / Source of the filter decision. */
enum dp_filter_match_source {
    DP_FILTER_SRC_DEFAULT = 0,
    DP_FILTER_SRC_ACL = 1,
    DP_FILTER_SRC_BPF = 2,
    DP_FILTER_SRC_ELEPHANT = 3,
};

/* 硬件下沉结果状态。 / Hardware offload status. */
enum dp_filter_hw_status {
    DP_FILTER_HW_OK = 0, /* 成功下沉到网卡 / Installed in NIC hardware */
    DP_FILTER_HW_FALLBACK_SW = 1, /* 网卡不支持或满容量，自动退回软件 / Fell back to software */
    DP_FILTER_HW_ERR_ARG = -1, /* 参数错误 / Invalid argument */
};

/* 过渡期写入 pkt_meta->reserved[24..31] 的逐包过滤结果。 /
 * Per-packet filter decision stored in pkt_meta->reserved[24..31] during transition. */
struct dp_filter_pkt_decision {
    uint32_t matched_rule_id;
    uint8_t action;
    uint8_t match_source;
    uint8_t flags;
    uint8_t reserved0;
};

_Static_assert(sizeof(struct dp_filter_pkt_decision) == 8U,
               "dp_filter_pkt_decision must fit in 8 bytes");
_Static_assert(DP_FILTER_META_OFFSET + sizeof(struct dp_filter_pkt_decision) <=
                   PKT_META_RESERVED_SIZE,
               "dp_filter_pkt_decision must fit inside pkt_meta->reserved");

static inline void dp_filter_meta_set(struct pkt_meta *meta,
                                      const struct dp_filter_pkt_decision *dec)
{
    memcpy(&meta->reserved[DP_FILTER_META_OFFSET], dec, sizeof(*dec));
}

static inline void dp_filter_meta_get(const struct pkt_meta *meta,
                                      struct dp_filter_pkt_decision *dec)
{
    memcpy(dec, &meta->reserved[DP_FILTER_META_OFFSET], sizeof(*dec));
}

/* ACL 规则定义（主机字节序；IPv6 按网络字节序字节数组表示）。 /
 * ACL rule definition (host byte order for scalars; IPv6 as network-order byte array). */
struct dp_filter_rule {
    uint32_t rule_id;
    uint32_t priority; /* 1..RTE_ACL_MAX_PRIORITY，值越大优先级越高 / Higher wins */
    enum dp_filter_action action;
    uint8_t ip_version; /* 4 或 6 / 4 or 6 */
    uint8_t proto;
    uint8_t proto_mask;
    uint8_t tcp_flags;
    uint8_t tcp_flags_mask;
    uint16_t src_port_min;
    uint16_t src_port_max;
    uint16_t dst_port_min;
    uint16_t dst_port_max;
    uint16_t vlan_id;
    uint16_t vlan_mask;
    uint8_t port_id;
    uint8_t port_mask;
    bool has_src_mac;
    bool has_dst_mac;
    uint8_t src_mac[6];
    uint8_t src_mac_mask[6];
    uint8_t dst_mac[6];
    uint8_t dst_mac_mask[6];
    bool offload_hw;
    union {
        struct {
            uint32_t src_ip; /* 主机序 IPv4 / Host-order IPv4 */
            uint32_t dst_ip; /* 主机序 IPv4 / Host-order IPv4 */
            uint8_t src_prefix;
            uint8_t dst_prefix;
        } ipv4;
        struct {
            uint8_t src_ip[16]; /* 大端 16 字节 / Big-endian 16 bytes */
            uint8_t dst_ip[16]; /* 大端 16 字节 / Big-endian 16 bytes */
            uint8_t src_prefix;
            uint8_t dst_prefix;
        } ipv6;
    } addr;
};

/* BPF 表达式规则定义（DP-FLT-03）。 / BPF expression rule definition (DP-FLT-03). */
struct dp_filter_bpf_rule {
    uint32_t rule_id;
    enum dp_filter_action action;
    char expr[DP_FILTER_BPF_EXPR_MAX];
};

/* 控制面编译后的可传递 eBPF 字节码容器。 /
 * Compiled eBPF bytecode container produced on control plane from libpcap cBPF. */
struct dp_filter_bpf_bytecode {
    uint32_t rule_id;
    enum dp_filter_action action;
    uint32_t nb_ins;
    enum rte_bpf_arg_type arg_type;
    struct ebpf_insn *ins;
};

/* 已加载到数据面的 BPF 运行时项。 / Loaded data-plane BPF runtime entry. */
struct dp_filter_bpf_prog {
    uint32_t rule_id;
    enum dp_filter_action action;
    enum rte_bpf_arg_type arg_type;
    struct rte_bpf *bpf;
    bool jit_enabled;
};

/* ACL 命中后的紧凑动作元数据（按 1-based rule index 索引）。 /
 * Compact action metadata indexed by 1-based ACL rule result. */
struct dp_filter_acl_entry {
    uint32_t rule_id;
    uint32_t priority;
    uint32_t order_idx;
    uint8_t action;
};

/* 带 MAC 约束的独立规则项（按优先级降序、输入顺序升序排列）。 /
 * Standalone MAC-constrained rule sorted by descending priority, ascending input order. */
struct dp_filter_mac_rule {
    struct dp_filter_rule rule;
    uint32_t order_idx;
};

/* 不可变规则集快照（构建完成后只读，经 RCU 原子发布）。 /
 * Immutable ruleset snapshot (read-only after build, published atomically via RCU). */
struct dp_filter_ruleset {
    uint64_t version;
    enum dp_filter_action default_action;
    uint64_t elephant_bytes_threshold;
    struct rte_acl_ctx *acl_v4;
    struct rte_acl_ctx *acl_v6;
    struct dp_filter_acl_entry *v4_entries;
    uint32_t v4_count;
    struct dp_filter_acl_entry *v6_entries;
    uint32_t v6_count;
    struct dp_filter_mac_rule *v4_mac_rules;
    uint32_t v4_mac_count;
    struct dp_filter_mac_rule *v6_mac_rules;
    uint32_t v6_mac_count;
    struct dp_filter_bpf_prog bpf_progs[DP_FILTER_MAX_BPF_RULES];
    uint32_t bpf_count;
};

/* 待延迟回收的旧规则集槽位。 / Retired ruleset slot pending RCU grace period. */
struct dp_filter_retire_slot {
    struct dp_filter_ruleset *ruleset;
    uint64_t retire_epoch;
    bool occupied;
};

/* 规则热更新管理器（DP-FLT-07）。 / Rule hot-reload manager (DP-FLT-07). */
struct dp_filter_manager {
    _Atomic(const struct dp_filter_ruleset *) active;
    struct dp_rcu_domain rcu;
    uint64_t next_version;
    uint64_t swaps_succeeded;
    uint64_t swaps_failed;
    uint64_t reclaimed_count;
    struct dp_filter_retire_slot retired[DP_FILTER_RETIRE_SLOTS];
} __rte_cache_aligned;

/* 大象流候选通知项（从 Worker 通过无锁 SPSC 上报给管理线程）。 /
 * Elephant flow offload candidate pushed from worker to management via lockless SPSC. */
struct dp_filter_elephant_candidate {
    struct pkt_flow_key key;
    uint64_t total_bytes;
    uint16_t port_id;
    uint16_t reserved0;
};

/* 固定容量无锁 SPSC 环（容量 256，满时丢弃通知并计数）。 /
 * Fixed-capacity lockless SPSC ring (256 entries; drops notification on full). */
struct dp_filter_elephant_ring {
    _Atomic uint32_t head;
    _Atomic uint32_t tail;
    struct dp_filter_elephant_candidate items[DP_FILTER_ELEPHANT_RING_CAP];
} __rte_cache_aligned;

/* Worker 独占过滤计数。 / Worker-local filter counters. */
struct dp_filter_counters {
    uint64_t packets;
    uint64_t action_counts[DP_FILTER_ACT_COUNT];
    uint64_t acl_v4_hits;
    uint64_t acl_v6_hits;
    uint64_t bpf_hits;
    uint64_t elephant_bypasses;
    uint64_t whitelist_bypasses;
    uint64_t default_hits;
    uint64_t elephant_ring_drops;
};

/* 过滤阶段 Worker 上下文（热字段集中在第一缓存行）。 /
 * Filter stage worker context (hot fields packed in first cache line). */
struct dp_filter_worker {
    struct dp_filter_manager *manager;
    struct dp_rcu_reader rcu_reader;
    uint16_t rcu_slot;
    uint8_t stats_only_stage_id; /* DP_FILTER_STAGE_NONE 表示不跳转仅置标 / NONE = continue */
    uint8_t reserved0;
    struct dp_filter_elephant_ring *elephant_ring; /* 可为 NULL / Optional */
    struct dp_filter_counters counters;
} __rte_cache_aligned;

/* 网卡 rte_flow 能力探测结果。 / NIC rte_flow capability probe result. */
struct dp_filter_hw_caps {
    uint16_t port_id;
    bool probed;
    bool supported;
    bool supports_ipv4;
    bool supports_ipv6;
    bool supports_drop;
    bool supports_count;
    bool supports_mark;
    uint32_t max_rules;
};

/* 可注入的 rte_flow 底层操作表（便于无物理网卡的单测）。 /
 * Injectable rte_flow operations table for hardware-free unit testing. */
struct dp_filter_hw_ops {
    int (*validate)(uint16_t port_id, const struct rte_flow_attr *attr,
                    const struct rte_flow_item pattern[], const struct rte_flow_action actions[],
                    struct rte_flow_error *error);
    struct rte_flow *(*create)(uint16_t port_id, const struct rte_flow_attr *attr,
                               const struct rte_flow_item pattern[],
                               const struct rte_flow_action actions[],
                               struct rte_flow_error *error);
    int (*destroy)(uint16_t port_id, struct rte_flow *flow, struct rte_flow_error *error);
    int (*flush)(uint16_t port_id, struct rte_flow_error *error);
};

/* 单条硬件规则句柄记录。 / Installed hardware flow handle record. */
struct dp_filter_hw_entry {
    uint32_t rule_id;
    struct rte_flow *handle;
    bool is_elephant;
    bool active;
};

/* 端口级 rte_flow 下沉管理器。 / Per-port rte_flow offload manager. */
struct dp_filter_hw_mgr {
    struct dp_filter_hw_caps caps;
    struct dp_filter_hw_ops ops;
    struct dp_filter_hw_entry entries[DP_FILTER_MAX_HW_RULES];
    uint32_t active_count;
    uint64_t hw_installed;
    uint64_t hw_fallback_sw;
    uint64_t hw_removed;
};

/* 分流负载不均衡监测报告（DP-FLT-06）。 /
 * Sharding load imbalance report (DP-FLT-06). */
struct dp_filter_imbalance_report {
    uint16_t core_count;
    uint16_t max_core;
    uint16_t min_core;
    uint64_t max_load;
    uint64_t min_load;
    uint64_t avg_load;
    uint32_t diff_pct; /* (max - min) * 100 / max */
    uint32_t threshold_pct;
    bool imbalanced;
};

/* 规则集构建配置（冷路径）。 / Ruleset build specification (cold path). */
struct dp_filter_ruleset_spec {
    const struct dp_filter_rule *acl_rules;
    uint32_t acl_rule_count;
    const struct dp_filter_bpf_rule *bpf_rules;
    uint32_t bpf_rule_count;
    enum dp_filter_action default_action;
    uint64_t elephant_bytes_threshold;
    int socket_id;
};

/* 规则构建与销毁 API（冷路径）。 / Ruleset build & destroy APIs (cold path). */
void dp_filter_rule_init(struct dp_filter_rule *rule);
bool dp_filter_rule_valid(const struct dp_filter_rule *rule);
struct dp_filter_ruleset *dp_filter_ruleset_build(const struct dp_filter_ruleset_spec *spec,
                                                  uint64_t version, char *err, size_t err_cap);
void dp_filter_ruleset_destroy(struct dp_filter_ruleset *ruleset);

/* BPF 编译与加载 API（冷路径：控制面 libpcap 编译 → 数据面 rte_bpf 加载）。 /
 * BPF compile & load APIs (cold path: control-plane libpcap -> data-plane rte_bpf). */
bool dp_filter_bpf_compile(const struct dp_filter_bpf_rule *rule,
                           struct dp_filter_bpf_bytecode *out, char *err, size_t err_cap);
void dp_filter_bpf_bytecode_free(struct dp_filter_bpf_bytecode *bc);
bool dp_filter_bpf_load(const struct dp_filter_bpf_bytecode *bc, struct dp_filter_bpf_prog *out,
                        char *err, size_t err_cap);
void dp_filter_bpf_unload(struct dp_filter_bpf_prog *prog);

/* 规则热更新管理器 API（冷路径写，热路径无锁读）。 /
 * Rule hot-reload manager APIs (cold-path write, lockless hot-path read). */
bool dp_filter_manager_init(struct dp_filter_manager *mgr, uint16_t reader_count);
void dp_filter_manager_destroy(struct dp_filter_manager *mgr);
bool dp_filter_manager_swap(struct dp_filter_manager *mgr, struct dp_filter_ruleset *next_ruleset,
                            uint64_t *elapsed_ns, char *err, size_t err_cap);
uint32_t dp_filter_manager_reclaim(struct dp_filter_manager *mgr);
const struct dp_filter_ruleset *dp_filter_manager_load(const struct dp_filter_manager *mgr);

/* 硬件 rte_flow 探测与下沉 API（冷路径）。 /
 * Hardware rte_flow probe & offload APIs (cold path). */
void dp_filter_hw_default_ops(struct dp_filter_hw_ops *ops);
bool dp_filter_hw_probe(struct dp_filter_hw_mgr *hw, uint16_t port_id,
                        const struct dp_filter_hw_ops *ops);
enum dp_filter_hw_status dp_filter_hw_install_rule(struct dp_filter_hw_mgr *hw,
                                                   const struct dp_filter_rule *rule);
enum dp_filter_hw_status dp_filter_hw_offload_elephant(struct dp_filter_hw_mgr *hw,
                                                       uint32_t rule_id,
                                                       const struct pkt_flow_key *key);
bool dp_filter_hw_remove_rule(struct dp_filter_hw_mgr *hw, uint32_t rule_id);
void dp_filter_hw_flush(struct dp_filter_hw_mgr *hw);

/* 大象流与负载不均衡监测 API。 / Elephant flow & load imbalance APIs. */
bool dp_filter_check_elephant(const struct dp_flow *flow, uint64_t threshold_bytes,
                              uint64_t *total_bytes_out);
void dp_filter_elephant_ring_init(struct dp_filter_elephant_ring *ring);
bool dp_filter_elephant_ring_push(struct dp_filter_elephant_ring *ring,
                                  const struct dp_filter_elephant_candidate *item);
bool dp_filter_elephant_ring_pop(struct dp_filter_elephant_ring *ring,
                                 struct dp_filter_elephant_candidate *item);
bool dp_filter_imbalance_check(const uint64_t *core_loads, uint16_t core_count,
                               uint32_t threshold_pct, struct dp_filter_imbalance_report *report);

/* 文本规则解析 API（冷路径 / fuzzer 入口）。 / Text rule parser APIs (cold path / fuzzer). */
struct dp_filter_parsed_rules {
    struct dp_filter_rule *acl_rules;
    uint32_t acl_count;
    uint32_t acl_cap;
    struct dp_filter_bpf_rule *bpf_rules;
    uint32_t bpf_count;
    uint32_t bpf_cap;
    enum dp_filter_action default_action;
    uint64_t elephant_bytes_threshold;
};

void dp_filter_parsed_rules_init(struct dp_filter_parsed_rules *parsed,
                                 struct dp_filter_rule *acl_buf, uint32_t acl_cap,
                                 struct dp_filter_bpf_rule *bpf_buf, uint32_t bpf_cap);
bool dp_filter_parse_text(const char *text, size_t len, struct dp_filter_parsed_rules *out,
                          char *err, size_t err_cap);

/* 阶段与 Worker 初始化 API。 / Stage & worker initialization APIs. */
bool dp_filter_worker_init(struct dp_filter_worker *worker, struct dp_filter_manager *mgr,
                           uint16_t rcu_slot, uint8_t stats_only_stage_id,
                           struct dp_filter_elephant_ring *elephant_ring);
extern const struct dp_stage dp_filter_stage;

/* 内部辅助：单包提取与 ACL 分类布局声明。 / Internal helpers for ACL key extraction. */
struct dp_filter_acl_key_v4 {
    uint8_t proto;
    uint8_t pad[3];
    uint32_t src_ip_be;
    uint32_t dst_ip_be;
    uint16_t src_port_be;
    uint16_t dst_port_be;
    uint16_t vlan_id_be;
    uint8_t tcp_flags;
    uint8_t port_id_low;
};

struct dp_filter_acl_key_v6 {
    uint8_t proto;
    uint8_t pad[3];
    uint8_t src_ip[16];
    uint8_t dst_ip[16];
    uint16_t src_port_be;
    uint16_t dst_port_be;
    uint16_t vlan_id_be;
    uint8_t tcp_flags;
    uint8_t port_id_low;
};

_Static_assert(sizeof(struct dp_filter_acl_key_v4) == 20U, "IPv4 ACL key size mismatch");
_Static_assert(sizeof(struct dp_filter_acl_key_v6) == 44U, "IPv6 ACL key size mismatch");

#endif
