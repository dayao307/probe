#ifndef PROBE_TCP_REASM_H
#define PROBE_TCP_REASM_H

#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>

#include <rte_common.h>

#include "detect_buf.h"
#include "flow.h"

#define TCP_REASM_MAX_SEGS_PER_DIR 1024U
#define TCP_REASM_MAX_MBUF_SEGS 64U
#define TCP_REASM_DEFAULT_GAP_TIMEOUT_SEC 2U
#define TCP_REASM_DEFAULT_TIMER_BUDGET 256U

struct rte_mbuf;
struct tcp_reasm_worker;

enum tcp_reasm_policy {
    TCP_REASM_FIRST = 0,
    TCP_REASM_LAST,
    TCP_REASM_BSD,
    TCP_REASM_LINUX,
    TCP_REASM_WINDOWS,
};

enum tcp_reasm_result {
    TCP_REASM_OK = 0,
    TCP_REASM_BYPASS,
    TCP_REASM_INVALID,
    TCP_REASM_DEPTH_DONE,
};

enum tcp_reasm_delivery {
    TCP_REASM_STREAM = 0,
    TCP_REASM_PACKET,
};

/* 跨 Worker 共享的全局重组字节预算（无锁原子计数）。
 * Cross-worker shared global reassembly byte budget (lock-free atomic counter).
 */
struct tcp_reasm_budget {
    _Atomic uint64_t used_bytes;
    uint64_t limit_bytes;
} __rte_cache_aligned;

struct tcp_reasm_config {
    uint32_t segment_capacity;
    uint32_t state_capacity;
    uint16_t direction_capacity; /* 0 使用默认上限。 / Zero selects the default. */
    enum tcp_reasm_policy policy;
    int socket_id;
    uint32_t flow_max_bytes; /* 单会话字节上限；0 默认 1 MiB。 / Per-flow limit; 0 = 1 MiB. */
    uint64_t
        global_max_bytes; /* 全局/Worker 字节上限；0 默认 16 GiB。 / Global limit; 0 = 16 GiB. */
    struct tcp_reasm_budget *global_budget; /* 可选共享全局预算。 / Optional shared budget. */
    uint64_t gap_timeout_tsc; /* 缺口超时 TSC 周期；0 禁用。 / Gap timeout in TSC; 0 disables. */
    uint32_t gap_window_bytes; /* 乱序跨度窗口上限；0 禁用。 / Max OOO span; 0 disables. */
    uint64_t inspect_depth_bytes; /* 单会话检测深度；0 不限。 / Per-flow inspect depth; 0 = none. */
};

struct tcp_reasm_stats {
    uint64_t segments;
    uint64_t in_order_fast;
    uint64_t ooo_queued;
    uint64_t retransmit;
    uint64_t overlap;
    uint64_t overlap_inconsistent;
    uint64_t seg_pool_exhausted;
    uint64_t state_pool_exhausted;
    uint64_t direction_limit;
    uint64_t ref_limit;
    uint64_t delivered_bytes;
    uint64_t flow_mem_limit;
    uint64_t global_mem_limit;
    uint64_t degraded_flows;
    uint64_t bypass_packets;
    uint64_t gaps;
    uint64_t gap_bytes;
    uint64_t depth_reached;
    uint64_t depth_skipped;
};

/* 数据仅在回调期间有效；PACKET 不得喂入流式解析器。
 * Data is borrowed for the callback; PACKET is for packet-only detection.
 * gap 在跳过缺口并提交后续字节前同步调用；未注册时方向降级为逐包模式。
 * gap is invoked synchronously before post-gap stream data; if NULL, the direction degrades.
 */
struct tcp_reasm_output {
    void (*deliver)(void *opaque, struct dp_flow *flow, uint8_t dir, const uint8_t *data,
                    uint32_t len, enum tcp_reasm_delivery mode);
    void (*inconsistent)(void *opaque, struct dp_flow *flow, uint8_t dir, uint32_t seq,
                         uint32_t len);
    void *opaque;
    void (*gap)(void *opaque, struct dp_flow *flow, uint8_t dir, uint32_t seq, uint32_t len);
};

/* 填充默认单会话/全局内存上限与 2 秒缺口超时。
 * Populate default per-flow/global byte limits and 2 s gap timeout.
 */
void tcp_reasm_config_default(struct tcp_reasm_config *config, uint64_t tsc_hz);
bool tcp_reasm_budget_init(struct tcp_reasm_budget *budget, uint64_t limit_bytes);
uint64_t tcp_reasm_budget_used(const struct tcp_reasm_budget *budget);

/* 非热路径；销毁前须释放会话。 / Cold path; release sessions before destruction. */
struct tcp_reasm_worker *tcp_reasm_worker_create(const struct tcp_reasm_config *config,
                                                 const struct tcp_reasm_output *output);
bool tcp_reasm_worker_destroy(struct tcp_reasm_worker *worker);
const struct tcp_reasm_stats *tcp_reasm_worker_stats(const struct tcp_reasm_worker *worker);
uint64_t tcp_reasm_worker_cached_bytes(const struct tcp_reasm_worker *worker);
uint32_t tcp_reasm_worker_active_states(const struct tcp_reasm_worker *worker);

/* Worker 独占 flow CL1；同步回调不可重入。 / Worker owns CL1; callbacks must not reenter.
 * seq 为 TCP 首部中的序号（含 SYN）。 / seq is the TCP header sequence, before SYN advance.
 */
enum tcp_reasm_result tcp_reasm_push(struct tcp_reasm_worker *worker, struct dp_flow *flow,
                                     uint8_t dir, struct rte_mbuf *mbuf, uint32_t seq, bool syn,
                                     uint32_t offset, uint32_t length);
enum tcp_reasm_result tcp_reasm_push_ts(struct tcp_reasm_worker *worker, struct dp_flow *flow,
                                        uint8_t dir, struct rte_mbuf *mbuf, uint32_t seq, bool syn,
                                        uint32_t offset, uint32_t length, uint64_t now_tsc);
uint32_t tcp_reasm_timer(struct tcp_reasm_worker *worker, uint64_t now_tsc, uint32_t budget);
bool tcp_reasm_release(struct tcp_reasm_worker *worker, struct dp_flow *flow);
/* 在关闭时报告剩余缺口并交付缓存中的流数据。 */
bool tcp_reasm_flush(struct tcp_reasm_worker *worker, struct dp_flow *flow);

bool tcp_reasm_detect_buf(struct detect_buf *buf, uint16_t buffer_id, const uint8_t *data,
                          uint32_t len);

#endif
