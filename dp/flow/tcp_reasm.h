#ifndef PROBE_TCP_REASM_H
#define PROBE_TCP_REASM_H

#include <stdbool.h>
#include <stdint.h>

#include "detect_buf.h"
#include "flow.h"

#define TCP_REASM_MAX_SEGS_PER_DIR 1024U
#define TCP_REASM_MAX_MBUF_SEGS 64U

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
};

enum tcp_reasm_delivery {
    TCP_REASM_STREAM = 0,
    TCP_REASM_PACKET,
};

struct tcp_reasm_config {
    uint32_t segment_capacity;
    uint32_t state_capacity;
    uint16_t direction_capacity; /* 0 使用默认上限。 / Zero selects the default. */
    enum tcp_reasm_policy policy;
    int socket_id;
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
};

/* 数据仅在回调期间有效；PACKET 不得喂入流式解析器。
 * Data is borrowed for the callback; PACKET is for packet-only detection.
 */
struct tcp_reasm_output {
    void (*deliver)(void *opaque, struct dp_flow *flow, uint8_t dir, const uint8_t *data,
                    uint32_t len, enum tcp_reasm_delivery mode);
    void (*inconsistent)(void *opaque, struct dp_flow *flow, uint8_t dir, uint32_t seq,
                         uint32_t len);
    void *opaque;
};

/* 非热路径；销毁前须释放会话。 / Cold path; release sessions before destruction. */
struct tcp_reasm_worker *tcp_reasm_worker_create(const struct tcp_reasm_config *config,
                                                 const struct tcp_reasm_output *output);
bool tcp_reasm_worker_destroy(struct tcp_reasm_worker *worker);
const struct tcp_reasm_stats *tcp_reasm_worker_stats(const struct tcp_reasm_worker *worker);

/* Worker 独占 flow CL1；同步回调不可重入。 / Worker owns CL1; callbacks must not reenter.
 * seq 为 TCP 首部中的序号（含 SYN）。 / seq is the TCP header sequence, before SYN advance.
 */
enum tcp_reasm_result tcp_reasm_push(struct tcp_reasm_worker *worker, struct dp_flow *flow,
                                     uint8_t dir, struct rte_mbuf *mbuf, uint32_t seq, bool syn,
                                     uint32_t offset, uint32_t length);
bool tcp_reasm_release(struct tcp_reasm_worker *worker, struct dp_flow *flow);

bool tcp_reasm_detect_buf(struct detect_buf *buf, uint16_t buffer_id, const uint8_t *data,
                          uint32_t len);

#endif
