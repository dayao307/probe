#ifndef PROBE_FLOW_TABLE_H
#define PROBE_FLOW_TABLE_H

#include "dp_stage.h"
#include "flow.h"
#include "pkt_meta.h"

#define FLOW_TIMEOUT_MAX 3600U

struct dp_reclaim_queue;
struct flow_worker;

/* 各 Worker 在同一 NUMA 内独占其容量份额。 / Each worker owns its NUMA capacity share. */
struct flow_worker_params {
    uint64_t tsc_hz;
    uint32_t capacity;
    uint32_t source_buckets;
    uint32_t source_rate;
    uint32_t source_burst;
    uint16_t tcp_timeout;
    uint16_t udp_timeout;
    uint16_t icmp_timeout;
    uint16_t other_timeout;
    int socket_id;
    struct dp_reclaim_queue *reclaim;
};

/* 只可由所属 Worker 读取，或停机后汇总。 / Read on the owner worker or after stopping. */
struct flow_worker_stats {
    uint64_t created;
    uint64_t expired;
    uint64_t evicted;
    uint64_t flushed;
    uint64_t not_created_full;
    uint64_t not_created_expired_busy;
    uint64_t rate_limited;
    uint64_t source_table_full;
    uint64_t invalid_key;
    uint64_t counter_saturated;
    uint32_t active;
    uint32_t retired;
};

/* 冷路径；name 在进程内唯一，reclaim 是可选的专用队列。 / Cold path; unique name and
 * optional dedicated reclaim queue. */
struct flow_worker *flow_worker_create(const char *name, const struct flow_worker_params *params);
/* 调度已停止且级间引用已排空后使用。 / Call after scheduling stops and references drain. */
void flow_worker_flush(struct flow_worker *worker);
/* 仍有活跃或待回收会话时返回 false，不释放。 / Refuses to free active or retired flows. */
bool flow_worker_destroy(struct flow_worker *worker);
const struct flow_worker_stats *flow_worker_stats(const struct flow_worker *worker);

/* 输入为已解码五元组（网络字节序），输出在原位。 / Consume decoded tuples
 * (network byte order); write results in place. */
void flow_worker_process(struct flow_worker *worker, struct pkt_meta *const *metas,
                         const uint32_t *lengths, uint16_t count);
void flow_worker_tick(struct flow_worker *worker, uint64_t now_tsc, uint32_t budget);

/* 规范键的方向为源端点是否排在后面；会话方向以观察到的首包为准。
 * Canonical direction means source sorts last; session direction uses the first packet. */
bool flow_key_normalize(const struct pkt_flow_key *key, struct pkt_flow_key *canonical,
                        uint8_t *direction);

/* 阶段 ctx->user_data 指向所属 flow_worker。 / Stage context holds its owner flow_worker. */
extern const struct dp_stage flow_table_stage;

#endif
