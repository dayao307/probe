#ifndef PROBE_DECODE_H
#define PROBE_DECODE_H

#include <stdbool.h>
#include <stdint.h>

#include "dp_stage.h"
#include "pkt_meta.h"

#define DP_DECODE_MAX_VLANS 8U
#define DP_DECODE_MAX_MPLS 8U
#define DP_DECODE_MAX_IPV6_EXT 16U
#define DP_DECODE_MAX_SEGS 64U
#define DP_DECODE_MAX_FRAME (UINT16_MAX + 256U)
#define DP_DECODE_DEDUP_MAX_ENTRIES 65536U
#define DP_DECODE_DEDUP_WAYS 4U
#define DP_DECODE_DEDUP_DEFAULT_MS 10U

/* 模块内的丢弃原因；暂不占用公共枚举。 / Decode-local drop reasons, not a public enum. */
enum dp_decode_drop {
    DP_DECODE_OK = 0,
    DP_DECODE_DROP_TRUNCATED,
    DP_DECODE_DROP_L2,
    DP_DECODE_DROP_IPV4,
    DP_DECODE_DROP_IPV6,
    DP_DECODE_DROP_L4,
    DP_DECODE_DROP_LIMIT,
    DP_DECODE_DROP_CHECKSUM,
    DP_DECODE_DROP_DUPLICATE,
    DP_DECODE_DROP_COUNT,
};

/* 本地逐包 L2 信息。 / Local per-packet L2 details. */
struct dp_decode_l2 {
    uint16_t vlan_id[DP_DECODE_MAX_VLANS];
    uint8_t vlan_count;
    uint8_t mpls_count;
};

/* 调用方在冷路径按 NUMA 预分配槽位。 / Caller preallocates slots on the worker's NUMA node. */
struct dp_decode_dedup_entry {
    uint64_t timestamp;
    uint64_t fingerprint;
    uint32_t crc;
    uint32_t length;
};

/* Worker 独占计数，停机或经所有权转交后读取。 / Worker-local counters; read after stop or handoff.
 */
struct dp_decode_counters {
    uint64_t packets;
    uint64_t checksum_errors;
    uint64_t dedup_evictions;
    uint64_t dropped[DP_DECODE_DROP_COUNT];
};

/* 每个阶段实例一个 Worker 状态。 / One worker state per stage instance. */
struct dp_decode_worker {
    struct dp_decode_dedup_entry *entries;
    uint64_t window_tsc;
    uint32_t buckets;
    bool drop_bad_checksum;
    struct dp_decode_counters counters;
} __rte_cache_aligned;

/* 初始化及清零，entries 必须有 entry_count 项；0 项/0 ms 关闭去重。 /
 * Initialize and clear entry_count slots; zero entries/zero ms disables deduplication. */
bool dp_decode_worker_init(struct dp_decode_worker *worker, struct dp_decode_dedup_entry *entries,
                           uint32_t entry_count, uint16_t window_ms, uint64_t tsc_hz,
                           bool drop_bad_checksum);

/* 解码只读 mbuf；meta 和 l2 由调用方提供，l2 可为空。 /
 * Decode a read-only mbuf into caller-provided metadata and optional L2 details. */
enum dp_decode_drop dp_decode_packet(const struct rte_mbuf *mbuf, struct pkt_meta *meta,
                                     struct dp_decode_l2 *l2);

/* ctx->user_data 必须指向已初始化的 Worker。 / ctx->user_data is an initialized worker. */
extern const struct dp_stage dp_decode_stage;

#endif
