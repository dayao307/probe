#ifndef PROBE_STATS_H
#define PROBE_STATS_H

#include <stdatomic.h>
#include <stdint.h>

#include <rte_common.h>

enum dp_stat_id {
    DP_STAT_PACKETS = 0,
    DP_STAT_DROPS,
    DP_STAT_EVENTS,
    DP_STAT_RING_FULL,
    DP_STAT_MEMPOOL_EXHAUSTED,
    DP_STAT_COUNT,
};

struct dp_stats {
    _Atomic uint64_t counters[DP_STAT_COUNT];
    uint8_t reserved[64U - DP_STAT_COUNT * sizeof(_Atomic uint64_t)];
} __rte_cache_aligned;

_Static_assert(sizeof(struct dp_stats) == 64U, "dp_stats must occupy one cache line");

void dp_stats_init(struct dp_stats *stats);
void dp_stats_add(struct dp_stats *stats, enum dp_stat_id id, uint64_t amount);
uint64_t dp_stats_read(const struct dp_stats *stats, enum dp_stat_id id);

#endif
