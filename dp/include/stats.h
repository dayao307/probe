#ifndef PROBE_STATS_H
#define PROBE_STATS_H

#include <stdatomic.h>
#include <stdint.h>

#include <rte_common.h>

#include "dp_common.h"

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
    uint8_t reserved[RTE_CACHE_LINE_SIZE - DP_STAT_COUNT * sizeof(_Atomic uint64_t)];
} __rte_cache_aligned;

_Static_assert(RTE_CACHE_LINE_SIZE % DP_LAYOUT_LINE == 0U,
               "DPDK cache-line size must be a multiple of the DP layout line");
_Static_assert(sizeof(struct dp_stats) == RTE_CACHE_LINE_SIZE,
               "dp_stats must occupy one DPDK cache line");

void dp_stats_init(struct dp_stats *stats);
void dp_stats_add(struct dp_stats *stats, enum dp_stat_id id, uint64_t amount);
uint64_t dp_stats_read(const struct dp_stats *stats, enum dp_stat_id id);

#endif
