#include "stats.h"

#include <string.h>

void dp_stats_init(struct dp_stats *stats)
{
    unsigned int i;

    if (stats == NULL) {
        return;
    }
    memset(stats->reserved, 0, sizeof(stats->reserved));
    for (i = 0U; i < DP_STAT_COUNT; i++) {
        atomic_init(&stats->counters[i], 0U);
    }
}

void dp_stats_add(struct dp_stats *stats, enum dp_stat_id id, uint64_t amount)
{
    if (stats != NULL && id >= 0 && id < DP_STAT_COUNT) {
        (void)atomic_fetch_add_explicit(&stats->counters[id], amount, memory_order_relaxed);
    }
}

uint64_t dp_stats_read(const struct dp_stats *stats, enum dp_stat_id id)
{
    if (stats == NULL || id < 0 || id >= DP_STAT_COUNT) {
        return 0U;
    }
    return atomic_load_explicit(&stats->counters[id], memory_order_relaxed);
}
