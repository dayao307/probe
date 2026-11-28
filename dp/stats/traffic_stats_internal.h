#ifndef PROBE_TRAFFIC_STATS_INTERNAL_H
#define PROBE_TRAFFIC_STATS_INTERNAL_H

#include "traffic_stats.h"

/* tag=0 表示槽由 Worker 持有；否则 tag-1 为已发布窗序号。
 * A zero tag belongs to the worker; otherwise tag-1 is the published window. */
struct traffic_slot {
    _Atomic uint64_t tag;
    uint64_t index;
    bool open;
    struct traffic_minute minute;
} __rte_cache_aligned;

struct traffic_stats_worker {
    struct traffic_slot *active;
    uint64_t closed_before;
    uint64_t origin_tsc;
    uint64_t minute_cycles;
    uint64_t origin_unix_s;
    _Alignas(RTE_CACHE_LINE_SIZE) _Atomic uint64_t watermark;
    struct dp_stats health;
    struct traffic_slot slots[TRAFFIC_STATS_SLOTS];
} __rte_cache_aligned;

bool traffic_stats_init(struct traffic_stats_worker *w, uint64_t origin_tsc, uint64_t hz,
                        uint64_t origin_unix_s);

static inline uint64_t traffic_add(uint64_t a, uint64_t b)
{
    return b > UINT64_MAX - a ? UINT64_MAX : a + b;
}

static inline void traffic_add_volume(struct traffic_volume *to, struct traffic_volume from)
{
    to->packets = traffic_add(to->packets, from.packets);
    to->bytes = traffic_add(to->bytes, from.bytes);
    to->sessions = traffic_add(to->sessions, from.sessions);
}

static inline void traffic_key_add(struct traffic_distribution *dist, uint32_t key,
                                   struct traffic_volume value)
{
    const uint32_t mask = TRAFFIC_STATS_KEYS - 1U;
    uint32_t start = ((key ^ (key >> 16U)) * UINT32_C(2654435761)) >> 22U;

    for (uint32_t i = 0; i < 8U; ++i) {
        struct traffic_key_count *slot = &dist->keys[(start + i) & mask];

        if (!slot->used || slot->key == key) {
            slot->key = key;
            slot->used = true;
            traffic_add_volume(&slot->volume, value);
            return;
        }
    }
    traffic_add_volume(&dist->other, value);
}

#endif
