#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE
#endif

#include "filter.h"

#include <string.h>

bool dp_filter_check_elephant(const struct dp_flow *flow, uint64_t threshold_bytes,
                              uint64_t *total_bytes_out)
{
    if (total_bytes_out != NULL) {
        *total_bytes_out = 0U;
    }
    if (flow == NULL) {
        return false;
    }
    uint64_t c2s = dp_flow_counter48_load(flow->cl0.bytes[0]);
    uint64_t s2c = dp_flow_counter48_load(flow->cl0.bytes[1]);
    uint64_t total = (UINT64_MAX - c2s < s2c) ? UINT64_MAX : (c2s + s2c);
    if (total_bytes_out != NULL) {
        *total_bytes_out = total;
    }
    if ((flow->cl0.flags & DP_FLOW_F_LARGE) != 0U) {
        return true;
    }
    if (threshold_bytes == 0U) {
        return false;
    }
    return total >= threshold_bytes;
}

void dp_filter_elephant_ring_init(struct dp_filter_elephant_ring *ring)
{
    if (ring == NULL) {
        return;
    }
    memset(ring, 0, sizeof(*ring));
    atomic_init(&ring->head, 0U);
    atomic_init(&ring->tail, 0U);
}

bool dp_filter_elephant_ring_push(struct dp_filter_elephant_ring *ring,
                                  const struct dp_filter_elephant_candidate *item)
{
    if (ring == NULL || item == NULL) {
        return false;
    }
    uint32_t tail = atomic_load_explicit(&ring->tail, memory_order_relaxed);
    uint32_t head = atomic_load_explicit(&ring->head, memory_order_acquire);
    if ((tail - head) >= DP_FILTER_ELEPHANT_RING_CAP) {
        return false;
    }
    ring->items[tail & (DP_FILTER_ELEPHANT_RING_CAP - 1U)] = *item;
    atomic_store_explicit(&ring->tail, tail + 1U, memory_order_release);
    return true;
}

bool dp_filter_elephant_ring_pop(struct dp_filter_elephant_ring *ring,
                                 struct dp_filter_elephant_candidate *item)
{
    if (ring == NULL || item == NULL) {
        return false;
    }
    uint32_t head = atomic_load_explicit(&ring->head, memory_order_relaxed);
    uint32_t tail = atomic_load_explicit(&ring->tail, memory_order_acquire);
    if (head == tail) {
        return false;
    }
    *item = ring->items[head & (DP_FILTER_ELEPHANT_RING_CAP - 1U)];
    atomic_store_explicit(&ring->head, head + 1U, memory_order_release);
    return true;
}

bool dp_filter_imbalance_check(const uint64_t *core_loads, uint16_t core_count,
                               uint32_t threshold_pct, struct dp_filter_imbalance_report *report)
{
    if (core_loads == NULL || report == NULL || core_count == 0U ||
        core_count > DP_FILTER_MAX_CORES || threshold_pct > 100U) {
        return false;
    }
    memset(report, 0, sizeof(*report));
    report->core_count = core_count;
    report->threshold_pct = threshold_pct;

    uint64_t min_load = core_loads[0];
    uint64_t max_load = core_loads[0];
    uint16_t min_core = 0U;
    uint16_t max_core = 0U;
    uint64_t sum = 0U;
    bool overflow = false;

    for (uint16_t i = 0U; i < core_count; ++i) {
        uint64_t v = core_loads[i];
        if (v < min_load) {
            min_load = v;
            min_core = i;
        }
        if (v > max_load) {
            max_load = v;
            max_core = i;
        }
        if (UINT64_MAX - sum < v) {
            overflow = true;
            sum = UINT64_MAX;
        } else {
            sum += v;
        }
    }

    report->min_load = min_load;
    report->max_load = max_load;
    report->min_core = min_core;
    report->max_core = max_core;
    report->avg_load = overflow ? (UINT64_MAX / core_count) : (sum / core_count);

    if (core_count < 2U || max_load == 0U) {
        report->diff_pct = 0U;
        report->imbalanced = false;
        return true;
    }

    uint64_t diff = max_load - min_load;
    /* 防止 diff * 100 溢出。 / Avoid overflow on diff * 100. */
    uint64_t pct =
        (diff <= UINT64_MAX / 100U) ? ((diff * 100U) / max_load) : (diff / (max_load / 100U));
    report->diff_pct = pct > 100U ? 100U : (uint32_t)pct;
    report->imbalanced = (report->diff_pct > threshold_pct);
    return true;
}
