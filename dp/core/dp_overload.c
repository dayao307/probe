#include "dp_overload.h"

void dp_overload_init(struct dp_overload *overload)
{
    atomic_init(&overload->level, DP_OVERLOAD_NORMAL);
    overload->quiet_since_ms = 0U;
    overload->last_sample_ms = 0U;
    overload->transitions = 0U;
    overload->quiet = false;
    overload->paused = false;
}

void dp_overload_pause(struct dp_overload *overload) { overload->paused = overload->quiet; }

void dp_overload_update(struct dp_overload *overload, uint64_t now_ms, uint32_t signals,
                        bool complete)
{
    uint32_t level = dp_overload_level(overload);
    uint32_t next = level;

    if (overload->paused) {
        overload->quiet_since_ms += now_ms - overload->last_sample_ms;
        overload->paused = false;
    }
    overload->last_sample_ms = now_ms;
    if (signals != 0U || !complete) {
        overload->quiet = false;
        if (signals != 0U && level < DP_OVERLOAD_SAMPLE_SESSIONS) {
            next++;
        }
    } else if (level > DP_OVERLOAD_NORMAL) {
        if (!overload->quiet) {
            overload->quiet = true;
            overload->quiet_since_ms = now_ms;
        } else if (now_ms - overload->quiet_since_ms >= DP_OVERLOAD_RECOVERY_MS) {
            next--;
            overload->quiet_since_ms = now_ms;
        }
    }
    if (next != level) {
        overload->transitions++;
        atomic_store_explicit(&overload->level, next, memory_order_release);
    }
}

bool dp_overload_rx_missed(struct dp_overload_rx *rx, bool valid, uint64_t missed)
{
    bool increase = rx->valid && valid && missed > rx->missed;

    rx->valid = valid;
    rx->missed = missed;
    return increase;
}

uint32_t dp_overload_level(const struct dp_overload *overload)
{
    return atomic_load_explicit(&overload->level, memory_order_acquire);
}
