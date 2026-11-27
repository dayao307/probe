#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE
#endif

#include "filter.h"

#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

static void set_err(char *err, size_t cap, const char *fmt, ...)
{
    if (err == NULL || cap == 0U) {
        return;
    }
    va_list args;
    va_start(args, fmt);
    (void)vsnprintf(err, cap, fmt, args);
    va_end(args);
}

static uint64_t monotonic_ns(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0U;
    }
    return (uint64_t)ts.tv_sec * UINT64_C(1000000000) + (uint64_t)ts.tv_nsec;
}

bool dp_filter_manager_init(struct dp_filter_manager *mgr, uint16_t reader_count)
{
    if (mgr == NULL || reader_count == 0U || reader_count > DP_RCU_MAX_READERS) {
        return false;
    }
    memset(mgr, 0, sizeof(*mgr));
    atomic_init(&mgr->active, NULL);
    if (!dp_rcu_init(&mgr->rcu, reader_count)) {
        return false;
    }
    mgr->next_version = 1U;
    return true;
}

uint32_t dp_filter_manager_reclaim(struct dp_filter_manager *mgr)
{
    if (mgr == NULL) {
        return 0U;
    }
    uint32_t reclaimed = 0U;
    for (uint32_t i = 0U; i < DP_FILTER_RETIRE_SLOTS; ++i) {
        if (!mgr->retired[i].occupied) {
            continue;
        }
        if (dp_rcu_can_reclaim(&mgr->rcu, mgr->retired[i].retire_epoch)) {
            dp_filter_ruleset_destroy(mgr->retired[i].ruleset);
            mgr->retired[i].ruleset = NULL;
            mgr->retired[i].retire_epoch = 0U;
            mgr->retired[i].occupied = false;
            mgr->reclaimed_count++;
            reclaimed++;
        }
    }
    return reclaimed;
}

bool dp_filter_manager_swap(struct dp_filter_manager *mgr, struct dp_filter_ruleset *next_ruleset,
                            uint64_t *elapsed_ns, char *err, size_t err_cap)
{
    if (elapsed_ns != NULL) {
        *elapsed_ns = 0U;
    }
    if (mgr == NULL || next_ruleset == NULL) {
        set_err(err, err_cap, "invalid swap arguments");
        return false;
    }

    uint64_t t0 = monotonic_ns();

    /* 先尝试回收已过宽限期的旧规则集。 / Reclaim any already-quiescent retired rulesets first. */
    (void)dp_filter_manager_reclaim(mgr);

    const struct dp_filter_ruleset *old = atomic_load_explicit(&mgr->active, memory_order_relaxed);
    int free_slot = -1;
    if (old != NULL) {
        for (uint32_t i = 0U; i < DP_FILTER_RETIRE_SLOTS; ++i) {
            if (!mgr->retired[i].occupied) {
                free_slot = (int)i;
                break;
            }
        }
        if (free_slot < 0) {
            mgr->swaps_failed++;
            set_err(err, err_cap, "retire slots full; wait for RCU grace period");
            return false;
        }
    }

    /* 原子 release 发布新规则集；在途 Worker 仍可安全读旧表。 /
     * Publish the new ruleset with release semantics; in-flight workers safely finish old reads. */
    atomic_store_explicit(&mgr->active, next_ruleset, memory_order_release);
    uint64_t retire_epoch = dp_rcu_advance_epoch(&mgr->rcu);

    if (old != NULL) {
        /* 移交所有权给退役槽位。 / Transfer ownership of old ruleset to retire slot. */
        mgr->retired[free_slot].ruleset = (struct dp_filter_ruleset *)(uintptr_t)old;
        mgr->retired[free_slot].retire_epoch = retire_epoch;
        mgr->retired[free_slot].occupied = true;
        (void)dp_filter_manager_reclaim(mgr);
    }

    mgr->swaps_succeeded++;
    if (next_ruleset->version >= mgr->next_version) {
        mgr->next_version = next_ruleset->version + 1U;
    }

    uint64_t t1 = monotonic_ns();
    if (elapsed_ns != NULL) {
        *elapsed_ns = t1 >= t0 ? (t1 - t0) : 0U;
    }
    return true;
}

const struct dp_filter_ruleset *dp_filter_manager_load(const struct dp_filter_manager *mgr)
{
    if (mgr == NULL) {
        return NULL;
    }
    return atomic_load_explicit(&mgr->active, memory_order_acquire);
}

void dp_filter_manager_destroy(struct dp_filter_manager *mgr)
{
    if (mgr == NULL) {
        return;
    }
    const struct dp_filter_ruleset *cur =
        atomic_exchange_explicit(&mgr->active, NULL, memory_order_acq_rel);
    if (cur != NULL) {
        dp_filter_ruleset_destroy((struct dp_filter_ruleset *)(uintptr_t)cur);
    }
    for (uint32_t i = 0U; i < DP_FILTER_RETIRE_SLOTS; ++i) {
        if (mgr->retired[i].occupied && mgr->retired[i].ruleset != NULL) {
            dp_filter_ruleset_destroy(mgr->retired[i].ruleset);
            mgr->retired[i].ruleset = NULL;
            mgr->retired[i].occupied = false;
        }
    }
}
