/* author : devin_ai */
#include <errno.h>
#include <string.h>

#include "ioc.h"

bool ioc_manager_init(struct ioc_manager *mgr, uint16_t reader_count)
{
    if (mgr == NULL) {
        return false;
    }
    memset(mgr, 0, sizeof(*mgr));
    if (!dp_rcu_init(&mgr->rcu, reader_count)) {
        return false;
    }
    atomic_init(&mgr->active, NULL);
    return true;
}

void ioc_manager_destroy(struct ioc_manager *mgr)
{
    if (mgr == NULL) {
        return;
    }
    const struct ioc_table *active =
        atomic_exchange_explicit(&mgr->active, NULL, memory_order_acq_rel);
    if (active != NULL) {
        /* 管理面销毁时已无活跃读者，显式去 const 释放所有权。 */
        ioc_destroy((struct ioc_table *)(uintptr_t)active);
    }
    for (uint32_t i = 0U; i < IOC_RETIRE_SLOTS; i++) {
        if (mgr->retired[i].occupied) {
            ioc_destroy(mgr->retired[i].table);
            mgr->retired[i].table = NULL;
            mgr->retired[i].occupied = false;
            mgr->reclaimed++;
        }
    }
}

uint32_t ioc_manager_reclaim(struct ioc_manager *mgr)
{
    if (mgr == NULL) {
        return 0U;
    }
    uint32_t freed = 0U;
    for (uint32_t i = 0U; i < IOC_RETIRE_SLOTS; i++) {
        if (mgr->retired[i].occupied &&
            dp_rcu_can_reclaim(&mgr->rcu, mgr->retired[i].retire_epoch)) {
            ioc_destroy(mgr->retired[i].table);
            mgr->retired[i].table = NULL;
            mgr->retired[i].retire_epoch = 0U;
            mgr->retired[i].occupied = false;
            mgr->reclaimed++;
            freed++;
        }
    }
    return freed;
}

int ioc_manager_publish(struct ioc_manager *mgr, struct ioc_table *next, uint64_t *generation_out)
{
    if (mgr == NULL || !ioc_is_sealed(next)) {
        if (mgr != NULL) {
            mgr->swaps_failed++;
        }
        return -EINVAL;
    }

    (void)ioc_manager_reclaim(mgr);

    const struct ioc_table *current = atomic_load_explicit(&mgr->active, memory_order_relaxed);
    uint32_t slot = IOC_RETIRE_SLOTS;
    if (current != NULL) {
        for (uint32_t i = 0U; i < IOC_RETIRE_SLOTS; i++) {
            if (!mgr->retired[i].occupied) {
                slot = i;
                break;
            }
        }
        if (slot == IOC_RETIRE_SLOTS) {
            mgr->swaps_failed++;
            return -EAGAIN;
        }
    }

    /* 以 release 语义发布新表，保证弱内存序（ARM64）下读者看到完整封存内容。 */
    const struct ioc_table *prev =
        atomic_exchange_explicit(&mgr->active, next, memory_order_acq_rel);
    if (prev != NULL) {
        const uint64_t retire_epoch = dp_rcu_advance_epoch(&mgr->rcu);
        mgr->retired[slot].table = (struct ioc_table *)(uintptr_t)prev;
        mgr->retired[slot].retire_epoch = retire_epoch;
        mgr->retired[slot].occupied = true;
        (void)ioc_manager_reclaim(mgr);
    }

    mgr->generation++;
    mgr->swaps_ok++;
    if (generation_out != NULL) {
        *generation_out = mgr->generation;
    }
    return 0;
}

const struct ioc_table *ioc_manager_acquire(struct ioc_manager *mgr, struct dp_rcu_reader *reader,
                                            uint16_t slot)
{
    if (mgr == NULL || reader == NULL) {
        return NULL;
    }
    if (!dp_rcu_read_lock(&mgr->rcu, reader, slot)) {
        return NULL;
    }
    return atomic_load_explicit(&mgr->active, memory_order_acquire);
}

void ioc_manager_release(struct ioc_manager *mgr, struct dp_rcu_reader *reader)
{
    if (mgr == NULL || reader == NULL) {
        return;
    }
    dp_rcu_read_unlock(&mgr->rcu, reader);
}

void ioc_manager_get_stats(const struct ioc_manager *mgr, struct ioc_manager_stats *out)
{
    if (out == NULL) {
        return;
    }
    memset(out, 0, sizeof(*out));
    if (mgr == NULL) {
        return;
    }
    out->generation = mgr->generation;
    out->swaps_ok = mgr->swaps_ok;
    out->swaps_failed = mgr->swaps_failed;
    out->reclaimed = mgr->reclaimed;
    for (uint32_t i = 0U; i < IOC_RETIRE_SLOTS; i++) {
        if (mgr->retired[i].occupied) {
            out->retired_pending++;
        }
    }
}

int ioc_manager_reload_buffer(struct ioc_manager *mgr, const uint8_t *buf, size_t len,
                              int socket_id, struct ioc_load_stats *stats)
{
    if (mgr == NULL) {
        return -EINVAL;
    }
    (void)ioc_manager_reclaim(mgr);
    struct ioc_table *next = NULL;
    int rc = ioc_load_buffer(buf, len, socket_id, &next, stats);
    if (rc != 0) {
        mgr->swaps_failed++;
        return rc;
    }
    rc = ioc_manager_publish(mgr, next, NULL);
    if (rc != 0) {
        ioc_destroy(next);
    }
    return rc;
}

int ioc_manager_reload_file(struct ioc_manager *mgr, const char *path, int socket_id,
                            struct ioc_load_stats *stats)
{
    if (mgr == NULL) {
        return -EINVAL;
    }
    (void)ioc_manager_reclaim(mgr);
    struct ioc_table *next = NULL;
    int rc = ioc_load_file(path, socket_id, &next, stats);
    if (rc != 0) {
        mgr->swaps_failed++;
        return rc;
    }
    rc = ioc_manager_publish(mgr, next, NULL);
    if (rc != 0) {
        ioc_destroy(next);
    }
    return rc;
}
