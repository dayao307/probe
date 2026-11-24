#include "rcu.h"

#include <stddef.h>

bool dp_rcu_init(struct dp_rcu_domain *domain, uint16_t reader_count)
{
    uint16_t i;

    if (domain == NULL || reader_count == 0U || reader_count > DP_RCU_MAX_READERS) {
        return false;
    }
    atomic_init(&domain->epoch, 1U);
    domain->reader_count = reader_count;
    for (i = 0U; i < DP_RCU_MAX_READERS; i++) {
        atomic_init(&domain->readers[i], DP_RCU_INACTIVE);
    }
    return true;
}

void dp_rcu_reader_init(struct dp_rcu_reader *reader)
{
    if (reader != NULL) {
        reader->slot = 0U;
        reader->active = false;
    }
}

bool dp_rcu_read_lock(struct dp_rcu_domain *domain, struct dp_rcu_reader *reader, uint16_t slot)
{
    uint64_t epoch;

    if (domain == NULL || reader == NULL || slot >= domain->reader_count || reader->active) {
        return false;
    }
    epoch = atomic_load_explicit(&domain->epoch, memory_order_seq_cst);
    atomic_store_explicit(&domain->readers[slot], epoch, memory_order_seq_cst);
    reader->slot = slot;
    reader->active = true;
    return true;
}

void dp_rcu_read_unlock(struct dp_rcu_domain *domain, struct dp_rcu_reader *reader)
{
    if (domain == NULL || reader == NULL || !reader->active ||
        reader->slot >= domain->reader_count) {
        return;
    }
    atomic_store_explicit(&domain->readers[reader->slot], DP_RCU_INACTIVE, memory_order_seq_cst);
    reader->active = false;
}

uint64_t dp_rcu_advance_epoch(struct dp_rcu_domain *domain)
{
    uint64_t current;

    if (domain == NULL) {
        return 0U;
    }
    current = atomic_load_explicit(&domain->epoch, memory_order_seq_cst);
    while (current < UINT64_MAX - 1U) {
        if (atomic_compare_exchange_weak_explicit(&domain->epoch, &current, current + 1U,
                                                  memory_order_seq_cst, memory_order_seq_cst)) {
            return current + 1U;
        }
    }
    return 0U;
}

bool dp_rcu_can_reclaim(const struct dp_rcu_domain *domain, uint64_t retire_epoch)
{
    uint16_t i;

    if (domain == NULL || retire_epoch == 0U || domain->reader_count > DP_RCU_MAX_READERS) {
        return false;
    }
    for (i = 0U; i < domain->reader_count; i++) {
        uint64_t reader_epoch = atomic_load_explicit(&domain->readers[i], memory_order_seq_cst);

        if (reader_epoch != DP_RCU_INACTIVE && reader_epoch < retire_epoch) {
            return false;
        }
    }
    return true;
}
