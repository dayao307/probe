#ifndef PROBE_RCU_H
#define PROBE_RCU_H

#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>

#define DP_RCU_MAX_READERS 128U
#define DP_RCU_INACTIVE UINT64_MAX

struct dp_rcu_domain {
    _Atomic uint64_t epoch;
    _Atomic uint64_t readers[DP_RCU_MAX_READERS];
    uint16_t reader_count;
};

struct dp_rcu_reader {
    uint16_t slot;
    bool active;
};

bool dp_rcu_init(struct dp_rcu_domain *domain, uint16_t reader_count);
void dp_rcu_reader_init(struct dp_rcu_reader *reader);
bool dp_rcu_read_lock(struct dp_rcu_domain *domain, struct dp_rcu_reader *reader, uint16_t slot);
void dp_rcu_read_unlock(struct dp_rcu_domain *domain, struct dp_rcu_reader *reader);
uint64_t dp_rcu_advance_epoch(struct dp_rcu_domain *domain);
bool dp_rcu_can_reclaim(const struct dp_rcu_domain *domain, uint64_t retire_epoch);

#endif
