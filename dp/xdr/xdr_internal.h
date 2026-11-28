#ifndef PROBE_DP_XDR_INTERNAL_H
#define PROBE_DP_XDR_INTERNAL_H

#include "rcu.h"
#include "xdr.h"

struct xdr_snapshot;
struct dp_xdr_tables {
    struct dp_rcu_domain rcu;
    _Atomic(struct xdr_snapshot *) active;
    struct xdr_snapshot *retired;
    uint64_t retire_epoch;
    _Atomic uint64_t limit;
} __rte_cache_aligned;

const struct xdr_snapshot *xdr_tables_acquire(struct dp_xdr_tables *tables,
                                              struct dp_rcu_reader *reader, uint16_t slot);
const char *xdr_lookup_ip(const struct xdr_snapshot *snapshot, enum dp_xdr_table_kind kind,
                          const struct dp_xdr_network *address, uint64_t now);
const char *xdr_lookup_app(const struct xdr_snapshot *snapshot, const char *app);
bool xdr_net_valid(const struct dp_xdr_network *network);
bool xdr_net_match(const struct dp_xdr_network *network, const struct dp_xdr_network *address);
bool xdr_process(struct dp_xdr *xdr, const struct dp_output_json *input, uint16_t flags);
const struct dp_xdr_field_desc *xdr_kind_fields(enum dp_xdr_kind kind, size_t *count);

#endif
