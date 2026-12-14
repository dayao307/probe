/* author : devin_ai */
#include "ioc.h"

static void check_key(struct ioc_worker *worker, const struct ioc_table *table,
                      const struct pkt_meta *meta, enum ioc_hit_site site,
                      const struct ioc_key *key)
{
    bool invalid;
    const uint32_t id = ioc_match(table, key, &invalid);
    if (invalid) {
        worker->invalid_keys++;
    }
    if (id != 0U) {
        worker->hits++;
        if (worker->hit != NULL) {
            worker->hit(worker->user, meta, site, key->kind, id);
        }
        if (worker->hit_key != NULL) {
            worker->hit_key(worker->user, meta, site, key, id);
        }
    }
}

static void match_endpoints(struct ioc_worker *worker, const struct ioc_table *table,
                            const struct pkt_meta *meta)
{
    if (meta->key.ip_version == 4U) {
        struct ioc_key ip = {
            .data = (const uint8_t *)&meta->key.address.ipv4.src, .length = 4U, .kind = IOC_IPV4};
        check_key(worker, table, meta, IOC_HIT_SRC_IP, &ip);
        ip.data = (const uint8_t *)&meta->key.address.ipv4.dst;
        check_key(worker, table, meta, IOC_HIT_DST_IP, &ip);
    } else if (meta->key.ip_version == 6U) {
        struct ioc_key ip = {.data = meta->key.address.ipv6.src, .length = 16U, .kind = IOC_IPV6};
        check_key(worker, table, meta, IOC_HIT_SRC_IP, &ip);
        ip.data = meta->key.address.ipv6.dst;
        check_key(worker, table, meta, IOC_HIT_DST_IP, &ip);
    }
}

static void match_inputs(struct ioc_worker *worker, const struct ioc_table *table,
                         const struct pkt_meta *meta, const struct ioc_inputs *inputs)
{
    if (inputs->new_flow && meta != NULL) {
        match_endpoints(worker, table, meta);
    }
    const uint32_t valid = RTE_MIN(inputs->count, IOC_BURST_KEYS_MAX);
    worker->dropped_keys += inputs->count - valid;
    for (uint32_t j = 0U; j < valid; ++j) {
        const struct ioc_key *key = &inputs->keys[j];
        if (key->kind == IOC_IPV4 || key->kind == IOC_IPV6 || key->kind == IOC_DOMAIN_SUFFIX) {
            worker->invalid_keys++;
        } else {
            check_key(worker, table, meta, IOC_HIT_FIELD, key);
        }
    }
}

static const struct ioc_table *acquire(struct ioc_worker *worker, struct dp_rcu_reader *reader)
{
    dp_rcu_reader_init(reader);
    return worker->manager == NULL ? worker->table
                                   : ioc_manager_acquire(worker->manager, reader, worker->rcu_slot);
}

void ioc_worker_match(struct ioc_worker *worker, const struct pkt_meta *meta,
                      const struct ioc_inputs *inputs)
{
    struct dp_rcu_reader reader;
    const struct ioc_table *table = acquire(worker, &reader);
    if (ioc_is_sealed(table)) {
        match_inputs(worker, table, meta, inputs);
    }
    if (reader.active) {
        ioc_manager_release(worker->manager, &reader);
    }
}

static uint16_t ioc_process(struct dp_stage_ctx *ctx, struct rte_mbuf **packets, uint16_t count,
                            uint8_t *next)
{
    if (ctx == NULL || packets == NULL || next == NULL || count > DP_MAX_BURST) {
        return 0U;
    }
    struct ioc_worker *worker = ctx->user_data;
    struct dp_rcu_reader reader = {0};
    const struct ioc_table *table = worker == NULL ? NULL : acquire(worker, &reader);
    const bool active = worker != NULL && worker->inputs != NULL && ioc_is_sealed(table);
    for (uint16_t i = 0U; i < count; i++) {
        next[i] = DP_NEXT_CONTINUE;
        if (!active || packets[i] == NULL || packets[i]->priv_size < PKT_META_PRIV_SIZE) {
            continue;
        }
        const struct pkt_meta *meta = pkt_meta_from_mbuf_const(packets[i]);
        struct ioc_inputs inputs = {0};
        worker->inputs(worker->user, meta, &inputs);
        match_inputs(worker, table, meta, &inputs);
    }

    if (reader.active) {
        ioc_manager_release(worker->manager, &reader);
    }
    return count;
}

const struct dp_stage ioc_stage = {
    .name = "ioc",
    .process = ioc_process,
    .flags = DP_STAGE_F_MULTI_INSTANCE,
};
