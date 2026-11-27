#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE
#endif

#include "flow_table.h"

#include <string.h>

#include <rte_hash.h>
#include <rte_jhash.h>
#include <rte_malloc.h>
#include <rte_prefetch.h>

#include "dp_reclaim.h"
#include "mempool_limits.h"

#define FLOW_NONE UINT32_MAX
#define WHEEL_BITS 6U
#define WHEEL_SLOTS (1U << WHEEL_BITS)
#define WHEEL_MASK (WHEEL_SLOTS - 1U)
#define WHEEL_HORIZON (WHEEL_SLOTS * WHEEL_MASK)
#define SOURCE_WAYS 4U
#define EVICT_SCAN 32U
#define PACKET_TICK_BUDGET 128U
#define TIMER_TICK_BUDGET 512U

enum wheel_phase { WHEEL_IDLE, WHEEL_CASCADE, WHEEL_EXPIRE };
enum close_reason { CLOSE_EXPIRED, CLOSE_EVICTED, CLOSE_FLUSHED };

struct flow_link {
    uint32_t prev;
    uint32_t next;
};

struct flow_node {
    struct flow_link lru;
    struct flow_link wheel;
    uint16_t bucket;
    uint8_t origin;
    uint8_t timeout_class;
    bool pinned;
    bool bound;
};

struct source_key {
    uint8_t address[16];
    uint32_t version;
};

struct source_limit {
    uint64_t last;
    uint32_t tokens;
    struct source_key key;
};

struct flow_worker {
    struct rte_hash *table;
    struct dp_flow *flows;
    struct flow_node *nodes;
    struct dp_reclaim_queue *reclaim;
    struct source_limit *sources;
    uint64_t hz;
    uint64_t now;
    uint64_t cursor;
    struct flow_worker_stats stats;
    uint32_t capacity;
    uint32_t free_head;
    uint32_t oldest;
    uint32_t newest;
    uint32_t source_buckets;
    uint32_t source_rate;
    uint32_t source_burst;
    uint16_t timeouts[4];
    enum wheel_phase phase;
    uint32_t wheel[WHEEL_SLOTS * 2U];
} __rte_cache_aligned;

static uint8_t flow_timeout_class(const struct pkt_flow_key *key)
{
    if (key->l4_proto == 6U) {
        return 0U;
    }
    if (key->l4_proto == 17U) {
        return 1U;
    }
    if ((key->ip_version == 4U && key->l4_proto == 1U) ||
        (key->ip_version == 6U && key->l4_proto == 58U)) {
        return 2U;
    }
    return 3U;
}

bool flow_key_normalize(const struct pkt_flow_key *key, struct pkt_flow_key *canonical,
                        uint8_t *direction)
{
    struct pkt_flow_key normalized = {0};
    int order;
    bool reverse;

    if (key == NULL || canonical == NULL || direction == NULL ||
        (key->ip_version != 4U && key->ip_version != 6U)) {
        return false;
    }
    if (key->ip_version == 4U) {
        order = memcmp(&key->address.ipv4.src, &key->address.ipv4.dst, sizeof(uint32_t));
    } else {
        order = memcmp(key->address.ipv6.src, key->address.ipv6.dst, 16U);
    }
    reverse = order > 0 ||
              (order == 0 && rte_be_to_cpu_16(key->src_port) > rte_be_to_cpu_16(key->dst_port));
    normalized.ip_version = key->ip_version;
    normalized.l4_proto = key->l4_proto;
    normalized.src_port = reverse ? key->dst_port : key->src_port;
    normalized.dst_port = reverse ? key->src_port : key->dst_port;
    if (key->ip_version == 4U) {
        normalized.address.ipv4.src = reverse ? key->address.ipv4.dst : key->address.ipv4.src;
        normalized.address.ipv4.dst = reverse ? key->address.ipv4.src : key->address.ipv4.dst;
    } else {
        memcpy(normalized.address.ipv6.src, reverse ? key->address.ipv6.dst : key->address.ipv6.src,
               16U);
        memcpy(normalized.address.ipv6.dst, reverse ? key->address.ipv6.src : key->address.ipv6.dst,
               16U);
    }
    *canonical = normalized;
    *direction = reverse ? 1U : 0U;
    return true;
}

static bool params_valid(const struct flow_worker_params *p)
{
    return p != NULL && p->tsc_hz != 0U && p->capacity != 0U &&
           p->capacity <= DP_MEMPOOL_MAX_FLOWS && p->tcp_timeout != 0U &&
           p->tcp_timeout <= FLOW_TIMEOUT_MAX && p->udp_timeout != 0U &&
           p->udp_timeout <= FLOW_TIMEOUT_MAX && p->icmp_timeout != 0U &&
           p->icmp_timeout <= FLOW_TIMEOUT_MAX && p->other_timeout != 0U &&
           p->other_timeout <= FLOW_TIMEOUT_MAX &&
           (p->source_rate == 0U || (p->source_burst != 0U && p->source_buckets <= p->capacity &&
                                     rte_is_power_of_2(p->source_buckets))) &&
           (p->reclaim == NULL || (p->reclaim->qsbr != NULL && p->reclaim->capacity != 0U));
}

struct flow_worker *flow_worker_create(const char *name, const struct flow_worker_params *params)
{
    struct rte_hash_parameters hp = {0};
    struct flow_worker *w;

    if (name == NULL || name[0] == '\0' || strlen(name) >= RTE_HASH_NAMESIZE ||
        !params_valid(params)) {
        return NULL;
    }
    w = rte_zmalloc_socket("flow_worker", sizeof(*w), RTE_CACHE_LINE_SIZE, params->socket_id);
    if (w == NULL) {
        return NULL;
    }
    hp.name = name;
    hp.entries = RTE_MAX(8U, (params->capacity * 3U + 1U) / 2U);
    hp.key_len = sizeof(struct pkt_flow_key);
    hp.hash_func = rte_jhash;
    hp.socket_id = params->socket_id;
    w->table = rte_hash_create(&hp);
    w->flows = rte_zmalloc_socket("flow_objects", sizeof(*w->flows) * params->capacity,
                                  RTE_CACHE_LINE_SIZE, params->socket_id);
    w->nodes = rte_zmalloc_socket("flow_nodes", sizeof(*w->nodes) * params->capacity,
                                  RTE_CACHE_LINE_SIZE, params->socket_id);
    if (params->source_rate != 0U) {
        w->sources = rte_zmalloc_socket("flow_sources",
                                        sizeof(*w->sources) * SOURCE_WAYS * params->source_buckets,
                                        RTE_CACHE_LINE_SIZE, params->socket_id);
    }
    if (w->table == NULL || w->flows == NULL || w->nodes == NULL ||
        (params->source_rate != 0U && w->sources == NULL)) {
        (void)flow_worker_destroy(w);
        return NULL;
    }
    w->hz = params->tsc_hz;
    w->capacity = params->capacity;
    w->reclaim = params->reclaim;
    w->source_buckets = params->source_buckets;
    w->source_rate = params->source_rate;
    w->source_burst = params->source_burst;
    w->timeouts[0] = params->tcp_timeout;
    w->timeouts[1] = params->udp_timeout;
    w->timeouts[2] = params->icmp_timeout;
    w->timeouts[3] = params->other_timeout;
    w->oldest = FLOW_NONE;
    w->newest = FLOW_NONE;
    memset(w->wheel, 0xff, sizeof(w->wheel));
    for (uint32_t i = 0U; i < w->capacity; i++) {
        w->nodes[i].lru.next = i + 1U < w->capacity ? i + 1U : FLOW_NONE;
    }
    return w;
}

bool flow_worker_destroy(struct flow_worker *w)
{
    if (w == NULL) {
        return true;
    }
    if (w->stats.active != 0U || w->stats.retired != 0U) {
        return false;
    }
    rte_hash_free(w->table);
    rte_free(w->sources);
    rte_free(w->nodes);
    rte_free(w->flows);
    rte_free(w);
    return true;
}

const struct flow_worker_stats *flow_worker_stats(const struct flow_worker *w)
{
    return w == NULL ? NULL : &w->stats;
}

static void lru_remove(struct flow_worker *w, uint32_t id)
{
    const struct flow_link link = w->nodes[id].lru;

    if (link.prev == FLOW_NONE) {
        w->oldest = link.next;
    } else {
        w->nodes[link.prev].lru.next = link.next;
    }
    if (link.next == FLOW_NONE) {
        w->newest = link.prev;
    } else {
        w->nodes[link.next].lru.prev = link.prev;
    }
}

static void lru_append(struct flow_worker *w, uint32_t id)
{
    w->nodes[id].lru = (struct flow_link){.prev = w->newest, .next = FLOW_NONE};
    if (w->newest == FLOW_NONE) {
        w->oldest = id;
    } else {
        w->nodes[w->newest].lru.next = id;
    }
    w->newest = id;
}

static void wheel_remove(struct flow_worker *w, uint32_t id)
{
    const struct flow_node *node = &w->nodes[id];

    if (node->wheel.prev == FLOW_NONE) {
        w->wheel[node->bucket] = node->wheel.next;
    } else {
        w->nodes[node->wheel.prev].wheel.next = node->wheel.next;
    }
    if (node->wheel.next != FLOW_NONE) {
        w->nodes[node->wheel.next].wheel.prev = node->wheel.prev;
    }
}

static uint64_t deadline(const struct flow_worker *w, uint32_t id)
{
    uint64_t second = w->flows[id].cl0.last_tsc / w->hz;
    uint16_t timeout = w->timeouts[w->nodes[id].timeout_class];

    return UINT64_MAX - second < timeout ? UINT64_MAX : second + timeout;
}

static void wheel_insert(struct flow_worker *w, uint32_t id, uint64_t due)
{
    struct flow_node *node = &w->nodes[id];
    uint64_t delta = due > w->cursor ? due - w->cursor : 1U;
    uint64_t slot = w->cursor + RTE_MIN(RTE_MIN(delta, WHEEL_HORIZON), UINT64_MAX - w->cursor);
    uint16_t bucket =
        delta < WHEEL_SLOTS ? slot & WHEEL_MASK : WHEEL_SLOTS + ((slot >> WHEEL_BITS) & WHEEL_MASK);
    uint32_t head = w->wheel[bucket];

    node->bucket = bucket;
    node->wheel = (struct flow_link){.prev = FLOW_NONE, .next = head};
    if (head != FLOW_NONE) {
        w->nodes[head].wheel.prev = id;
    }
    w->wheel[bucket] = id;
}

static void recycle_flow(struct flow_worker *w, uint32_t id)
{
    w->nodes[id].lru.next = w->free_head;
    w->free_head = id;
}

static void reclaim_flow(void *ptr, void *arg)
{
    struct flow_worker *w = arg;
    struct dp_flow *flow = ptr;

    w->stats.retired--;
    recycle_flow(w, (uint32_t)(flow - w->flows));
}

static bool flow_release(struct flow_worker *w, uint32_t id, enum close_reason reason)
{
    struct dp_flow *flow = &w->flows[id];
    void *key = NULL;
    bool defer = w->reclaim != NULL && reason != CLOSE_FLUSHED;

    if (w->nodes[id].pinned ||
        rte_hash_get_key_with_position(w->table, (int32_t)flow->cl0.hash_position, &key) != 0) {
        return false;
    }
    if (defer) {
        if (dp_reclaim_pending(w->reclaim) == w->reclaim->capacity) {
            w->reclaim->full++;
            return false;
        }
        if (dp_flow_retire(w->reclaim, flow, reclaim_flow, w) != DP_FLOW_RETIRE_DEFERRED) {
            return false;
        }
        w->stats.retired++;
    } else if (!dp_flow_try_release(flow)) {
        return false;
    }
    (void)rte_hash_del_key(w->table, key);
    wheel_remove(w, id);
    lru_remove(w, id);
    w->stats.active--;
    switch (reason) {
    case CLOSE_EXPIRED:
        w->stats.expired++;
        break;
    case CLOSE_EVICTED:
        w->stats.evicted++;
        break;
    case CLOSE_FLUSHED:
        w->stats.flushed++;
        break;
    }
    if (!defer) {
        recycle_flow(w, id);
    }
    return true;
}

static uint32_t wheel_advance(struct flow_worker *w, uint64_t target, uint32_t budget)
{
    uint32_t work = 0U;

    for (; work < budget && w->cursor <= target; work++) {
        uint16_t bucket;
        uint32_t id;

        if (w->stats.active == 0U) {
            w->cursor = target;
            w->phase = WHEEL_IDLE;
            break;
        }
        if (w->phase == WHEEL_IDLE) {
            if (w->cursor == target) {
                break;
            }
            w->cursor++;
            w->phase = (w->cursor & WHEEL_MASK) == 0U ? WHEEL_CASCADE : WHEEL_EXPIRE;
        }
        bucket = w->phase == WHEEL_CASCADE ? WHEEL_SLOTS + ((w->cursor >> WHEEL_BITS) & WHEEL_MASK)
                                           : w->cursor & WHEEL_MASK;
        id = w->wheel[bucket];
        if (id == FLOW_NONE) {
            w->phase = w->phase == WHEEL_CASCADE ? WHEEL_EXPIRE : WHEEL_IDLE;
        } else {
            uint64_t due = deadline(w, id);

            if (due > w->cursor || !flow_release(w, id, CLOSE_EXPIRED)) {
                wheel_remove(w, id);
                wheel_insert(w, id, due);
            }
        }
    }
    return work;
}

void flow_worker_tick(struct flow_worker *w, uint64_t now_tsc, uint32_t budget)
{
    if (w == NULL) {
        return;
    }
    w->now = RTE_MAX(w->now, now_tsc / w->hz);
    if (w->reclaim != NULL) {
        (void)dp_reclaim_poll(w->reclaim, budget);
    }
    (void)wheel_advance(w, w->now, budget);
}

void flow_worker_flush(struct flow_worker *w)
{
    if (w == NULL) {
        return;
    }
    if (w->reclaim != NULL) {
        (void)dp_reclaim_poll(w->reclaim, w->reclaim->capacity);
    }
    for (uint32_t id = w->oldest, scanned = 0U; id != FLOW_NONE && scanned < w->capacity;
         scanned++) {
        uint32_t next = w->nodes[id].lru.next;

        (void)flow_release(w, id, CLOSE_FLUSHED);
        id = next;
    }
}

static uint32_t source_tokens(const struct flow_worker *w, const struct source_limit *entry)
{
    uint64_t elapsed = w->now - entry->last;

    if (elapsed > UINT32_MAX) {
        return w->source_burst;
    }
    return (uint32_t)RTE_MIN(w->source_burst, entry->tokens + elapsed * w->source_rate);
}

static struct source_limit *source_allow(struct flow_worker *w, const struct pkt_flow_key *key)
{
    struct source_key source = {.version = key->ip_version};
    struct source_limit *available = NULL;
    uint32_t bucket;

    if (key->ip_version == 4U) {
        memcpy(source.address, &key->address.ipv4.src, sizeof(uint32_t));
    } else {
        memcpy(source.address, key->address.ipv6.src, sizeof(source.address));
    }
    bucket = rte_jhash(&source, sizeof(source), 0U) & (w->source_buckets - 1U);
    for (uint32_t way = 0U; way < SOURCE_WAYS; way++) {
        struct source_limit *entry = &w->sources[bucket * SOURCE_WAYS + way];
        uint32_t tokens = source_tokens(w, entry);

        if (memcmp(&entry->key, &source, sizeof(source)) == 0) {
            if (tokens == 0U) {
                w->stats.rate_limited++;
                return NULL;
            }
            entry->last = w->now;
            entry->tokens = tokens;
            return entry;
        }
        if (available == NULL && (entry->key.version == 0U || tokens == w->source_burst)) {
            available = entry;
        }
    }
    if (available == NULL) {
        w->stats.source_table_full++;
    } else {
        *available =
            (struct source_limit){.last = w->now, .tokens = w->source_burst, .key = source};
    }
    return available;
}

static bool evict_oldest(struct flow_worker *w)
{
    uint32_t id = w->oldest;

    for (uint32_t i = 0U; i < EVICT_SCAN && id != FLOW_NONE; i++) {
        if (flow_release(w, id, CLOSE_EVICTED)) {
            return true;
        }
        id = w->nodes[id].lru.next;
    }
    return false;
}

static struct dp_flow *flow_create(struct flow_worker *w, const struct pkt_meta *meta,
                                   const struct pkt_flow_key *key, hash_sig_t hash, uint8_t dir,
                                   uint32_t *aging_budget)
{
    struct source_limit *source = NULL;
    struct dp_flow *flow;
    uint32_t id;
    int32_t position;

    if (w->sources != NULL) {
        w->now = RTE_MAX(w->now, meta->timestamp_tsc / w->hz);
        source = source_allow(w, &meta->key);
        if (source == NULL) {
            return NULL;
        }
    }
    if (w->free_head == FLOW_NONE && w->stats.retired == 0U) {
        *aging_budget -= wheel_advance(w, meta->timestamp_tsc / w->hz, *aging_budget);
        if (w->free_head == FLOW_NONE && w->stats.retired == 0U) {
            (void)evict_oldest(w);
        }
    }
    if (w->free_head == FLOW_NONE) {
        w->stats.not_created_full++;
        return NULL;
    }
    id = w->free_head;
    flow = &w->flows[id];
    if (rte_hash_add_key_with_hash_data(w->table, key, hash, flow) < 0) {
        w->stats.not_created_full++;
        return NULL;
    }
    position = rte_hash_lookup_with_hash(w->table, key, hash);
    if (position < 0) {
        (void)rte_hash_del_key_with_hash(w->table, key, hash);
        w->stats.not_created_full++;
        return NULL;
    }
    w->free_head = w->nodes[id].lru.next;
    dp_flow_init(flow, (uint32_t)position, 0U);
    flow->cl0.state = DP_FLOW_STATE_ACTIVE;
    flow->cl0.first_tsc = meta->timestamp_tsc;
    flow->cl0.last_tsc = meta->timestamp_tsc;
    w->nodes[id].origin = dir;
    w->nodes[id].timeout_class = flow_timeout_class(key);
    lru_append(w, id);
    wheel_insert(w, id, deadline(w, id));
    w->stats.active++;
    w->stats.created++;
    if (source != NULL) {
        source->tokens--;
    }
    return flow;
}

static void flow_touch(struct flow_worker *w, struct dp_flow *flow, struct pkt_meta *meta,
                       uint32_t length, uint8_t dir)
{
    uint32_t id = (uint32_t)(flow - w->flows);
    uint8_t direction = dir ^ w->nodes[id].origin;
    bool pkts_ok = dp_flow_counter48_add(flow->cl0.packets[direction], 1U);
    bool bytes_ok = dp_flow_counter48_add(flow->cl0.bytes[direction], length);

    if (!pkts_ok || !bytes_ok) {
        w->stats.counter_saturated++;
    }
    flow->cl0.last_tsc = RTE_MAX(flow->cl0.last_tsc, meta->timestamp_tsc);
    if (w->newest != id) {
        lru_remove(w, id);
        lru_append(w, id);
    }
    w->nodes[id].pinned = true;
    w->nodes[id].bound = true;
    meta->flow = flow;
    meta->direction = direction;
}

static bool flow_expire_hit(struct flow_worker *w, struct dp_flow *flow, uint16_t offset,
                            uint16_t count, void *const *matches, uint64_t *hits)
{
    uint32_t id = (uint32_t)(flow - w->flows);
    struct flow_node *node = &w->nodes[id];

    if (node->bound) {
        return false;
    }
    for (uint16_t i = offset + 1U; i < count; i++) {
        uint64_t bit = UINT64_C(1) << i;

        if ((*hits & bit) != 0U && matches[i] == flow) {
            *hits &= ~bit;
        }
    }
    node->pinned = false;
    return flow_release(w, id, CLOSE_EXPIRED);
}

void flow_worker_process(struct flow_worker *w, struct pkt_meta *const *metas,
                         const uint32_t *lengths, uint16_t count)
{
    struct pkt_flow_key keys[DP_MAX_BURST];
    const void *lookup[DP_MAX_BURST];
    hash_sig_t hashes[DP_MAX_BURST];
    void *matches[DP_MAX_BURST];
    uint8_t dirs[DP_MAX_BURST];
    uint16_t indices[DP_MAX_BURST];
    uint64_t hits = 0U;
    uint64_t earliest_tsc = UINT64_MAX;
    uint64_t latest_tsc = 0U;
    uint32_t aging_budget = PACKET_TICK_BUDGET;
    uint16_t n = 0U;

    if (w == NULL || metas == NULL || lengths == NULL || count > DP_MAX_BURST) {
        return;
    }
    for (uint16_t i = 0U; i < count; i++) {
        struct pkt_meta *meta = metas[i];

        if (meta == NULL) {
            continue;
        }
        meta->flow = NULL;
        meta->direction = PKT_DIR_C2S;
        if (!flow_key_normalize(&meta->key, &keys[n], &dirs[n])) {
            w->stats.invalid_key++;
            continue;
        }
        earliest_tsc = RTE_MIN(earliest_tsc, meta->timestamp_tsc);
        latest_tsc = RTE_MAX(latest_tsc, meta->timestamp_tsc);
        lookup[n] = &keys[n];
        indices[n] = i;
        hashes[n] = rte_hash_hash(w->table, lookup[n]);
        n++;
    }
    flow_worker_tick(w, n == 0U ? 0U : earliest_tsc, PACKET_TICK_BUDGET);
    if (n == 0U) {
        return;
    }
    if (rte_hash_lookup_with_hash_bulk_data(w->table, lookup, hashes, n, &hits, matches) < 0) {
        return;
    }
    for (uint16_t i = 0U; i < n; i++) {
        if ((hits & (UINT64_C(1) << i)) != 0U) {
            struct dp_flow *flow = matches[i];

            rte_prefetch0(&flow->cl0);
            w->nodes[flow - w->flows].pinned = true;
        }
    }
    for (uint16_t i = 0U; i < n; i++) {
        uint16_t pos = indices[i];
        void *existing = NULL;
        struct dp_flow *flow;

        if ((hits & (UINT64_C(1) << i)) != 0U) {
            flow = matches[i];
        } else if (rte_hash_lookup_with_hash_data(w->table, lookup[i], hashes[i], &existing) >= 0) {
            flow = existing;
        } else {
            flow = NULL;
        }
        if (flow != NULL && metas[pos]->timestamp_tsc > flow->cl0.last_tsc &&
            metas[pos]->timestamp_tsc / w->hz >= deadline(w, (uint32_t)(flow - w->flows))) {
            if (!flow_expire_hit(w, flow, i, n, matches, &hits)) {
                w->stats.not_created_expired_busy++;
                continue;
            }
            flow = NULL;
        }
        if (flow == NULL) {
            flow = flow_create(w, metas[pos], &keys[i], hashes[i], dirs[i], &aging_budget);
        }
        if (flow != NULL) {
            flow_touch(w, flow, metas[pos], lengths[pos], dirs[i]);
        }
    }
    for (uint16_t i = 0U; i < n; i++) {
        struct dp_flow *flow = metas[indices[i]]->flow;

        if (flow != NULL) {
            w->nodes[flow - w->flows].pinned = false;
            w->nodes[flow - w->flows].bound = false;
        }
    }
    if (latest_tsc > earliest_tsc) {
        w->now = RTE_MAX(w->now, latest_tsc / w->hz);
    }
}

static int flow_stage_init(struct dp_stage_ctx *ctx)
{
    return ctx != NULL && ctx->user_data != NULL ? 0 : -1;
}

static uint16_t flow_stage_process(struct dp_stage_ctx *ctx, struct rte_mbuf **packets,
                                   uint16_t count, uint8_t *next)
{
    struct pkt_meta *metas[DP_MAX_BURST];
    uint32_t lengths[DP_MAX_BURST];

    if (flow_stage_init(ctx) != 0 || packets == NULL || next == NULL || count > DP_MAX_BURST) {
        return 0U;
    }
    for (uint16_t i = 0U; i < count; i++) {
        if (packets[i] == NULL || packets[i]->priv_size < PKT_META_PRIV_SIZE) {
            metas[i] = NULL;
            lengths[i] = 0U;
            next[i] = DP_NEXT_DROP;
        } else {
            metas[i] = pkt_meta_from_mbuf(packets[i]);
            lengths[i] = rte_pktmbuf_pkt_len(packets[i]);
            next[i] = DP_NEXT_CONTINUE;
        }
    }
    flow_worker_process(ctx->user_data, metas, lengths, count);
    return count;
}

static void flow_stage_timer(struct dp_stage_ctx *ctx, uint64_t now_tsc)
{
    if (ctx != NULL) {
        flow_worker_tick(ctx->user_data, now_tsc, TIMER_TICK_BUDGET);
    }
}

const struct dp_stage flow_table_stage = {
    .name = "flow",
    .init = flow_stage_init,
    .process = flow_stage_process,
    .timer = flow_stage_timer,
    .flags = DP_STAGE_F_FLOW_WRITE | DP_STAGE_F_MULTI_INSTANCE,
};
