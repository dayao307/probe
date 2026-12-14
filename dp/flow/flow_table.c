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
/* 模块私有 TCP 跟踪状态。 / Module-private TCP tracking states. */
enum tcp_track { TS_NONE, TS_SYN_SENT, TS_SYN_RCVD, TS_EST, TS_MID, TS_CLOSED };

#define TB_FIN0 (1U << 0)
#define TB_RST (1U << 2)
#define TB_HANDSHAKE (1U << 3)
#define TB_SEQ0 (1U << 4)
#define TB_PAY0 (1U << 6)
#define TB_RTT_CLIENT (1U << 8)
#define TB_RTT_SERVER (1U << 9)
#define TB_ZW0 (1U << 10)
#define TB_FIRST_RESP_VALID (1U << 12)
#define TCP_FIN 0x01U
#define TCP_SYN 0x02U
#define TCP_RST 0x04U
#define TCP_ACK 0x10U
#define OOO_DEFAULT_US 3000U
#define SEQ_LT(a, b) ((int32_t)((uint32_t)(a) - (uint32_t)(b)) < 0)

_Static_assert((TB_FIRST_RESP_VALID & (TB_FIN0 | (TB_FIN0 << 1U) | TB_RST | TB_HANDSHAKE | TB_SEQ0 |
                                       (TB_SEQ0 << 1U) | TB_PAY0 | (TB_PAY0 << 1U) | TB_RTT_CLIENT |
                                       TB_RTT_SERVER | TB_ZW0 | (TB_ZW0 << 1U))) == 0U,
               "first-response validity bit overlaps TCP tracking bits");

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
    uint16_t port;
    uint16_t tcp_bits;
    uint8_t tcp_state;
    uint8_t tcp_flags;
};

/* 会话统计扩展，时间为相对首包的 32 位回绕微秒。 / Session times are wrapping 32-bit
 * microseconds relative to the first packet. */
struct flow_ext {
    uint64_t payload[2];
    uint32_t next_seq[2];
    uint32_t last_advance_us[2];
    uint32_t handshake_us;
    uint32_t first_payload_us[2];
    uint32_t rtt_client_us;
    uint32_t rtt_server_us;
    uint32_t retrans;
    uint32_t ooo;
    uint32_t zero_win;
};
_Static_assert(sizeof(struct flow_ext) == 64U, "flow_ext must be one layout line");

/* 增量口径的上次输出值。 / Last reported counters for delta mode. */
struct flow_snap {
    uint64_t pkts[2];
    uint64_t bytes[2];
    uint64_t payload[2];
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
    struct flow_ext *ext;
    struct flow_snap *snaps;
    struct dp_reclaim_queue *reclaim;
    struct flow_record_sink sink;
    void (*close)(void *arg, struct dp_flow *flow, enum flow_end_reason reason);
    void *close_arg;
    struct dp_session_id_generator ids;
    uint64_t boot_tsc;
    uint64_t us_mult;
    uint32_t id_second;
    uint32_t interim;
    uint16_t syn_timeout;
    uint16_t close_timeout;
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
           (p->reclaim == NULL || (p->reclaim->qsbr != NULL && p->reclaim->capacity != 0U)) &&
           p->instance_id <= 3U && p->tcp_syn_timeout <= FLOW_TIMEOUT_MAX &&
           p->tcp_close_timeout <= FLOW_TIMEOUT_MAX &&
           (p->interim_interval == FLOW_INTERIM_DISABLED ||
            p->interim_interval <= FLOW_INTERIM_INTERVAL_MAX);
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
    w->ext = rte_zmalloc_socket("flow_ext", sizeof(*w->ext) * params->capacity, RTE_CACHE_LINE_SIZE,
                                params->socket_id);
    if (params->interim_delta) {
        w->snaps = rte_zmalloc_socket("flow_snaps", sizeof(*w->snaps) * params->capacity,
                                      RTE_CACHE_LINE_SIZE, params->socket_id);
    }
    if (params->source_rate != 0U) {
        w->sources = rte_zmalloc_socket("flow_sources",
                                        sizeof(*w->sources) * SOURCE_WAYS * params->source_buckets,
                                        RTE_CACHE_LINE_SIZE, params->socket_id);
    }
    if (w->table == NULL || w->flows == NULL || w->nodes == NULL || w->ext == NULL ||
        (params->interim_delta && w->snaps == NULL) ||
        (params->source_rate != 0U && w->sources == NULL)) {
        (void)flow_worker_destroy(w);
        return NULL;
    }
    w->hz = params->tsc_hz;
    w->capacity = params->capacity;
    w->reclaim = params->reclaim;
    w->sink = params->sink;
    w->close = params->close;
    w->close_arg = params->close_arg;
    w->ids.instance_id = params->instance_id;
    w->ids.lcore_id = params->lcore_index;
    w->boot_tsc = params->boot_tsc;
    w->us_mult = (UINT64_C(1000000) << 32U) / params->tsc_hz;
    w->interim =
        params->interim_interval == 0U ? FLOW_INTERIM_INTERVAL_DEFAULT : params->interim_interval;
    w->syn_timeout = RTE_MIN(params->tcp_syn_timeout == 0U ? FLOW_TCP_SYN_TIMEOUT_DEFAULT
                                                           : params->tcp_syn_timeout,
                             params->tcp_timeout);
    w->close_timeout = RTE_MIN(params->tcp_close_timeout == 0U ? FLOW_TCP_CLOSE_TIMEOUT_DEFAULT
                                                               : params->tcp_close_timeout,
                               params->tcp_timeout);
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
    rte_free(w->snaps);
    rte_free(w->ext);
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

static uint16_t flow_timeout(const struct flow_worker *w, uint32_t id)
{
    const struct flow_node *node = &w->nodes[id];

    if (node->timeout_class == 0U) {
        if (node->tcp_state == TS_SYN_SENT || node->tcp_state == TS_SYN_RCVD) {
            return w->syn_timeout;
        }
        if (node->tcp_state == TS_CLOSED) {
            return w->close_timeout;
        }
    }
    return w->timeouts[node->timeout_class];
}

static uint64_t deadline(const struct flow_worker *w, uint32_t id)
{
    uint64_t second = w->flows[id].cl0.last_tsc / w->hz;
    uint16_t timeout = flow_timeout(w, id);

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

static uint64_t interim_due(const struct flow_worker *w, uint32_t id)
{
    uint64_t step = (uint64_t)w->flows[id].cl0.interim_seq + 1U;

    if (w->interim == FLOW_INTERIM_DISABLED) {
        return UINT64_MAX;
    }
    return w->flows[id].cl0.first_tsc / w->hz + step * w->interim;
}

static uint64_t wheel_due(const struct flow_worker *w, uint32_t id)
{
    return RTE_MIN(deadline(w, id), interim_due(w, id));
}

static uint32_t rel_us(const struct flow_worker *w, const struct dp_flow *flow, uint64_t tsc)
{
    uint64_t delta = tsc > flow->cl0.first_tsc ? tsc - flow->cl0.first_tsc : 0U;
    uint64_t seconds = delta / w->hz;
    uint64_t remainder = delta % w->hz;
    uint32_t whole_us = (uint32_t)seconds * UINT32_C(1000000);
    uint32_t fractional_us = (uint32_t)((remainder * w->us_mult) >> 32U);

    return whole_us + fractional_us;
}

static uint8_t record_tcp_state(const struct flow_node *node, uint8_t l4_proto)
{
    static const uint8_t map[] = {
        [TS_NONE] = FLOW_TCP_MIDSTREAM,     [TS_SYN_SENT] = FLOW_TCP_SYN_ONLY,
        [TS_SYN_RCVD] = FLOW_TCP_HALF_OPEN, [TS_EST] = FLOW_TCP_ESTABLISHED,
        [TS_MID] = FLOW_TCP_MIDSTREAM,      [TS_CLOSED] = FLOW_TCP_CLOSED,
    };

    return l4_proto == 6U && node->tcp_state < RTE_DIM(map) ? map[node->tcp_state] : FLOW_TCP_NONE;
}

static void client_key(const struct pkt_flow_key *canonical, uint8_t origin,
                       struct pkt_flow_key *out)
{
    *out = *canonical;
    if (origin == 0U) {
        return;
    }
    out->src_port = canonical->dst_port;
    out->dst_port = canonical->src_port;
    if (canonical->ip_version == 4U) {
        out->address.ipv4.src = canonical->address.ipv4.dst;
        out->address.ipv4.dst = canonical->address.ipv4.src;
    } else {
        memcpy(out->address.ipv6.src, canonical->address.ipv6.dst, 16U);
        memcpy(out->address.ipv6.dst, canonical->address.ipv6.src, 16U);
    }
}

bool flow_worker_origin_key(const struct flow_worker *w, const struct dp_flow *flow,
                            struct pkt_flow_key *key)
{
    void *canonical = NULL;
    if (w == NULL || flow == NULL || key == NULL ||
        rte_hash_get_key_with_position(w->table, (int32_t)flow->cl0.hash_position, &canonical) !=
            0) {
        return false;
    }
    client_key(canonical, w->nodes[flow - w->flows].origin, key);
    return true;
}

uint32_t flow_worker_index(const struct flow_worker *w, const struct dp_flow *flow)
{
    return (uint32_t)(flow - w->flows);
}

static void build_record(struct flow_worker *w, uint32_t id, const struct pkt_flow_key *key,
                         uint8_t reason, struct flow_session_record *r)
{
    const struct dp_flow *flow = &w->flows[id];
    const struct flow_node *node = &w->nodes[id];
    const struct flow_ext *ext = &w->ext[id];
    bool final = reason != FLOW_END_INTERIM;

    memset(r, 0, sizeof(*r));
    r->session_id = flow->cl0.session_id;
    r->start_tsc = flow->cl0.first_tsc;
    r->end_tsc = flow->cl0.last_tsc;
    r->duration_ms = pkt_tsc_to_ns(r->end_tsc - r->start_tsc, w->hz) / UINT64_C(1000000);
    for (uint32_t d = 0U; d < 2U; d++) {
        r->pkts[d] = dp_flow_counter48_load(flow->cl0.packets[d]);
        r->bytes[d] = dp_flow_counter48_load(flow->cl0.bytes[d]);
        r->payload[d] = ext->payload[d];
        if (w->snaps != NULL) {
            struct flow_snap *snap = &w->snaps[id];
            uint64_t pkts = r->pkts[d];
            uint64_t bytes = r->bytes[d];
            uint64_t payload = r->payload[d];

            r->pkts[d] -= snap->pkts[d];
            r->bytes[d] -= snap->bytes[d];
            r->payload[d] -= snap->payload[d];
            snap->pkts[d] = pkts;
            snap->bytes[d] = bytes;
            snap->payload[d] = payload;
        }
    }
    r->counter_delta = w->snaps != NULL;
    if ((node->tcp_bits & TB_RTT_CLIENT) != 0U) {
        r->rtt_client_us = ext->rtt_client_us;
        r->rtt_valid |= 1U;
    }
    if ((node->tcp_bits & TB_RTT_SERVER) != 0U) {
        r->rtt_server_us = ext->rtt_server_us;
        r->rtt_valid |= 2U;
    }
    if ((node->tcp_bits & (TB_PAY0 | (TB_PAY0 << 1U))) == (TB_PAY0 | (TB_PAY0 << 1U)) &&
        (node->tcp_bits & TB_FIRST_RESP_VALID) != 0U) {
        uint32_t response_us = (uint32_t)(ext->first_payload_us[1] - ext->first_payload_us[0]);

        r->first_resp_ms = response_us / 1000U;
        r->first_resp_valid = 1U;
    }
    client_key(key, node->origin, &r->key);
    r->retrans_pkts = ext->retrans;
    r->ooo_pkts = ext->ooo;
    r->zero_win_cnt = ext->zero_win;
    r->interim_seq = flow->cl0.interim_seq + (final ? 1U : 0U);
    if (final) {
        /* 关闭已经 acq_rel 提交，下游写入可见。 / Close was committed with acq_rel. */
        r->app_id = flow->cl2.app_id;
        r->txn_count = flow->cl2.txn_seq;
        r->alert_count = flow->cl3.alert_count;
    }
    r->ingress_port = node->port;
    r->tcp_flags = node->tcp_flags;
    r->end_reason = reason;
    r->tcp_state = record_tcp_state(node, key->l4_proto);
    r->is_final = final;
}

static bool sink_ready(const struct flow_worker *w)
{
    return w->sink.emit != NULL && (w->sink.ready == NULL || w->sink.ready(w->sink.arg));
}

static bool sink_emit(struct flow_worker *w, const struct flow_session_record *r)
{
    return w->sink.emit != NULL && w->sink.emit(w->sink.arg, r);
}

static void emit_interim(struct flow_worker *w, uint32_t id)
{
    struct flow_session_record record;
    void *key = NULL;

    w->flows[id].cl0.interim_seq++;
    if (!sink_ready(w) || rte_hash_get_key_with_position(
                              w->table, (int32_t)w->flows[id].cl0.hash_position, &key) != 0) {
        w->stats.interim_dropped++;
        return;
    }
    build_record(w, id, key, FLOW_END_INTERIM, &record);
    if (sink_emit(w, &record)) {
        w->stats.interim_records++;
    } else {
        w->stats.interim_dropped++;
    }
}

static enum flow_end_reason end_reason(const struct flow_worker *w, uint32_t id,
                                       enum close_reason reason)
{
    if (reason == CLOSE_EVICTED) {
        return FLOW_END_FLOW_FULL;
    }
    if (reason == CLOSE_FLUSHED) {
        return FLOW_END_SHUTDOWN;
    }
    if (w->nodes[id].tcp_state == TS_CLOSED) {
        return (w->nodes[id].tcp_bits & TB_RST) != 0U ? FLOW_END_RST : FLOW_END_FIN;
    }
    return FLOW_END_TIMEOUT;
}

/* 唯一释放出口：关闭提交成功后发出且仅发出一次最终话单。
 * Single release exit: emits exactly one final record after the close commits. */
static bool flow_release(struct flow_worker *w, uint32_t id, enum close_reason reason)
{
    struct dp_flow *flow = &w->flows[id];
    struct flow_session_record record;
    void *key = NULL;
    bool defer = w->reclaim != NULL && reason != CLOSE_FLUSHED;
    bool ready;
    enum flow_end_reason why;

    if (w->nodes[id].pinned ||
        rte_hash_get_key_with_position(w->table, (int32_t)flow->cl0.hash_position, &key) != 0) {
        return false;
    }
    ready = sink_ready(w);
    if (!ready && w->sink.emit != NULL && reason != CLOSE_FLUSHED) {
        w->stats.sink_deferred++;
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
    why = end_reason(w, id, reason);
    if (w->close != NULL) {
        const enum flow_end_reason transport =
            w->nodes[id].tcp_state == TS_CLOSED ? end_reason(w, id, CLOSE_EXPIRED) : why;
        w->close(w->close_arg, flow, transport);
    }
    build_record(w, id, key, why, &record);
    if (ready && sink_emit(w, &record)) {
        w->stats.final_records++;
    } else {
        w->stats.final_dropped++;
    }
    (void)rte_hash_del_key(w->table, key);
    wheel_remove(w, id);
    lru_remove(w, id);
    w->stats.active--;
    switch (reason) {
    case CLOSE_EXPIRED:
        if (why == FLOW_END_FIN) {
            w->stats.closed_fin++;
        } else if (why == FLOW_END_RST) {
            w->stats.closed_rst++;
        } else {
            w->stats.expired++;
        }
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
            bool released = false;

            if (deadline(w, id) <= w->cursor) {
                released = flow_release(w, id, CLOSE_EXPIRED);
            } else if (interim_due(w, id) <= w->cursor) {
                emit_interim(w, id);
            }
            if (!released) {
                wheel_remove(w, id);
                wheel_insert(w, id, wheel_due(w, id));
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
        uint32_t next = w->nodes[id].lru.next;
        uint8_t state = w->nodes[id].tcp_state;

        if (w->nodes[id].timeout_class == 0U && (state == TS_SYN_SENT || state == TS_SYN_RCVD) &&
            flow_release(w, id, CLOSE_EVICTED)) {
            w->stats.half_open_evicted++;
            return true;
        }
        id = next;
    }
    id = w->oldest;
    for (uint32_t i = 0U; i < EVICT_SCAN && id != FLOW_NONE; i++) {
        if (flow_release(w, id, CLOSE_EVICTED)) {
            return true;
        }
        id = w->nodes[id].lru.next;
    }
    return false;
}

static uint64_t next_session_id(struct flow_worker *w, uint64_t tsc)
{
    uint64_t elapsed = tsc > w->boot_tsc ? (tsc - w->boot_tsc) / w->hz : 0U;
    uint32_t second = (uint32_t)RTE_MIN(elapsed, (uint64_t)UINT32_MAX);
    uint64_t id = 0U;

    second = RTE_MAX(second, w->id_second);
    if (!dp_session_id_generator_next(&w->ids, second, &id) && second < UINT32_MAX) {
        /* 本秒序号耗尽时借用下一秒，保持单调唯一。 / Borrow the next second when exhausted. */
        second++;
        w->stats.session_id_borrowed++;
        (void)dp_session_id_generator_next(&w->ids, second, &id);
    }
    if (id == 0U) {
        (void)dp_session_id_generator_next(&w->ids, second, &id);
    }
    w->id_second = second;
    return id;
}

static struct dp_flow *flow_create(struct flow_worker *w, const struct pkt_meta *meta,
                                   const struct flow_packet *pkt, const struct pkt_flow_key *key,
                                   hash_sig_t hash, uint8_t dir, uint32_t *aging_budget)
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
    dp_flow_init(flow, (uint32_t)position, next_session_id(w, meta->timestamp_tsc));
    flow->cl0.state = DP_FLOW_STATE_ACTIVE;
    flow->cl0.first_tsc = meta->timestamp_tsc;
    flow->cl0.last_tsc = meta->timestamp_tsc;
    memset(&w->ext[id], 0, sizeof(w->ext[id]));
    if (w->snaps != NULL) {
        memset(&w->snaps[id], 0, sizeof(w->snaps[id]));
    }
    /* 首包为 SYN-ACK 时发送方是服务端。 / A first SYN-ACK comes from the server. */
    w->nodes[id].origin =
        pkt->tcp_valid != 0U && (pkt->tcp_flags & (TCP_SYN | TCP_ACK)) == (TCP_SYN | TCP_ACK)
            ? dir ^ 1U
            : dir;
    w->nodes[id].port = meta->port_id;
    w->nodes[id].tcp_bits = 0U;
    w->nodes[id].tcp_state = TS_NONE;
    w->nodes[id].tcp_flags = 0U;
    w->nodes[id].timeout_class = flow_timeout_class(key);
    lru_append(w, id);
    wheel_insert(w, id, wheel_due(w, id));
    w->stats.active++;
    w->stats.created++;
    if (source != NULL) {
        source->tokens--;
    }
    return flow;
}

static void tcp_handshake(struct flow_worker *w, uint32_t id, uint8_t d, uint8_t flags,
                          uint32_t now)
{
    struct flow_node *node = &w->nodes[id];
    struct flow_ext *ext = &w->ext[id];
    bool syn = (flags & TCP_SYN) != 0U;
    bool ack = (flags & TCP_ACK) != 0U;

    switch (node->tcp_state) {
    case TS_NONE:
        if (syn && !ack && d == PKT_DIR_C2S) {
            node->tcp_state = TS_SYN_SENT;
        } else if (syn && ack && d == PKT_DIR_S2C) {
            node->tcp_state = TS_SYN_RCVD;
        } else {
            node->tcp_state = TS_MID;
        }
        ext->handshake_us = now;
        break;
    case TS_SYN_SENT:
        if (syn && ack && d == PKT_DIR_S2C) {
            node->tcp_state = TS_SYN_RCVD;
            ext->rtt_server_us = now - ext->handshake_us;
            node->tcp_bits |= TB_RTT_SERVER;
            ext->handshake_us = now;
        }
        break;
    case TS_SYN_RCVD:
        if (!syn && ack && d == PKT_DIR_C2S) {
            node->tcp_state = TS_EST;
            node->tcp_bits |= TB_HANDSHAKE | TB_RTT_CLIENT;
            ext->rtt_client_us = now - ext->handshake_us;
        }
        break;
    default:
        break;
    }
}

static void tcp_sequence(struct flow_worker *w, uint32_t id, uint8_t d,
                         const struct flow_packet *pkt, uint32_t payload, uint32_t now)
{
    struct flow_node *node = &w->nodes[id];
    struct flow_ext *ext = &w->ext[id];
    uint32_t span =
        payload + ((pkt->tcp_flags & TCP_SYN) != 0U) + ((pkt->tcp_flags & TCP_FIN) != 0U);
    uint32_t end = pkt->seq + span;
    uint16_t seen = (uint16_t)(TB_SEQ0 << d);

    if (span == 0U) {
        return;
    }
    if ((node->tcp_bits & seen) == 0U || SEQ_LT(ext->next_seq[d], end)) {
        node->tcp_bits |= seen;
        ext->next_seq[d] = end;
        ext->last_advance_us[d] = now;
        return;
    }
    /* 落后段：距前沿推进不足一个 RTT 视为乱序，否则为重传。
     * A segment behind the edge is out-of-order within one RTT, otherwise a retransmission. */
    uint32_t rtt =
        (node->tcp_bits & (TB_RTT_CLIENT | TB_RTT_SERVER)) == (TB_RTT_CLIENT | TB_RTT_SERVER)
            ? ext->rtt_client_us + ext->rtt_server_us
            : OOO_DEFAULT_US;
    if (now - ext->last_advance_us[d] < RTE_MAX(rtt, 1U)) {
        ext->ooo += ext->ooo != UINT32_MAX;
    } else {
        ext->retrans += ext->retrans != UINT32_MAX;
    }
}

static void tcp_track(struct flow_worker *w, struct dp_flow *flow, uint8_t d,
                      const struct flow_packet *pkt, uint32_t payload)
{
    uint32_t id = (uint32_t)(flow - w->flows);
    struct flow_node *node = &w->nodes[id];
    struct flow_ext *ext = &w->ext[id];
    uint32_t now = rel_us(w, flow, flow->cl0.last_tsc);
    uint8_t flags = pkt->tcp_flags;
    uint8_t before = node->tcp_state;
    uint16_t zero = (uint16_t)(TB_ZW0 << d);

    node->tcp_flags |= flags;
    if (node->tcp_state != TS_CLOSED) {
        if ((flags & TCP_RST) != 0U) {
            node->tcp_state = TS_CLOSED;
            node->tcp_bits |= TB_RST;
        } else {
            tcp_handshake(w, id, d, flags, now);
            if ((flags & TCP_FIN) != 0U) {
                node->tcp_bits |= (uint16_t)(TB_FIN0 << d);
            }
            if ((node->tcp_bits & (TB_FIN0 | (TB_FIN0 << 1U))) == (TB_FIN0 | (TB_FIN0 << 1U))) {
                node->tcp_state = TS_CLOSED;
            }
        }
    }
    if ((flags & (TCP_SYN | TCP_RST | TCP_FIN)) == 0U && pkt->window == 0U) {
        if ((node->tcp_bits & zero) == 0U) {
            node->tcp_bits |= zero;
            ext->zero_win += ext->zero_win != UINT32_MAX;
        }
    } else {
        node->tcp_bits &= (uint16_t)~zero;
    }
    if ((flags & TCP_RST) == 0U) {
        tcp_sequence(w, id, d, pkt, payload, now);
    }
    if (before != node->tcp_state) {
        wheel_remove(w, id);
        wheel_insert(w, id, wheel_due(w, id));
    }
}

static void flow_touch(struct flow_worker *w, struct dp_flow *flow, struct pkt_meta *meta,
                       const struct flow_packet *pkt, uint8_t dir)
{
    uint32_t id = (uint32_t)(flow - w->flows);
    uint8_t direction = dir ^ w->nodes[id].origin;
    uint16_t paid = (uint16_t)(TB_PAY0 << direction);
    uint32_t payload = meta->payload_length;
    bool pkts_ok = dp_flow_counter48_add(flow->cl0.packets[direction], 1U);
    bool bytes_ok = dp_flow_counter48_add(flow->cl0.bytes[direction], pkt->wire_len);

    if (!pkts_ok || !bytes_ok) {
        w->stats.counter_saturated++;
    }
    flow->cl0.last_tsc = RTE_MAX(flow->cl0.last_tsc, meta->timestamp_tsc);
    if (payload != 0U) {
        w->ext[id].payload[direction] += payload;
        if ((w->nodes[id].tcp_bits & paid) == 0U) {
            if (direction == 1U && (w->nodes[id].tcp_bits & TB_PAY0) != 0U) {
                w->nodes[id].tcp_bits |= TB_FIRST_RESP_VALID;
            }
            w->nodes[id].tcp_bits |= paid;
            w->ext[id].first_payload_us[direction] = rel_us(w, flow, flow->cl0.last_tsc);
        }
    }
    if (pkt->tcp_valid != 0U && w->nodes[id].timeout_class == 0U) {
        tcp_track(w, flow, direction, pkt, payload);
    }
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
    struct flow_packet packets[DP_MAX_BURST] = {0};

    if (lengths == NULL || count > DP_MAX_BURST) {
        return;
    }
    for (uint16_t i = 0U; i < count; i++) {
        packets[i].wire_len = lengths[i];
    }
    flow_worker_process_ex(w, metas, packets, count);
}

static void process_packets(struct flow_worker *w, struct pkt_meta *const *metas,
                            const struct flow_packet *packets, uint16_t count, uint64_t *created,
                            uint8_t *tcp_states)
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

    if (w == NULL || metas == NULL || packets == NULL || count > DP_MAX_BURST) {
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
        if (flow != NULL && packets[pos].tcp_valid != 0U &&
            (packets[pos].tcp_flags & (TCP_SYN | TCP_ACK)) == TCP_SYN) {
            uint32_t id = (uint32_t)(flow - w->flows);
            struct flow_node *node = &w->nodes[id];

            if (node->timeout_class == 0U && node->tcp_state == TS_CLOSED) {
                if (!flow_expire_hit(w, flow, i, n, matches, &hits)) {
                    w->stats.not_created_expired_busy++;
                    continue;
                }
                flow = NULL;
            }
        }
        if (flow == NULL) {
            flow = flow_create(w, metas[pos], &packets[pos], &keys[i], hashes[i], dirs[i],
                               &aging_budget);
            if (flow != NULL && created != NULL) {
                *created |= UINT64_C(1) << pos;
            }
        }
        if (flow != NULL) {
            flow_touch(w, flow, metas[pos], &packets[pos], dirs[i]);
            if (tcp_states != NULL && packets[pos].tcp_valid != 0U) {
                const struct flow_node *node = &w->nodes[flow - w->flows];
                if ((node->tcp_bits & TB_HANDSHAKE) != 0U) {
                    tcp_states[pos] = FLOW_RULE_TCP_ESTABLISHED;
                } else if (node->tcp_state == TS_SYN_SENT || node->tcp_state == TS_SYN_RCVD) {
                    tcp_states[pos] = FLOW_RULE_TCP_PENDING;
                }
            }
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

void flow_worker_process_ex(struct flow_worker *w, struct pkt_meta *const *metas,
                            const struct flow_packet *packets, uint16_t count)
{
    process_packets(w, metas, packets, count, NULL, NULL);
}

static int flow_stage_init(struct dp_stage_ctx *ctx)
{
    return ctx != NULL && ctx->user_data != NULL ? 0 : -1;
}

uint16_t flow_stage_process_state(struct dp_stage_ctx *ctx, struct rte_mbuf **packets,
                                  uint16_t count, uint8_t *next, uint64_t *created,
                                  uint8_t *tcp_states)
{
    struct pkt_meta *metas[DP_MAX_BURST];
    struct flow_packet infos[DP_MAX_BURST] = {0};

    if (flow_stage_init(ctx) != 0 || packets == NULL || next == NULL || count > DP_MAX_BURST) {
        return 0U;
    }
    for (uint16_t i = 0U; i < count; i++) {
        if (packets[i] == NULL || packets[i]->priv_size < PKT_META_PRIV_SIZE) {
            metas[i] = NULL;
            next[i] = DP_NEXT_DROP;
        } else {
            metas[i] = pkt_meta_from_mbuf(packets[i]);
            (void)flow_packet_from_mbuf(packets[i], metas[i], &infos[i]);
            next[i] = DP_NEXT_CONTINUE;
        }
    }
    if (created != NULL) {
        *created = 0U;
    }
    if (tcp_states != NULL) {
        memset(tcp_states, FLOW_RULE_TCP_UNKNOWN, count);
    }
    process_packets(ctx->user_data, metas, infos, count, created, tcp_states);
    return count;
}

static uint16_t flow_stage_process(struct dp_stage_ctx *ctx, struct rte_mbuf **packets,
                                   uint16_t count, uint8_t *next)
{
    return flow_stage_process_state(ctx, packets, count, next, NULL, NULL);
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
