#include "traffic_stats_internal.h"

#include <string.h>

#include <rte_malloc.h>

#include "dp_port.h"
#include "flow_table.h"
#include "pkt_meta.h"

#define TRAFFIC_MAX_SEGS 64U
#define TRAFFIC_MAX_VLANS 8U

static void ring_init(struct traffic_ring *ring, uint64_t origin_tsc, uint64_t cycles)
{
    ring->active = -1;
    ring->closed_before = 0U;
    ring->origin_tsc = origin_tsc;
    ring->cycles = cycles;
    atomic_init(&ring->watermark, 0U);
    for (size_t i = 0; i < TRAFFIC_STATS_SLOTS; ++i) {
        atomic_init(&ring->slots[i].tag, 0U);
        ring->slots[i].open = false;
        ring->slots[i].index = 0U;
    }
}

bool traffic_stats_init(struct traffic_stats_worker *w, uint64_t origin_tsc, uint64_t hz,
                        uint64_t origin_unix_s, uint32_t sketch_s)
{
    if (w == NULL || hz == 0U || hz > UINT64_MAX / 60U || origin_unix_s % 60U != 0U ||
        sketch_s == 0U || 60U % sketch_s != 0U) {
        return false;
    }
    memset(w, 0, sizeof(*w));
    ring_init(&w->minute_ring, origin_tsc, hz * 60U);
    ring_init(&w->sketch_ring, origin_tsc, hz * sketch_s);
    w->origin_unix_s = origin_unix_s;
    w->sketch_s = sketch_s;
    dp_stats_init(&w->health);
    dp_stats_init(&w->sketch_health);
    return true;
}

struct traffic_stats_worker *traffic_stats_create(int socket, uint64_t origin_tsc, uint64_t hz,
                                                  uint64_t origin_unix_s, uint32_t sketch_s)
{
    struct traffic_stats_worker *w =
        rte_zmalloc_socket("traffic_stats", sizeof(*w), RTE_CACHE_LINE_SIZE, socket);

    if (w != NULL && !traffic_stats_init(w, origin_tsc, hz, origin_unix_s, sketch_s)) {
        rte_free(w);
        return NULL;
    }
    return w;
}

void traffic_stats_destroy(struct traffic_stats_worker *w) { rte_free(w); }

const struct dp_stats *traffic_stats_health(const struct traffic_stats_worker *w)
{
    return w == NULL ? NULL : &w->health;
}

const struct dp_stats *traffic_stats_sketch_health(const struct traffic_stats_worker *w)
{
    return w == NULL ? NULL : &w->sketch_health;
}

void traffic_ring_tick(struct traffic_ring *ring, uint64_t now)
{
    if (now < ring->origin_tsc) {
        return;
    }
    uint64_t index = (now - ring->origin_tsc) / ring->cycles;
    if (index <= ring->closed_before) {
        return;
    }
    for (int32_t i = 0; i < (int32_t)TRAFFIC_STATS_SLOTS; ++i) {
        struct traffic_slot *slot = &ring->slots[i];

        if (slot->open && slot->index < index) {
            if (ring->active == i) {
                ring->active = -1;
            }
            slot->open = false;
            atomic_store_explicit(&slot->tag, slot->index + 1U, memory_order_release);
        }
    }
    ring->closed_before = index;
    atomic_store_explicit(&ring->watermark, index, memory_order_release);
}

void traffic_stats_tick(struct traffic_stats_worker *w, uint64_t now)
{
    if (w != NULL) {
        traffic_ring_tick(&w->minute_ring, now);
        traffic_ring_tick(&w->sketch_ring, now);
    }
}

int traffic_ring_window(struct traffic_ring *ring, uint64_t now, struct dp_stats *health)
{
    if (now < ring->origin_tsc) {
        dp_stats_add(health, DP_STAT_DROPS, 1U);
        return -1;
    }
    uint64_t index = (now - ring->origin_tsc) / ring->cycles;
    if (index < ring->closed_before) {
        dp_stats_add(health, DP_STAT_DROPS, 1U);
        return -1;
    }
    if (ring->active < 0 || ring->slots[ring->active].index != index) {
        int32_t at = (int32_t)(index % TRAFFIC_STATS_SLOTS);
        struct traffic_slot *slot = &ring->slots[at];

        if ((slot->open && slot->index != index) ||
            (!slot->open && atomic_load_explicit(&slot->tag, memory_order_acquire) != 0U)) {
            dp_stats_add(health, DP_STAT_DROPS, 1U);
            dp_stats_add(health, DP_STAT_RING_FULL, 1U);
            return -1;
        }
        slot->index = index;
        slot->open = true;
        ring->active = at;
    }
    return ring->active;
}

static struct traffic_minute *window(struct traffic_stats_worker *w, uint64_t now)
{
    if (w == NULL) {
        return NULL;
    }
    int at = traffic_ring_window(&w->minute_ring, now, &w->health);
    return at < 0 ? NULL : &w->minutes[at];
}

static struct traffic_sketch *sketch_window(struct traffic_stats_worker *w, uint64_t now)
{
    int at = traffic_ring_window(&w->sketch_ring, now, &w->sketch_health);
    return at < 0 ? NULL : &w->sketches[at];
}

static bool read_bytes(const struct rte_mbuf *mbuf, uint32_t offset, uint8_t *dst, uint32_t len)
{
    if (offset > mbuf->pkt_len || len > mbuf->pkt_len - offset) {
        return false;
    }
    uint16_t segments = RTE_MIN(mbuf->nb_segs, TRAFFIC_MAX_SEGS);
    for (uint16_t i = 0; i < segments && len != 0U; ++i) {
        if (mbuf->buf_addr == NULL || mbuf->data_off > mbuf->buf_len ||
            mbuf->data_len > mbuf->buf_len - mbuf->data_off) {
            return false;
        }
        if (offset < mbuf->data_len) {
            uint32_t take = RTE_MIN((uint32_t)mbuf->data_len - offset, len);

            memcpy(dst, rte_pktmbuf_mtod_offset(mbuf, const uint8_t *, offset), take);
            dst += take;
            len -= take;
            offset = 0U;
        } else {
            offset -= mbuf->data_len;
        }
        if (len == 0U || mbuf->next == NULL) {
            break;
        }
        mbuf = mbuf->next;
    }
    return len == 0U;
}

static uint32_t ether_type(const struct rte_mbuf *mbuf, uint16_t l2)
{
    uint32_t offset = (uint32_t)l2 + 12U;

    for (size_t i = 0; i <= TRAFFIC_MAX_VLANS; ++i, offset += 4U) {
        uint8_t data[2];
        if (!read_bytes(mbuf, offset, data, sizeof(data))) {
            break;
        }
        uint32_t type = ((uint32_t)data[0] << 8U) | data[1];
        if (type != 0x8100U && type != 0x88a8U && type != 0x9100U) {
            return type;
        }
    }
    return TRAFFIC_STATS_UNKNOWN_L2;
}

static size_t length_bin(uint32_t len)
{
    return (len > 64U) + (len > 127U) + (len > 255U) + (len > 511U) + (len > 1023U) + (len > 1518U);
}

static void distribute(struct traffic_minute *m, uint16_t port, uint32_t l2, uint8_t ip_version,
                       uint8_t proto, uint32_t app, struct traffic_volume value)
{
    size_t l3 = ip_version == 4U ? 1U : (ip_version == 6U ? 2U : 0U);

    traffic_add_volume(&m->total, value);
    traffic_add_volume(port < TRAFFIC_STATS_PORTS ? &m->ports[port] : &m->other_port, value);
    traffic_key_add(&m->l2, l2, value);
    traffic_add_volume(&m->l3[l3], value);
    traffic_add_volume(&m->l4[l3 == 0U ? 0U : proto], value);
    traffic_key_add(&m->app, app, value);
}

static bool has_ports(uint8_t proto) { return proto == 6U || proto == 17U || proto == 132U; }

static const void *address(const struct pkt_flow_key *key, bool dst)
{
    if (key->ip_version == 4U) {
        return dst ? (const void *)&key->address.ipv4.dst : (const void *)&key->address.ipv4.src;
    }
    return dst ? (const void *)key->address.ipv6.dst : (const void *)key->address.ipv6.src;
}

/* TopN 与摘要更新；flags 为 -1 表示非 TCP 或缺失。 / TopN and sketch update; -1 = no flags. */
static void summarize(struct traffic_stats_worker *w, struct traffic_minute *m,
                      const struct pkt_meta *meta, uint32_t bytes, int flags)
{
    const struct pkt_flow_key *key = &meta->key;
    struct traffic_topn_key src, dst, port;
    uint16_t l4 = meta->offsets.inner_l3 != 0U ? meta->offsets.inner_l4 : meta->offsets.outer_l4;
    bool ports = has_ports(key->l4_proto) && l4 != 0U;

    if (key->ip_version != 4U && key->ip_version != 6U) {
        return;
    }
    traffic_key_ip(&src, key->ip_version, address(key, false));
    traffic_key_ip(&dst, key->ip_version, address(key, true));
    traffic_topn_add(&m->topn[TRAFFIC_TOPN_SRC_IP], &src, bytes, 1U);
    traffic_topn_add(&m->topn[TRAFFIC_TOPN_DST_IP], &dst, bytes, 1U);
    if (ports) {
        traffic_key_port(&port, key->l4_proto, key->src_port);
        traffic_topn_add(&m->topn[TRAFFIC_TOPN_SRC_PORT], &port, bytes, 1U);
        traffic_key_port(&port, key->l4_proto, key->dst_port);
        traffic_topn_add(&m->topn[TRAFFIC_TOPN_DST_PORT], &port, bytes, 1U);
    }
    struct traffic_sketch *s = sketch_window(w, meta->timestamp_tsc);
    if (s != NULL) {
        traffic_sketch_packet(s, &src, &dst, ports ? &port : NULL, bytes,
                              flags < 0 ? 0U : (uint8_t)flags);
    }
}

static void packet(struct traffic_stats_worker *w, const struct rte_mbuf *mbuf)
{
    if (mbuf == NULL || mbuf->priv_size < PKT_META_PRIV_SIZE) {
        dp_stats_add(&w->health, DP_STAT_DROPS, 1U);
        return;
    }
    const struct pkt_meta *meta = pkt_meta_from_mbuf_const(mbuf);
    struct traffic_minute *m = window(w, meta->timestamp_tsc);
    if (m == NULL) {
        return;
    }
    distribute(m, meta->port_id, ether_type(mbuf, meta->offsets.outer_l2), meta->key.ip_version,
               meta->key.l4_proto, meta->app_proto_id,
               (struct traffic_volume){.packets = 1U, .bytes = mbuf->pkt_len});
    size_t bin = length_bin(mbuf->pkt_len);
    int tcp = -1;
    m->lengths[bin] = traffic_add(m->lengths[bin], 1U);
    if ((meta->key.ip_version == 4U || meta->key.ip_version == 6U) && meta->key.l4_proto == 6U) {
        uint32_t off =
            meta->offsets.inner_l3 != 0U ? meta->offsets.inner_l4 : meta->offsets.outer_l4;
        uint8_t flags;

        if (off != 0U && off <= mbuf->pkt_len && mbuf->pkt_len - off >= 20U &&
            read_bytes(mbuf, off + 13U, &flags, 1U)) {
            m->tcp_flags[flags] = traffic_add(m->tcp_flags[flags], 1U);
            tcp = flags;
        } else {
            m->missing_tcp_flags = traffic_add(m->missing_tcp_flags, 1U);
        }
    }
    summarize(w, m, meta, mbuf->pkt_len, tcp);
}

static int stage_init(struct dp_stage_ctx *ctx)
{
    return ctx != NULL && ctx->user_data != NULL ? 0 : -1;
}

static uint16_t stage_process(struct dp_stage_ctx *ctx, struct rte_mbuf **packets, uint16_t count,
                              uint8_t *next)
{
    if (ctx == NULL || ctx->user_data == NULL || packets == NULL || next == NULL ||
        count > DP_MAX_BURST) {
        return 0U;
    }
    for (uint16_t i = 0; i < count; ++i) {
        packet(ctx->user_data, packets[i]);
        next[i] = DP_NEXT_CONTINUE;
    }
    return count;
}

static void stage_timer(struct dp_stage_ctx *ctx, uint64_t now)
{
    if (ctx != NULL) {
        traffic_stats_tick(ctx->user_data, now);
    }
}

const struct dp_stage traffic_stats_stage = {.name = "traffic-stats",
                                             .init = stage_init,
                                             .process = stage_process,
                                             .timer = stage_timer,
                                             .flags = DP_STAGE_F_MULTI_INSTANCE};

static void latency(struct traffic_latency *metric, uint64_t us)
{
    metric->count = traffic_add(metric->count, 1U);
    metric->sum_us = traffic_add(metric->sum_us, us);
    metric->max_us = RTE_MAX(metric->max_us, us);
}

static void session_summary(struct traffic_stats_worker *w, struct traffic_minute *m, uint64_t now,
                            const struct flow_session_record *r)
{
    const struct pkt_flow_key *key = &r->key;
    struct traffic_topn_key k;
    uint8_t n = key->ip_version == 4U ? 4U : 16U;

    if (key->ip_version != 4U && key->ip_version != 6U) {
        return;
    }
    k.data[0] = key->ip_version;
    k.data[1] = key->l4_proto;
    memcpy(&k.data[2], &key->src_port, 2U);
    memcpy(&k.data[4], &key->dst_port, 2U);
    memcpy(&k.data[6], address(key, false), n);
    memcpy(&k.data[6U + n], address(key, true), n);
    k.len = (uint8_t)(6U + 2U * n);
    k.truncated = 0U;
    k.hash = traffic_hash(k.data, k.len);
    traffic_topn_add(&m->topn[TRAFFIC_TOPN_SESSION], &k, traffic_add(r->bytes[0], r->bytes[1]),
                     traffic_add(r->pkts[0], r->pkts[1]));
    if (key->l4_proto == 6U &&
        (r->tcp_state == FLOW_TCP_SYN_ONLY || r->tcp_state == FLOW_TCP_HALF_OPEN)) {
        struct traffic_sketch *s = sketch_window(w, now);
        if (s != NULL) {
            traffic_key_ip(&k, key->ip_version, address(key, false));
            traffic_sketch_failure(s, &k);
        }
    }
}

bool traffic_stats_domain(struct traffic_stats_worker *w, uint64_t now, const char *name,
                          size_t len)
{
    struct traffic_topn_key k = {0};
    uint8_t lower[255];

    if (name == NULL || len == 0U || len > 255U || memchr(name, 0, len) != NULL) {
        return false;
    }
    if (name[len - 1U] == '.' && --len == 0U) {
        return false;
    }
    for (size_t i = 0; i < len; ++i) {
        uint8_t c = (uint8_t)name[i];
        lower[i] = c >= 'A' && c <= 'Z' ? (uint8_t)(c + 32U) : c;
    }
    struct traffic_minute *m = window(w, now);
    if (m == NULL) {
        return false;
    }
    k.len = (uint8_t)RTE_MIN(len, (size_t)TRAFFIC_TOPN_KEY_MAX);
    k.truncated = len > TRAFFIC_TOPN_KEY_MAX;
    memcpy(k.data, lower, k.len);
    k.hash = traffic_hash(lower, len);
    traffic_topn_add(&m->topn[TRAFFIC_TOPN_DOMAIN], &k, 1U, 0U);
    return true;
}

void traffic_stats_session(struct traffic_stats_worker *w, uint64_t now, uint32_t l2,
                           const struct flow_session_record *r)
{
    if (r == NULL || r->is_final == 0U) {
        return;
    }
    struct traffic_minute *m = window(w, now);
    if (m == NULL) {
        return;
    }
    distribute(m, r->ingress_port, RTE_MIN(l2, TRAFFIC_STATS_UNKNOWN_L2), r->key.ip_version,
               r->key.l4_proto, r->app_id, (struct traffic_volume){.sessions = 1U});
    session_summary(w, m, now, r);
    if (r->key.l4_proto != 6U) {
        return;
    }
    if (r->tcp_state == FLOW_TCP_SYN_ONLY || r->tcp_state == FLOW_TCP_HALF_OPEN ||
        r->tcp_state == FLOW_TCP_ESTABLISHED || (r->rtt_valid & 3U) != 0U ||
        (r->tcp_state == FLOW_TCP_CLOSED && (r->tcp_flags & 2U) != 0U)) {
        m->tcp_attempts = traffic_add(m->tcp_attempts, 1U);
        if (r->tcp_state == FLOW_TCP_ESTABLISHED || (r->rtt_valid & 1U) != 0U) {
            m->tcp_success = traffic_add(m->tcp_success, 1U);
        }
    }
    if (r->counter_delta == 0U) {
        uint64_t packets = traffic_add(r->pkts[0], r->pkts[1]);
        m->tcp_packets = traffic_add(m->tcp_packets, packets);
        m->tcp_retransmits = traffic_add(m->tcp_retransmits, RTE_MIN(r->retrans_pkts, packets));
    } else {
        m->tcp_delta_records = traffic_add(m->tcp_delta_records, 1U);
    }
    m->tcp_zero_windows = traffic_add(m->tcp_zero_windows, r->zero_win_cnt);
    if ((r->rtt_valid & 1U) != 0U) {
        latency(&m->tcp_rtt[0], r->rtt_client_us);
    }
    if ((r->rtt_valid & 2U) != 0U) {
        latency(&m->tcp_rtt[1], r->rtt_server_us);
    }
}

bool traffic_stats_http(struct traffic_stats_worker *w, uint64_t now, uint16_t status, uint64_t us)
{
    if (status < 100U || status >= 600U) {
        return false;
    }
    struct traffic_minute *m = window(w, now);
    if (m == NULL) {
        return false;
    }
    latency(&m->http, us);
    m->http_status[status - 100U] = traffic_add(m->http_status[status - 100U], 1U);
    return true;
}

bool traffic_stats_dns(struct traffic_stats_worker *w, uint64_t now, uint16_t rcode, uint64_t us)
{
    if (rcode > 4095U) {
        return false;
    }
    struct traffic_minute *m = window(w, now);
    if (m == NULL) {
        return false;
    }
    latency(&m->dns, us);
    m->dns_failures = traffic_add(m->dns_failures, rcode != 0U);
    return true;
}

void traffic_stats_port_sample(struct traffic_port_sample *out, uint64_t unix_s,
                               const struct dp_port_counters *nic, uint64_t queue_drops,
                               uint64_t processing_drops)
{
    if (out != NULL && nic != NULL) {
        *out = (struct traffic_port_sample){.unix_s = unix_s,
                                            .packets = nic->ipackets,
                                            .bytes = nic->ibytes,
                                            .errors = nic->ierrors,
                                            .hardware_drops = nic->imissed,
                                            .no_buffer = nic->rx_nombuf,
                                            .queue_drops = queue_drops,
                                            .processing_drops = processing_drops};
    }
}

bool traffic_stats_port_delta(const struct traffic_port_sample *a,
                              const struct traffic_port_sample *b, struct traffic_port_second *out)
{
    if (a == NULL || b == NULL || out == NULL || b->unix_s <= a->unix_s ||
        b->packets < a->packets || b->bytes < a->bytes || b->errors < a->errors ||
        b->hardware_drops < a->hardware_drops || b->no_buffer < a->no_buffer ||
        b->queue_drops < a->queue_drops || b->processing_drops < a->processing_drops) {
        return false;
    }
    uint64_t seconds = b->unix_s - a->unix_s;
    uint64_t bytes = b->bytes - a->bytes;
    __uint128_t bps = (__uint128_t)bytes * 8U / seconds;
    *out =
        (struct traffic_port_second){.packets = b->packets - a->packets,
                                     .bytes = bytes,
                                     .errors = b->errors - a->errors,
                                     .hardware_drops = b->hardware_drops - a->hardware_drops,
                                     .no_buffer = b->no_buffer - a->no_buffer,
                                     .queue_drops = b->queue_drops - a->queue_drops,
                                     .processing_drops = b->processing_drops - a->processing_drops,
                                     .pps = (b->packets - a->packets) / seconds,
                                     .bps = bps > UINT64_MAX ? UINT64_MAX : (uint64_t)bps};
    return true;
}
