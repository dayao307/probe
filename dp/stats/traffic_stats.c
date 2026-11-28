#include "traffic_stats_internal.h"

#include <string.h>

#include <rte_malloc.h>

#include "dp_port.h"
#include "flow_table.h"
#include "pkt_meta.h"

#define TRAFFIC_MAX_SEGS 64U
#define TRAFFIC_MAX_VLANS 8U

bool traffic_stats_init(struct traffic_stats_worker *w, uint64_t origin_tsc, uint64_t hz,
                        uint64_t origin_unix_s)
{
    if (w == NULL || hz == 0U || hz > UINT64_MAX / 60U || origin_unix_s % 60U != 0U) {
        return false;
    }
    memset(w, 0, sizeof(*w));
    w->origin_tsc = origin_tsc;
    w->minute_cycles = hz * 60U;
    w->origin_unix_s = origin_unix_s;
    atomic_init(&w->watermark, 0U);
    for (size_t i = 0; i < TRAFFIC_STATS_SLOTS; ++i) {
        atomic_init(&w->slots[i].tag, 0U);
    }
    dp_stats_init(&w->health);
    return true;
}

struct traffic_stats_worker *traffic_stats_create(int socket, uint64_t origin_tsc, uint64_t hz,
                                                  uint64_t origin_unix_s)
{
    struct traffic_stats_worker *w =
        rte_zmalloc_socket("traffic_stats", sizeof(*w), RTE_CACHE_LINE_SIZE, socket);

    if (w != NULL && !traffic_stats_init(w, origin_tsc, hz, origin_unix_s)) {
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

void traffic_stats_tick(struct traffic_stats_worker *w, uint64_t now)
{
    if (w == NULL || now < w->origin_tsc) {
        return;
    }
    uint64_t index = (now - w->origin_tsc) / w->minute_cycles;
    if (index <= w->closed_before) {
        return;
    }
    for (size_t i = 0; i < TRAFFIC_STATS_SLOTS; ++i) {
        struct traffic_slot *slot = &w->slots[i];

        if (slot->open && slot->index < index) {
            if (w->active == slot) {
                w->active = NULL;
            }
            slot->open = false;
            atomic_store_explicit(&slot->tag, slot->index + 1U, memory_order_release);
        }
    }
    w->closed_before = index;
    atomic_store_explicit(&w->watermark, index, memory_order_release);
}

static struct traffic_minute *window(struct traffic_stats_worker *w, uint64_t now)
{
    if (w == NULL) {
        return NULL;
    }
    if (now < w->origin_tsc) {
        dp_stats_add(&w->health, DP_STAT_DROPS, 1U);
        return NULL;
    }
    uint64_t index = (now - w->origin_tsc) / w->minute_cycles;
    if (index < w->closed_before) {
        dp_stats_add(&w->health, DP_STAT_DROPS, 1U);
        return NULL;
    }
    if (w->active == NULL || w->active->index != index) {
        struct traffic_slot *slot = &w->slots[index % TRAFFIC_STATS_SLOTS];

        if ((slot->open && slot->index != index) ||
            (!slot->open && atomic_load_explicit(&slot->tag, memory_order_acquire) != 0U)) {
            dp_stats_add(&w->health, DP_STAT_DROPS, 1U);
            dp_stats_add(&w->health, DP_STAT_RING_FULL, 1U);
            return NULL;
        }
        slot->index = index;
        slot->open = true;
        w->active = slot;
    }
    return &w->active->minute;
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
    m->lengths[bin] = traffic_add(m->lengths[bin], 1U);
    if ((meta->key.ip_version == 4U || meta->key.ip_version == 6U) && meta->key.l4_proto == 6U) {
        uint32_t off =
            meta->offsets.inner_l3 != 0U ? meta->offsets.inner_l4 : meta->offsets.outer_l4;
        uint8_t flags;

        if (off != 0U && off <= mbuf->pkt_len && mbuf->pkt_len - off >= 20U &&
            read_bytes(mbuf, off + 13U, &flags, 1U)) {
            m->tcp_flags[flags] = traffic_add(m->tcp_flags[flags], 1U);
        } else {
            m->missing_tcp_flags = traffic_add(m->missing_tcp_flags, 1U);
        }
    }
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
