/* author : devin_ai */
#include "basic_internal.h"

#include <string.h>

#include <rte_jhash.h>
#include <rte_malloc.h>

#define BASIC_WAYS 4U
#define BASIC_PENDING 4U
#define BASIC_MAX_BUCKETS 4096U

struct basic_key {
    uint64_t session_id, scope, scope_high;
    uint16_t client_port, server_port, port;
    uint8_t client[16], server[16], mac[6], proto, l4, addr_len, reserved[1];
};

struct basic_pending {
    uint64_t tsc, id;
    uint32_t context;
    bool used, finished, discovered, inform;
    uint8_t dhcp_client[4];
    struct basic_text text[2];
};

struct basic_session {
    struct basic_key key;
    uint64_t touched;
    uint32_t seq;
    bool used;
    struct basic_pending pending[BASIC_PENDING];
};

struct basic_mapping {
    uint64_t scope, scope_high, touched;
    uint32_t seq;
    uint16_t port;
    uint8_t ip[4], mac[6];
    bool used;
};

struct basic_bucket {
    struct basic_session sessions[BASIC_WAYS];
    struct basic_mapping arp[BASIC_WAYS];
};

struct basic_worker {
    struct basic_config config;
    struct basic_stats stats;
    uint32_t sweep;
    uint8_t scratch[BASIC_MAX_PACKET];
    struct basic_bucket buckets[];
} __rte_cache_aligned;

void basic_text_append(struct basic_text *text, uint16_t max, const uint8_t *bytes, uint32_t len)
{
    const uint32_t copy = RTE_MIN(len, (uint32_t)(max - text->len));
    for (uint32_t i = 0U; i < copy; ++i) {
        text->bytes[text->len + i] = bytes[i] >= 32U && bytes[i] <= 126U ? bytes[i] : '.';
    }
    text->len += (uint16_t)copy;
    text->truncated |= copy != len;
}

bool basic_config_default(struct basic_config *c, uint64_t hz)
{
    if (c == NULL || hz == 0U || hz > UINT64_MAX / UINT64_C(1000)) {
        return false;
    }
    *c = (struct basic_config){.tsc_hz = hz,
                               .timeout_ticks = hz * 30U,
                               .buckets = 128U,
                               .field_max = {BASIC_TEXT, BASIC_TEXT, BASIC_TEXT, 32U},
                               .oid_max = BASIC_OIDS};
    return true;
}

struct basic_worker *basic_worker_create(const struct basic_config *c)
{
    if (c == NULL || c->tsc_hz == 0U || c->tsc_hz > UINT64_MAX / UINT64_C(1000) ||
        c->timeout_ticks == 0U || c->buckets == 0U || c->buckets > BASIC_MAX_BUCKETS ||
        (c->buckets & (c->buckets - 1U)) != 0U || c->oid_max > BASIC_OIDS) {
        return NULL;
    }
    for (unsigned i = 0U; i < BASIC_FIELDS; ++i) {
        if (c->field_max[i] > BASIC_TEXT) {
            return NULL;
        }
    }
    struct basic_worker *w = rte_zmalloc(
        "basic-worker", sizeof(*w) + c->buckets * sizeof(w->buckets[0]), RTE_CACHE_LINE_SIZE);
    if (w != NULL) {
        w->config = *c;
    }
    return w;
}

void basic_worker_destroy(struct basic_worker *w) { rte_free(w); }

const struct basic_stats *basic_worker_stats(const struct basic_worker *w)
{
    return w != NULL ? &w->stats : NULL;
}

size_t basic_session_bytes(void) { return sizeof(struct basic_session); }

static void emit(struct basic_worker *w, const struct basic_record *r)
{
    if (w->config.emit != NULL) {
        w->config.emit(w->config.arg, r);
    }
}

static void arp(const struct basic_input *in, struct basic_record *r)
{
    struct basic_worker *w = in->worker;
    const uint32_t seed = (uint32_t)in->scope ^ (uint32_t)(in->scope >> 32U) ^
                          (uint32_t)in->scope_high ^ (uint32_t)(in->scope_high >> 32U) ^ in->port;
    const uint32_t hash = rte_jhash_1word(basic_be32(r->ip), seed);
    struct basic_mapping *map = w->buckets[hash & (w->config.buckets - 1U)].arp;
    struct basic_mapping *victim = &map[0];
    for (unsigned i = 0U; i < BASIC_WAYS; ++i) {
        struct basic_mapping *e = &map[i];
        if (e->used && e->port == in->port && e->scope == in->scope &&
            e->scope_high == in->scope_high && memcmp(e->ip, r->ip, sizeof(e->ip)) == 0) {
            e->touched = r->tsc;
            if (memcmp(e->mac, r->mac, sizeof(e->mac)) != 0) {
                r->has_prev_mac = true;
                memcpy(r->prev_mac, e->mac, sizeof(r->prev_mac));
                memcpy(e->mac, r->mac, sizeof(e->mac));
                r->txn_seq = ++e->seq;
                emit(w, r);
            }
            return;
        }
        if (!e->used || (victim->used && e->touched < victim->touched)) {
            victim = e;
        }
    }
    w->stats.arp_displaced += victim->used;
    *victim = (struct basic_mapping){.scope = in->scope,
                                     .scope_high = in->scope_high,
                                     .port = in->port,
                                     .touched = r->tsc,
                                     .used = true,
                                     .seq = 1U};
    memcpy(victim->ip, r->ip, sizeof(victim->ip));
    memcpy(victim->mac, r->mac, sizeof(victim->mac));
    r->txn_seq = victim->seq;
    emit(w, r);
}

static bool elapsed(uint64_t start, uint64_t now, uint64_t limit)
{
    return now >= start && now - start >= limit;
}

static void expire(struct basic_worker *w, struct basic_session *s, uint64_t now)
{
    for (unsigned i = 0U; i < BASIC_PENDING; ++i) {
        struct basic_pending *p = &s->pending[i];
        if (p->used && elapsed(p->tsc, now, w->config.timeout_ticks)) {
            w->stats.expired += !p->finished;
            p->used = false;
        }
    }
}

static struct basic_session *session(struct basic_worker *w, const struct basic_key *key,
                                     uint64_t tsc, bool create, bool ordered_dhcp)
{
    const uint32_t hash = rte_jhash(key, sizeof(*key), 0U);
    struct basic_session *set = w->buckets[hash & (w->config.buckets - 1U)].sessions;
    struct basic_session *victim = &set[0];
    struct basic_session *available = NULL;
    for (unsigned i = 0U; i < BASIC_WAYS; ++i) {
        struct basic_session *s = &set[i];
        if (s->used && memcmp(&s->key, key, sizeof(*key)) == 0) {
            expire(w, s, tsc);
            s->touched = tsc;
            return s;
        }
        if (!s->used || (victim->used && s->touched < victim->touched)) {
            victim = s;
        }
        if (ordered_dhcp && available == NULL &&
            (!s->used || elapsed(s->touched, tsc, w->config.timeout_ticks))) {
            available = s;
        }
    }
    if (!create) {
        return NULL;
    }
    if (ordered_dhcp) {
        if (available == NULL) {
            w->stats.dhcp_full++;
            return NULL;
        }
        victim = available;
    }
    for (unsigned i = 0U; i < BASIC_PENDING; ++i) {
        w->stats.displaced += victim->pending[i].used && !victim->pending[i].finished;
    }
    *victim = (struct basic_session){.key = *key, .touched = tsc, .used = true};
    return victim;
}

static void transaction(const struct basic_input *in, struct basic_message *m, bool ordered_dhcp)
{
    struct basic_worker *w = in->worker;
    struct basic_record *r = &m->record;
    const bool dhcp = r->proto == BASIC_DHCP;
    struct basic_key key = {.scope = in->scope,
                            .scope_high = in->scope_high,
                            .port = in->port,
                            .proto = (uint8_t)r->proto,
                            .l4 = in->l4};
    if (dhcp) {
        memcpy(key.mac, r->mac, sizeof(key.mac));
    } else {
        key.session_id = in->session_id;
        key.addr_len = in->addr_len;
        memcpy(key.client, m->response ? in->dst : in->src, in->addr_len);
        memcpy(key.server, m->response ? in->src : in->dst, in->addr_len);
        key.client_port = m->response ? in->dst_port : in->src_port;
        key.server_port = m->response ? in->src_port : in->dst_port;
    }

    struct basic_session *s = session(w, &key, in->tsc, !m->response || dhcp, ordered_dhcp);
    if (s == NULL) {
        if (m->response) {
            ++w->stats.unmatched;
        }
        return;
    }
    struct basic_pending *matched = NULL, *victim = &s->pending[0];
    for (unsigned i = 0U; i < BASIC_PENDING; ++i) {
        struct basic_pending *p = &s->pending[i];
        if (p->used && p->id == m->id && p->context == m->context) {
            matched = p;
            break;
        }
        if (!p->used ||
            (victim->used && ((p->finished && !victim->finished) ||
                              (p->finished == victim->finished && p->tsc < victim->tsc)))) {
            victim = p;
        }
    }
    if (matched != NULL && matched->finished) {
        return;
    }
    if (!m->response) {
        struct basic_pending *p = matched != NULL ? matched : victim;
        if (matched == NULL) {
            w->stats.displaced += p->used && !p->finished;
            *p = (struct basic_pending){
                .used = true, .id = m->id, .context = m->context, .tsc = in->tsc};
            p->discovered = dhcp && r->type == 1U;
        } else if (p->discovered && r->type != 1U) {
            p->discovered = false;
            p->tsc = in->tsc;
        }
        if (dhcp) {
            p->inform = r->type == 8U;
            if (p->inform) {
                return;
            }
            memcpy(p->dhcp_client, r->src, sizeof(p->dhcp_client));
            for (unsigned i = 0U; i < 2U; ++i) {
                if (r->text[i].len != 0U || r->text[i].truncated) {
                    p->text[i] = r->text[i];
                }
            }
        } else if (r->proto == BASIC_SNMP) {
            p->text[0] = r->text[BASIC_USERNAME];
        }
        return;
    }
    if (matched != NULL && matched->inform) {
        matched->finished = true;
        return;
    }
    if (matched == NULL) {
        ++w->stats.unmatched;
        if (!dhcp) {
            return;
        }
    } else if (!matched->discovered) {
        const uint64_t ticks = in->tsc >= matched->tsc ? in->tsc - matched->tsc : 0U;
        r->has_latency = true;
        r->resp_time_ms =
            ticks / w->config.tsc_hz * 1000U + ticks % w->config.tsc_hz * 1000U / w->config.tsc_hz;
    }
    if (dhcp) {
        if (matched != NULL) {
            static const uint8_t broadcast[] = {255U, 255U, 255U, 255U};
            if (r->addr_len == sizeof(broadcast) &&
                memcmp(r->src, broadcast, sizeof(broadcast)) == 0) {
                memcpy(r->src, matched->dhcp_client, sizeof(matched->dhcp_client));
            }
            for (unsigned i = 0U; i < 2U; ++i) {
                if (r->text[i].len == 0U && !r->text[i].truncated) {
                    r->text[i] = matched->text[i];
                }
            }
        } else {
            w->stats.displaced += victim->used && !victim->finished;
        }
        struct basic_pending *p = matched != NULL ? matched : victim;
        *p = (struct basic_pending){.used = true, .finished = true, .id = m->id, .tsc = in->tsc};
    } else {
        if (r->proto == BASIC_SNMP && r->text[BASIC_USERNAME].len == 0U &&
            !r->text[BASIC_USERNAME].truncated) {
            r->text[BASIC_USERNAME] = matched->text[0];
        }
        matched->used = false;
    }
    r->txn_seq = ++s->seq;
    emit(w, r);
}

static enum proto_parse_status feed(const struct basic_input *in, enum basic_proto proto,
                                    const uint8_t *data, uint32_t len, bool ordered_dhcp)
{
    static const basic_decode decoders[] = {basic_dhcp, basic_arp, basic_icmp, basic_ntp,
                                            basic_snmp};
    if (in == NULL || in->worker == NULL || (unsigned)proto >= RTE_DIM(decoders) ||
        in->vlan_count > BASIC_MAX_VLANS ||
        (in->addr_len != 0U && in->addr_len != 4U && in->addr_len != 16U)) {
        return PROTO_PARSE_REJECT;
    }
    struct basic_worker *w = in->worker;
    if (len > BASIC_MAX_PACKET) {
        ++w->stats.oversize;
        return PROTO_PARSE_LIMIT;
    }
    struct basic_message m = {.record = {.proto = proto,
                                         .tsc = in->tsc,
                                         .session_id = in->session_id,
                                         .port = in->port,
                                         .vlan_count = in->vlan_count,
                                         .l4 = in->l4,
                                         .addr_len = in->addr_len,
                                         .src_port = in->src_port,
                                         .dst_port = in->dst_port}};
    if (data == NULL || !decoders[proto](&w->config, in->l4, data, len, &m)) {
        ++w->stats.malformed;
        return PROTO_PARSE_REJECT;
    }
    memcpy(m.record.vlan_ids, in->vlan_ids, in->vlan_count * sizeof(in->vlan_ids[0]));
    memcpy(m.record.src, m.response ? in->dst : in->src, in->addr_len);
    memcpy(m.record.dst, m.response ? in->src : in->dst, in->addr_len);
    if (m.response) {
        m.record.src_port = in->dst_port;
        m.record.dst_port = in->src_port;
    }
    if (w->config.inspect != NULL) {
        for (unsigned i = 0U; i < BASIC_FIELDS; ++i) {
            const struct basic_text *field = &m.record.text[i];
            if (field->len != 0U || field->truncated) {
                w->config.inspect(w->config.arg, (enum basic_field)i, field);
            }
        }
    }
    if (proto == BASIC_ARP && m.record.has_ip) {
        arp(in, &m.record);
    } else if (m.terminal) {
        transaction(in, &m, ordered_dhcp);
    }
    return PROTO_PARSE_OK;
}

enum proto_parse_status basic_feed(const struct basic_input *in, enum basic_proto proto,
                                   const uint8_t *data, uint32_t len)
{
    return feed(in, proto, data, len, false);
}

void basic_close(struct basic_worker *w, uint64_t session_id)
{
    if (w == NULL || session_id == 0U) {
        return;
    }
    for (uint32_t b = 0U; b < w->config.buckets; ++b) {
        for (unsigned i = 0U; i < BASIC_WAYS; ++i) {
            struct basic_session *s = &w->buckets[b].sessions[i];
            if (s->used && s->key.session_id == session_id) {
                for (unsigned j = 0U; j < BASIC_PENDING; ++j) {
                    w->stats.expired += s->pending[j].used && !s->pending[j].finished;
                }
                *s = (struct basic_session){0};
            }
        }
    }
}

static void reset(struct proto_parse_ctx *ctx)
{
    const struct basic_input *in = ctx != NULL ? ctx->session_state : NULL;
    if (in != NULL) {
        basic_close(in->worker, in->session_id);
    }
}

#define PARSER(name, kind)                                                                         \
    static enum proto_parse_status parse_##name(struct proto_parse_ctx *ctx, const uint8_t *data,  \
                                                uint32_t len, uint8_t direction)                   \
    {                                                                                              \
        (void)direction;                                                                           \
        return basic_feed(ctx->session_state, kind, data, len);                                    \
    }

PARSER(dhcp, BASIC_DHCP)
PARSER(arp, BASIC_ARP)
PARSER(icmp, BASIC_ICMP)
PARSER(ntp, BASIC_NTP)
PARSER(snmp, BASIC_SNMP)

const struct proto_parser basic_registry[BASIC_COUNT] = {
    [BASIC_DHCP] = {.name = "dhcp", .parse = parse_dhcp, .reset = reset},
    [BASIC_ARP] = {.name = "arp", .parse = parse_arp, .reset = reset},
    [BASIC_ICMP] = {.name = "icmp", .parse = parse_icmp, .reset = reset},
    [BASIC_NTP] = {.name = "ntp", .parse = parse_ntp, .reset = reset},
    [BASIC_SNMP] = {.name = "snmp", .parse = parse_snmp, .reset = reset},
};

const char *const basic_buffer_names[BASIC_FIELDS] = {
    [BASIC_HOSTNAME] = "dhcp.hostname",
    [BASIC_VENDOR_CLASS] = "dhcp.vendor_class",
    [BASIC_COMMUNITY] = "snmp.community",
    [BASIC_USERNAME] = "snmp.username",
};

static bool vlan_tag(uint16_t type)
{
    return type == 0x8100U || type == 0x88a8U || type == 0x9100U;
}

enum basic_dispatch { BASIC_ALL, BASIC_EXCLUDE_DHCP, BASIC_ORDERED_DHCP };

static void packet(struct basic_worker *w, const struct rte_mbuf *m, enum basic_dispatch dispatch)
{
    const struct pkt_meta *meta = pkt_meta_from_mbuf_const(m);
    if ((meta->flags & (PKT_META_F_FRAGMENT | PKT_META_F_TRUNCATED | PKT_META_F_TUNNEL)) != 0U) {
        return;
    }
    uint8_t header[14];
    const uint8_t *p = rte_pktmbuf_read(m, 0U, sizeof(header), header);
    if (p == NULL) {
        return;
    }
    uint32_t off = sizeof(header);
    uint16_t ether_type = basic_be16(p + 12U);
    struct basic_input in = {.worker = w, .port = meta->port_id, .tsc = meta->timestamp_tsc};
    for (unsigned i = 0U; i < BASIC_MAX_VLANS && vlan_tag(ether_type); ++i) {
        p = rte_pktmbuf_read(m, off, 4U, header);
        if (p == NULL) {
            return;
        }
        const uint16_t vlan = basic_be16(p) & 4095U;
        in.vlan_ids[in.vlan_count++] = vlan;
        if (i < 4U) {
            in.scope_high |= ((uint64_t)vlan | 4096U) << (i * 13U);
        } else {
            in.scope |= ((uint64_t)vlan | 4096U) << ((i - 4U) * 13U);
        }
        ether_type = basic_be16(p + 2U);
        off += 4U;
    }
    if (vlan_tag(ether_type)) {
        return;
    }
    enum basic_proto proto;
    uint32_t len;
    if (ether_type == 0x0806U) {
        proto = BASIC_ARP;
        len = RTE_MIN(rte_pktmbuf_pkt_len(m) - off, 28U);
    } else {
        in.l4 = meta->key.l4_proto;
        in.session_id = meta->flow != NULL ? meta->flow->cl0.session_id : 0U;
        if (meta->key.ip_version == 4U) {
            in.addr_len = 4U;
            memcpy(in.src, &meta->key.address.ipv4.src, 4U);
            memcpy(in.dst, &meta->key.address.ipv4.dst, 4U);
        } else if (meta->key.ip_version == 6U) {
            in.addr_len = 16U;
            memcpy(in.src, meta->key.address.ipv6.src, 16U);
            memcpy(in.dst, meta->key.address.ipv6.dst, 16U);
        } else {
            return;
        }
        off = meta->payload_offset;
        len = meta->payload_length;
        if ((in.l4 == 1U && in.addr_len == 4U) || (in.l4 == 58U && in.addr_len == 16U)) {
            proto = BASIC_ICMP;
            if (off < 4U || off - 4U != meta->offsets.outer_l4 || len > UINT32_MAX - 4U) {
                return;
            }
            off -= 4U;
            len = RTE_MIN(len + 4U, 8U);
        } else if (in.l4 == 17U) {
            in.src_port = rte_be_to_cpu_16(meta->key.src_port);
            in.dst_port = rte_be_to_cpu_16(meta->key.dst_port);
            const uint16_t src = in.src_port, dst = in.dst_port;
            if (in.addr_len == 4U && (src == 67U || src == 68U) && (dst == 67U || dst == 68U) &&
                (src == 67U || dst == 67U)) {
                proto = BASIC_DHCP;
            } else if (src == 123U || dst == 123U) {
                proto = BASIC_NTP;
            } else if (src == 161U || dst == 161U || src == 162U || dst == 162U) {
                proto = BASIC_SNMP;
            } else {
                return;
            }
        } else {
            return;
        }
    }
    if ((dispatch == BASIC_EXCLUDE_DHCP && proto == BASIC_DHCP) ||
        (dispatch == BASIC_ORDERED_DHCP && proto != BASIC_DHCP)) {
        return;
    }
    if (len > BASIC_MAX_PACKET) {
        ++w->stats.oversize;
        return;
    }
    const uint32_t plen = rte_pktmbuf_pkt_len(m);
    if (off > plen || len > plen - off) {
        ++w->stats.malformed;
        return;
    }
    p = rte_pktmbuf_read(m, off, len, w->scratch);
    if (dispatch == BASIC_ORDERED_DHCP) {
        (void)feed(&in, proto, p, len, true);
        return;
    }
    struct proto_parse_ctx ctx = {.flow = meta->flow, .session_state = &in};
    (void)proto_parser_run(&basic_registry[proto], &ctx, p, len, meta->direction);
    if (p == w->scratch && proto == BASIC_SNMP) {
        memset(w->scratch, 0, len);
    }
}

void basic_dhcp_commit(struct basic_worker *w, const struct rte_mbuf *m)
{
    packet(w, m, BASIC_ORDERED_DHCP);
}

static uint16_t dispatch_packets(struct dp_stage_ctx *ctx, struct rte_mbuf **packets,
                                 uint16_t count, uint8_t *next, enum basic_dispatch dispatch)
{
    for (uint16_t i = 0U; i < count; ++i) {
        if (ctx->user_data != NULL) {
            packet(ctx->user_data, packets[i], dispatch);
        }
        next[i] = DP_NEXT_CONTINUE;
    }
    return count;
}

static uint16_t process(struct dp_stage_ctx *ctx, struct rte_mbuf **packets, uint16_t count,
                        uint8_t *next)
{
    return dispatch_packets(ctx, packets, count, next, BASIC_ALL);
}

static uint16_t process_without_dhcp(struct dp_stage_ctx *ctx, struct rte_mbuf **packets,
                                     uint16_t count, uint8_t *next)
{
    return dispatch_packets(ctx, packets, count, next, BASIC_EXCLUDE_DHCP);
}

static void timer(struct dp_stage_ctx *ctx, uint64_t now)
{
    struct basic_worker *w = ctx->user_data;
    if (w != NULL) {
        struct basic_session *sessions = w->buckets[w->sweep].sessions;
        for (unsigned i = 0U; i < BASIC_WAYS; ++i) {
            expire(w, &sessions[i], now);
        }
        w->sweep = (w->sweep + 1U) & (w->config.buckets - 1U);
    }
}

const struct dp_stage basic_stage = {
    .name = "basic",
    .process = process,
    .timer = timer,
    .flags = DP_STAGE_F_MULTI_INSTANCE,
};

const struct dp_stage basic_stage_without_dhcp = {
    .name = "basic",
    .process = process_without_dhcp,
    .timer = timer,
    .flags = DP_STAGE_F_MULTI_INSTANCE,
};
