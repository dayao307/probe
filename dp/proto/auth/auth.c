#include "auth_internal.h"

#include <stdio.h>
#include <rte_byteorder.h>
#include <rte_malloc.h>

static const uint16_t limits[AUTH_FIELDS] = {256U, 256U, 512U, 64U, 256U};

void auth_config_default(struct auth_config *c, uint64_t hz)
{
    *c = (struct auth_config){.sessions = 64U, .tsc_hz = hz};
    memcpy(c->field_max, limits, sizeof(limits));
}

struct auth_worker *auth_worker_create(const struct auth_config *c)
{
    if (c == NULL || c->sessions == 0U || c->sessions > 4096U || c->tsc_hz == 0U ||
        c->tsc_hz > UINT64_MAX / 1000U) {
        return NULL;
    }
    for (unsigned i = 0U; i < AUTH_FIELDS; ++i) {
        if (c->field_max[i] > limits[i]) {
            return NULL;
        }
    }
    struct auth_worker *w = rte_zmalloc("auth-worker", sizeof(*w), RTE_CACHE_LINE_SIZE);
    if (w == NULL) {
        return NULL;
    }
    static _Atomic uint32_t pool_id;
    char name[RTE_MEMPOOL_NAMESIZE];
    (void)snprintf(name, sizeof(name), "auth_%u",
                   atomic_fetch_add_explicit(&pool_id, 1U, memory_order_relaxed));
    w->pool =
        rte_mempool_create(name, c->sessions, sizeof(struct auth_session), 0U, 0U, NULL, NULL, NULL,
                           NULL, SOCKET_ID_ANY, RTE_MEMPOOL_F_SP_PUT | RTE_MEMPOOL_F_SC_GET);
    if (w->pool == NULL) {
        rte_free(w);
        return NULL;
    }
    w->cfg = *c;
    return w;
}

void auth_worker_destroy(struct auth_worker *w)
{
    if (w != NULL) {
        rte_mempool_free(w->pool);
        rte_free(w);
    }
}

const struct auth_stats *auth_worker_stats(const struct auth_worker *w) { return &w->stats; }
size_t auth_session_size(void) { return sizeof(struct auth_session); }

static struct auth_session *session_open(struct auth_worker *w, enum auth_proto type,
                                         struct dp_flow *f, const struct pkt_meta *m, bool attached)
{
    if (w == NULL || (unsigned)type >= AUTH_COUNT || f == NULL || m == NULL || m->direction > 1U ||
        (attached && f->cl2.parser_state != NULL)) {
        return NULL;
    }
    const bool tcp = m->key.l4_proto == 6U;
    if ((!tcp && m->key.l4_proto != 17U) || (tcp && type == AUTH_RADIUS) ||
        (!tcp && (type == AUTH_LDAP || type == AUTH_NTLM))) {
        return NULL;
    }
    struct auth_session *s;
    if (rte_mempool_get(w->pool, (void **)&s) != 0) {
        ++w->stats.session_full;
        return NULL;
    }
    memset(s, 0, offsetof(struct auth_session, tx));
    for (unsigned i = 0U; i < AUTH_TXN_MAX; ++i) {
        s->tx[i].active = false;
    }
    for (unsigned i = 0U; i < 2U; ++i) {
        s->frame[i].used = s->frame[i].need = s->frame[i].skip = 0U;
        s->frame[i].skip_tag_pending = false;
    }
    s->worker = w;
    s->flow = f;
    s->proto = type;
    s->tcp = tcp;
    s->attached = attached;
    s->now = m->timestamp_tsc;
    const struct pkt_flow_key *k = &m->key;
    const bool forward = m->direction == 0U;
    if (k->ip_version == 4U || k->ip_version == 6U) {
        const uint8_t size = k->ip_version == 4U ? 4U : 16U;
        const void *src = k->ip_version == 4U ? (const void *)&k->address.ipv4.src
                                              : (const void *)k->address.ipv6.src;
        const void *dst = k->ip_version == 4U ? (const void *)&k->address.ipv4.dst
                                              : (const void *)k->address.ipv6.dst;
        memcpy(s->src, forward ? src : dst, size);
        memcpy(s->dst, forward ? dst : src, size);
        s->addr_len = size;
    }
    s->src_port = rte_be_to_cpu_16(forward ? k->src_port : k->dst_port);
    s->dst_port = rte_be_to_cpu_16(forward ? k->dst_port : k->src_port);
    if (attached) {
        f->cl2.parser_state = s;
        f->cl2.app_id = auth_registry[type].parser->app_proto_id;
    }
    return s;
}

static struct auth_session *session_init(struct auth_worker *w, enum auth_proto type,
                                         struct dp_flow *f, const struct pkt_meta *m)
{
    return session_open(w, type, f, m, true);
}

struct auth_session *auth_ntlm_open(struct auth_worker *w, struct dp_flow *f,
                                    const struct pkt_meta *m)
{
    return session_open(w, AUTH_NTLM, f, m, false);
}

static const uint8_t *field(const struct auth_txn *t, enum auth_field which)
{
    switch (which) {
    case AUTH_USER:
        return t->user;
    case AUTH_DOMAIN:
        return t->domain;
    case AUTH_SERVICE:
        return t->service;
    case AUTH_ETYPE:
        return t->etype;
    case AUTH_CALLING:
        return t->calling;
    default:
        return NULL;
    }
}

static unsigned utf8_width(struct ber_view v)
{
    const uint8_t c = v.data[0];
    const unsigned width = c < 0x80U                  ? 1U
                           : c >= 0xc2U && c <= 0xdfU ? 2U
                           : c >= 0xe0U && c <= 0xefU ? 3U
                           : c >= 0xf0U && c <= 0xf4U ? 4U
                                                      : 0U;
    if (width == 0U || width > v.len) {
        return 0U;
    }
    for (unsigned i = 1U; i < width; ++i) {
        if ((v.data[i] & 0xc0U) != 0x80U) {
            return 0U;
        }
    }
    if (width > 2U && ((c == 0xe0U && v.data[1] < 0xa0U) || (c == 0xedU && v.data[1] >= 0xa0U) ||
                       (c == 0xf0U && v.data[1] < 0x90U) || (c == 0xf4U && v.data[1] >= 0x90U))) {
        return 0U;
    }
    return width;
}

static unsigned put_codepoint(uint8_t *out, unsigned cap, uint32_t cp)
{
    const unsigned n = cp < 0x80U ? 1U : cp < 0x800U ? 2U : cp < 0x10000U ? 3U : 4U;
    if (n > cap) {
        return 0U;
    }
    static const uint8_t mask[] = {0U, 0U, 0xc0U, 0xe0U, 0xf0U};
    for (unsigned i = n - 1U; i > 0U; --i) {
        out[i] = (uint8_t)(0x80U | (cp & 0x3fU));
        cp >>= 6U;
    }
    out[0] = (uint8_t)(cp | mask[n]);
    return n;
}

void auth_set(struct auth_session *s, struct auth_txn *t, enum auth_field which, struct ber_view v,
              bool utf16)
{
    uint8_t *const values[] = {t->user, t->domain, t->service, t->etype, t->calling};
    uint8_t *out = values[which];
    const unsigned cap = s->worker->cfg.field_max[which];
    unsigned used = 0U;
    while (v.len != 0U && used < cap) {
        unsigned consumed = 1U;
        unsigned written;
        if (utf16) {
            if (v.len < 2U) {
                break;
            }
            uint32_t cp = (uint32_t)auth_le(v.data, 2U);
            consumed = 2U;
            if (cp >= 0xd800U && cp <= 0xdbffU && v.len >= 4U) {
                const uint32_t low = (uint32_t)auth_le(v.data + 2U, 2U);
                if (low >= 0xdc00U && low <= 0xdfffU) {
                    cp = 0x10000U + ((cp - 0xd800U) << 10U) + (low - 0xdc00U);
                    consumed = 4U;
                }
            }
            written = put_codepoint(out + used, cap - used,
                                    cp >= 0xd800U && cp <= 0xdfffU ? 0xfffdU : cp);
        } else {
            written = utf8_width(v);
            if (written == 0U) {
                out[used] = '?';
                written = 1U;
            } else if (written <= cap - used) {
                consumed = written;
                memcpy(out + used, v.data, written);
            } else {
                break;
            }
        }
        if (written == 0U) {
            break;
        }
        used += written;
        v.data += consumed;
        v.len -= consumed;
    }
    t->len[which] = (uint16_t)used;
    t->cut[which] = v.len != 0U;
}

void auth_qualified(struct auth_session *s, struct auth_txn *t, struct ber_view v)
{
    if (v.len != 0U) {
        const uint8_t *slash = memchr(v.data, '\\', v.len);
        if (slash != NULL && slash != v.data && slash != v.data + v.len - 1U) {
            const uint32_t off = (uint32_t)(slash - v.data);
            auth_set(s, t, AUTH_DOMAIN, (struct ber_view){v.data, off}, false);
            auth_set(s, t, AUTH_USER, (struct ber_view){slash + 1U, v.len - off - 1U}, false);
            return;
        }
        for (uint32_t i = v.len - 1U; i > 0U; --i) {
            if (v.data[i] == '@' && i + 1U < v.len) {
                auth_set(s, t, AUTH_DOMAIN, (struct ber_view){v.data + i + 1U, v.len - i - 1U},
                         false);
                v.len = i;
                break;
            }
        }
    }
    auth_set(s, t, AUTH_USER, v, false);
}

static struct auth_text view(const struct auth_txn *t, enum auth_field i)
{
    return (struct auth_text){field(t, i), t->len[i], t->cut[i]};
}

void auth_inspect(struct auth_session *s, const struct auth_txn *t, uint8_t dir)
{
    static const uint16_t ids[] = {AUTH_BUFFER_USER, AUTH_BUFFER_DOMAIN, AUTH_BUFFER_SERVICE, 0U,
                                   AUTH_BUFFER_CALLING};
    if (s->worker->cfg.inspect != NULL) {
        for (unsigned i = 0U; i < AUTH_FIELDS; ++i) {
            struct detect_buf b;
            const struct auth_text x = view(t, (enum auth_field)i);
            if (ids[i] != 0U && (x.len != 0U || x.truncated) &&
                detect_buf_init(&b, ids[i], x.bytes, x.len,
                                x.truncated ? DETECT_BUF_F_TRUNCATED : 0U)) {
                s->worker->cfg.inspect(s->worker->cfg.arg, s->flow, dir, &b);
            }
        }
    }
}

static void emit(struct auth_session *s, struct auth_txn *t, enum auth_state state,
                 enum auth_result result, const char *reason)
{
    uint32_t *seq = &s->flow->cl2.txn_seq;
    if (*seq == UINT32_MAX) {
        ++s->worker->stats.input_limit;
        t->active = false;
        return;
    }
    const uint64_t delta = s->now >= t->tsc ? s->now - t->tsc : 0U;
    const uint64_t hz = s->worker->cfg.tsc_hz;
    const uint64_t seconds = delta / hz;
    const uint64_t fraction = (delta % hz) * 1000U / hz;
    const uint64_t ms =
        seconds > (UINT64_MAX - fraction) / 1000U ? UINT64_MAX : seconds * 1000U + fraction;
    struct auth_record r = {.session_id = s->flow->cl0.session_id,
                            .tsc = s->now,
                            .resp_time_ms = ms,
                            .txn_seq = ++*seq,
                            .proto = s->proto,
                            .state = state,
                            .result = result,
                            .reason = reason,
                            .addr_len = s->addr_len,
                            .l4 = s->tcp ? 6U : 17U,
                            .src_port = s->src_port,
                            .dst_port = s->dst_port,
                            .has_ip = t->has_ip};
    memcpy(r.src, s->src, sizeof(r.src));
    memcpy(r.dst, s->dst, sizeof(r.dst));
    if (r.has_ip) {
        memcpy(r.framed_ip, t->framed_ip, sizeof(r.framed_ip));
    }
    for (unsigned i = 0U; i < AUTH_FIELDS; ++i) {
        r.fields[i] = view(t, (enum auth_field)i);
    }
    if (s->worker->cfg.emit != NULL && !s->worker->cfg.emit(s->worker->cfg.arg, &r)) {
        ++s->worker->stats.event_drop;
    }
    t->active = false;
}

static struct auth_txn *oldest(struct auth_session *s)
{
    struct auth_txn *first = NULL;
    for (unsigned i = 0U; i < AUTH_TXN_MAX; ++i) {
        struct auth_txn *t = &s->tx[i];
        if (t->active && (first == NULL || t->order < first->order)) {
            first = t;
        }
    }
    return first;
}

struct auth_txn *auth_find(struct auth_session *s, uint64_t id)
{
    for (unsigned i = 0U; i < AUTH_TXN_MAX; ++i) {
        if (s->tx[i].active && s->tx[i].id == id &&
            !(s->proto == AUTH_RADIUS && s->tx[i].continuation)) {
            return &s->tx[i];
        }
    }
    return NULL;
}

struct auth_txn *auth_begin(struct auth_session *s, uint64_t id)
{
    struct auth_txn *t = s->proto == AUTH_KERBEROS ? NULL : auth_find(s, id);
    if (t != NULL) {
        emit(s, t, AUTH_INCOMPLETE, AUTH_UNKNOWN, NULL);
    } else {
        for (unsigned i = 0U; i < AUTH_TXN_MAX; ++i) {
            if (!s->tx[i].active) {
                t = &s->tx[i];
                break;
            }
        }
        if (t == NULL) {
            t = oldest(s);
            ++s->worker->stats.txn_full;
            emit(s, t, AUTH_INCOMPLETE, AUTH_UNKNOWN, NULL);
        }
    }
    memset(t, 0, offsetof(struct auth_txn, user));
    t->id = id;
    t->tsc = s->now;
    t->order = ++s->order;
    t->active = true;
    t->state_len = 0U;
    t->has_ip = false;
    return t;
}

void auth_finish(struct auth_session *s, struct auth_txn *t, enum auth_result result,
                 const char *reason)
{
    emit(s, t, AUTH_COMPLETE, result, reason);
}

void auth_abandon(struct auth_session *s, struct auth_txn *t)
{
    emit(s, t, AUTH_INCOMPLETE, AUTH_UNKNOWN, NULL);
}

static void clear_frame(struct auth_frame *f)
{
    memset(f->data, 0, f->used);
    f->used = f->need = f->skip = 0U;
    f->skip_tag_pending = false;
}

static void flush(struct auth_session *s, enum auth_state state, uint64_t now)
{
    s->now = now;
    for (unsigned i = 0U; i < AUTH_TXN_MAX; ++i) {
        struct auth_txn *t = oldest(s);
        if (t == NULL) {
            break;
        }
        emit(s, t, state, AUTH_UNKNOWN, NULL);
    }
    clear_frame(&s->frame[0]);
    clear_frame(&s->frame[1]);
}

static void gap(struct auth_session *s, uint64_t now)
{
    if (s != NULL && !s->stopped) {
        ++s->worker->stats.gaps;
        flush(s, AUTH_GAP, now);
        s->stopped = s->tcp;
    }
}

static void session_free(struct auth_session *s, enum auth_state state, uint64_t now)
{
    if (s != NULL) {
        flush(s, state == AUTH_COMPLETE ? AUTH_INCOMPLETE : state, now);
        if (s->attached) {
            s->flow->cl2.parser_state = NULL;
        }
        rte_mempool_put(s->worker->pool, s);
    }
}

static enum proto_parse_status frame_size(const struct auth_session *s, struct auth_frame *f)
{
    uint32_t hdr, body;
    if (s->proto == AUTH_LDAP || (s->proto == AUTH_KERBEROS && !s->tcp)) {
        const enum ber_status status = ber_header((struct ber_view){f->data, f->used}, &hdr, &body);
        if (status != BER_OK) {
            return status == BER_MORE ? PROTO_PARSE_NEED_MORE : PROTO_PARSE_REJECT;
        }
    } else {
        if (f->used < 4U) {
            return PROTO_PARSE_NEED_MORE;
        }
        if (s->proto == AUTH_RADIUS) {
            hdr = 0U;
            body = auth_be(f->data + 2U, 2U);
            if (body < 20U || body > 4096U) {
                return PROTO_PARSE_REJECT;
            }
        } else {
            hdr = 4U;
            if (s->proto == AUTH_NTLM && f->data[0] != 0U && f->data[0] != 0x85U) {
                return PROTO_PARSE_REJECT;
            }
            body = auth_be(f->data + (s->proto == AUTH_NTLM ? 1U : 0U),
                           hdr - (s->proto == AUTH_NTLM ? 1U : 0U));
            if (body == 0U && s->proto != AUTH_NTLM) {
                return PROTO_PARSE_REJECT;
            }
        }
    }
    if (body > AUTH_FRAME_MAX - hdr) {
        if (s->tcp) {
            clear_frame(f);
            f->skip = body;
            return PROTO_PARSE_OK;
        }
        return PROTO_PARSE_LIMIT;
    }
    f->need = hdr + body;
    return PROTO_PARSE_OK;
}

static bool message(struct auth_session *s, struct ber_view v, uint8_t dir)
{
    static bool (*const handlers[])(struct auth_session *, struct ber_view, uint8_t) = {
        ldap_message,
        kerberos_message,
        ntlm_message,
        radius_message,
    };
    if (s->proto == AUTH_NTLM || (s->proto == AUTH_KERBEROS && s->tcp)) {
        if (s->proto == AUTH_NTLM && v.data[0] == 0x85U) {
            return v.len == 4U;
        }
        v.data += 4U;
        v.len -= 4U;
    }
    return handlers[s->proto](s, v, dir);
}

static enum proto_parse_status parse(struct proto_parse_ctx *ctx, const uint8_t *data, uint32_t n,
                                     uint8_t dir)
{
    struct auth_session *s = ctx->session_state;
    if (s == NULL || dir > 1U || (data == NULL && n != 0U)) {
        return PROTO_PARSE_REJECT;
    }
    if (s->stopped) {
        return PROTO_PARSE_REJECT;
    }
    if (ctx->meta != NULL) {
        s->now = ctx->meta->timestamp_tsc;
    }
    struct auth_frame *f = &s->frame[dir];
    enum proto_parse_status rc = n > PROTO_PARSER_MAX_INPUT ? PROTO_PARSE_LIMIT : PROTO_PARSE_OK;
    while (n != 0U && rc == PROTO_PARSE_OK) {
        if (f->skip != 0U) {
            if (f->skip_tag_pending) {
                f->skip_tag = *data;
                f->skip_tag_pending = false;
            }
            const uint32_t take = RTE_MIN(n, f->skip);
            data += take;
            n -= take;
            f->skip -= take;
            if (f->skip == 0U && s->proto == AUTH_KERBEROS && dir == 1U) {
                kerberos_skip_reply(s, f->skip_tag);
            }
            continue;
        }
        if (f->need == 0U) {
            f->data[f->used++] = *data++;
            --n;
            rc = frame_size(s, f);
            if (rc == PROTO_PARSE_NEED_MORE) {
                rc = PROTO_PARSE_OK;
                continue;
            }
            if (rc != PROTO_PARSE_OK || f->used > f->need) {
                rc = rc == PROTO_PARSE_OK ? PROTO_PARSE_REJECT : rc;
                break;
            }
            if (f->skip != 0U) {
                f->skip_tag_pending = s->proto == AUTH_KERBEROS && dir == 1U;
                ++s->worker->stats.input_limit;
                continue;
            }
        }
        const uint32_t take = RTE_MIN(n, f->need - f->used);
        memcpy(f->data + f->used, data, take);
        data += take;
        n -= take;
        f->used += take;
        if (f->used == f->need) {
            const bool ok = message(s, (struct ber_view){f->data, f->used}, dir);
            clear_frame(f);
            if (!ok) {
                rc = PROTO_PARSE_REJECT;
            }
        }
    }
    if (rc != PROTO_PARSE_OK) {
        if (rc == PROTO_PARSE_LIMIT) {
            ++s->worker->stats.input_limit;
        } else {
            ++s->worker->stats.bad_frame;
        }
        clear_frame(f);
        s->stopped = s->tcp;
        if (s->stopped) {
            clear_frame(&s->frame[1U - dir]);
        }
        return rc;
    }
    return f->used == 0U && f->skip == 0U ? PROTO_PARSE_OK : PROTO_PARSE_NEED_MORE;
}

static void reset(struct proto_parse_ctx *ctx)
{
    struct auth_session *s = ctx->session_state;
    if (s != NULL) {
        gap(s, ctx->meta == NULL ? s->now : ctx->meta->timestamp_tsc);
    }
}

enum proto_parse_status auth_feed(struct auth_session *s, struct pkt_meta *m, uint8_t dir,
                                  const uint8_t *p, uint32_t n)
{
    if (s == NULL) {
        return PROTO_PARSE_REJECT;
    }
    struct proto_parse_ctx ctx = {.session_state = s, .flow = s->flow, .meta = m};
    return auth_registry[s->proto].parser->parse(&ctx, p, n, dir);
}

static const struct proto_parser parsers[] = {
    {"ldap", 112U, parse, reset},
    {"kerberos", 111U, parse, reset},
    {"ntlm", AUTH_APP_NTLM, parse, reset},
    {"radius", 146U, parse, reset},
};
static const uint16_t user_domain[] = {AUTH_BUFFER_USER, AUTH_BUFFER_DOMAIN};
static const uint16_t principal[] = {AUTH_BUFFER_USER, AUTH_BUFFER_DOMAIN, AUTH_BUFFER_SERVICE};
static const uint16_t caller[] = {AUTH_BUFFER_USER, AUTH_BUFFER_DOMAIN, AUTH_BUFFER_CALLING};
#define ENTRY(id, name, b)                                                                         \
    {                                                                                              \
        &parsers[id], name##_probe, session_init, gap, session_free, b, RTE_DIM(b)                 \
    }
const struct auth_entry auth_registry[AUTH_COUNT] = {
    ENTRY(AUTH_LDAP, ldap, principal),
    ENTRY(AUTH_KERBEROS, kerberos, principal),
    ENTRY(AUTH_NTLM, ntlm, user_domain),
    ENTRY(AUTH_RADIUS, radius, caller),
};

static uint16_t stage_process(struct dp_stage_ctx *ctx, struct rte_mbuf **packets, uint16_t count,
                              uint8_t *next)
{
    struct auth_worker *w = ctx->user_data;
    for (uint16_t i = 0U; i < count; ++i) {
        next[i] = DP_NEXT_CONTINUE;
        struct rte_mbuf *pkt = packets[i];
        if (w == NULL || pkt == NULL || pkt->priv_size < PKT_META_PRIV_SIZE) {
            continue;
        }
        struct pkt_meta *m = pkt_meta_from_mbuf(pkt);
        if (m->flow == NULL || m->key.l4_proto != 17U || m->direction > 1U ||
            (m->flags & (PKT_META_F_FRAGMENT | PKT_META_F_TRUNCATED)) != 0U) {
            continue;
        }
        enum auth_proto type;
        if (m->app_proto_id == parsers[AUTH_KERBEROS].app_proto_id) {
            type = AUTH_KERBEROS;
        } else if (m->app_proto_id == parsers[AUTH_RADIUS].app_proto_id) {
            type = AUTH_RADIUS;
        } else {
            continue;
        }
        struct auth_session *s = m->flow->cl2.parser_state;
        if (s != NULL && m->flow->cl2.app_id != parsers[type].app_proto_id) {
            continue;
        }
        if (m->payload_length > AUTH_FRAME_MAX) {
            ++w->stats.input_limit;
            continue;
        }
        uint8_t scratch[AUTH_FRAME_MAX];
        const uint8_t *p = rte_pktmbuf_read(pkt, m->payload_offset, m->payload_length, scratch);
        if (p == NULL) {
            ++w->stats.bad_frame;
            continue;
        }
        uint32_t body, header;
        if (type == AUTH_RADIUS) {
            if (m->payload_length < 20U || (body = auth_be(p + 2U, 2U)) < 20U || body > 4096U ||
                body > m->payload_length) {
                ++w->stats.bad_frame;
                continue;
            }
        } else {
            if (ber_header((struct ber_view){p, m->payload_length}, &header, &body) != BER_OK ||
                body != m->payload_length - header) {
                ++w->stats.bad_frame;
                continue;
            }
            body += header;
        }
        if (s == NULL) {
            s = session_init(w, type, m->flow, m);
        }
        if (s != NULL) {
            (void)auth_feed(s, m, m->direction, p, body);
        }
    }
    return count;
}

const struct dp_stage auth_stage = {
    .name = "auth",
    .process = stage_process,
    .flags = DP_STAGE_F_FLOW_WRITE | DP_STAGE_F_MULTI_INSTANCE,
};
