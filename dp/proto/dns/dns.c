#include "dns_wire.h"

#include <rte_byteorder.h>
#include <rte_malloc.h>

#include <string.h>

#define DNS_TIMER_BUDGET 256U
#define DNS_POOL_LIMIT 16384U
#define DNS_TCP_POOL_LIMIT 512U
#define DNS_TSC_HZ_MAX UINT64_C(1000000000000)
#define DNS_STAGE_MAX_MBUF_SEGS 64U

struct dns_transaction {
    uint64_t start;
    uint32_t seq, retrans;
    uint16_t id, flags;
    uint8_t direction;
    struct dns_question question;
};

struct dns_session {
    struct dns_worker *worker;
    struct dp_flow *flow;
    struct dns_session *next_free;
    enum dns_transport transport;
    uint8_t count;
    bool abandoned;
    struct dns_transaction txn[DNS_TXN_MAX];
} __rte_cache_aligned;

struct dns_stream {
    uint16_t expected, used;
    uint8_t prefix_bytes;
    uint8_t data[DNS_MESSAGE_MAX];
};

struct dns_tcp_session {
    struct dns_session base;
    struct dns_stream stream[2];
} __rte_cache_aligned;

struct dns_worker {
    struct dns_config cfg;
    struct dns_session *free_udp, *free_tcp, *udp;
    struct dns_tcp_session *tcp;
    uint64_t timeout_ticks;
    uint32_t timer_cursor;
    struct dns_stats stats;
    struct dns_message message;
    uint8_t udp_scratch[DNS_MESSAGE_MAX];
} __rte_cache_aligned;

static struct dns_session tcp_unavailable;

void dns_config_default(struct dns_config *config, uint64_t tsc_hz)
{
    *config = (struct dns_config){
        .tsc_hz = tsc_hz,
        .udp_sessions = 1024U,
        .tcp_sessions = 64U,
        .qname_limit = 253U,
        .rdata_limit = DNS_RDATA_TEXT_MAX,
        .answer_limit = DNS_ANSWER_MAX,
        .ip_limit = DNS_ANSWER_MAX,
        .timeout_ms = 3000U,
        .socket_id = SOCKET_ID_ANY,
    };
}

struct dns_worker *dns_worker_create(const struct dns_config *cfg)
{
    if (cfg == NULL || cfg->tsc_hz < 1000U || cfg->tsc_hz > DNS_TSC_HZ_MAX ||
        cfg->udp_sessions > DNS_POOL_LIMIT || cfg->tcp_sessions > DNS_TCP_POOL_LIMIT ||
        cfg->qname_limit > 253U || cfg->rdata_limit > DNS_RDATA_TEXT_MAX ||
        cfg->answer_limit > DNS_ANSWER_MAX || cfg->ip_limit > DNS_ANSWER_MAX ||
        cfg->timeout_ms == 0U) {
        return NULL;
    }
    struct dns_worker *w =
        rte_zmalloc_socket("dns-worker", sizeof(*w), RTE_CACHE_LINE_SIZE, cfg->socket_id);
    if (w == NULL) {
        return NULL;
    }
    if (cfg->udp_sessions != 0U) {
        w->udp = rte_zmalloc_socket("dns-udp", sizeof(*w->udp) * cfg->udp_sessions,
                                    RTE_CACHE_LINE_SIZE, cfg->socket_id);
    }
    if (cfg->tcp_sessions != 0U) {
        w->tcp = rte_zmalloc_socket("dns-tcp", sizeof(*w->tcp) * cfg->tcp_sessions,
                                    RTE_CACHE_LINE_SIZE, cfg->socket_id);
    }
    if ((cfg->udp_sessions != 0U && w->udp == NULL) ||
        (cfg->tcp_sessions != 0U && w->tcp == NULL)) {
        dns_worker_destroy(w, 0U);
        return NULL;
    }
    w->cfg = *cfg;
    w->timeout_ticks = cfg->tsc_hz * cfg->timeout_ms / 1000U;
    for (uint32_t i = cfg->udp_sessions; i > 0U; i--) {
        w->udp[i - 1U].next_free = w->free_udp;
        w->free_udp = &w->udp[i - 1U];
    }
    for (uint32_t i = cfg->tcp_sessions; i > 0U; i--) {
        w->tcp[i - 1U].base.next_free = w->free_tcp;
        w->free_tcp = &w->tcp[i - 1U].base;
    }
    return w;
}

size_t dns_session_bytes(enum dns_transport transport)
{
    return transport == DNS_TCP ? sizeof(struct dns_tcp_session) : sizeof(struct dns_session);
}

const struct dns_stats *dns_worker_stats(const struct dns_worker *worker) { return &worker->stats; }

static struct dns_session *session_init(struct dns_worker *w, struct dp_flow *flow,
                                        enum dns_transport transport)
{
    if (w == NULL || flow == NULL || (transport != DNS_TCP && transport != DNS_UDP) ||
        (flow->cl2.app_id != 0U && flow->cl2.app_id != DNS_APP_ID) ||
        flow->cl2.parser_state != NULL) {
        return NULL;
    }
    struct dns_session **head = transport == DNS_TCP ? &w->free_tcp : &w->free_udp;
    struct dns_session *s = *head;
    if (s == NULL) {
        w->stats.pool_full++;
        if (transport == DNS_TCP) {
            flow->cl2.app_id = DNS_APP_ID;
            flow->cl2.parser_state = &tcp_unavailable;
        }
        return NULL;
    }
    *head = s->next_free;
    s->worker = w;
    s->flow = flow;
    s->transport = transport;
    s->count = 0U;
    s->abandoned = false;
    if (transport == DNS_TCP) {
        struct dns_stream *stream = ((struct dns_tcp_session *)s)->stream;
        for (unsigned i = 0U; i < 2U; i++) {
            stream[i].expected = stream[i].used = stream[i].prefix_bytes = 0U;
        }
    }
    flow->cl2.app_id = DNS_APP_ID;
    flow->cl2.parser_state = s;
    return s;
}

static uint64_t ticks_to_ms(uint64_t ticks, uint64_t hz)
{
    uint64_t sec = ticks / hz;
    return sec * 1000U + (ticks % hz) * 1000U / hz;
}

static void emit_txn(struct dns_session *s, unsigned index, enum dns_txn_state state, uint64_t tsc,
                     const struct dns_message *response)
{
    struct dns_worker *w = s->worker;
    const struct dns_transaction *txn = &s->txn[index];
    struct dns_record record = {
        .session_id = s->flow->cl0.session_id,
        .tsc = tsc,
        .txn_seq = txn->seq,
        .dns_retrans = txn->retrans,
        .dns_trans_id = txn->id,
        .qtype = txn->question.type,
        .qclass = txn->question.class,
        .transport = s->transport,
        .state = state,
        .flags = txn->flags,
    };
    if (response != NULL) {
        record.flags = response->flags;
        record.rcode = response->rcode;
        record.resp_time_ms = tsc >= txn->start ? ticks_to_ms(tsc - txn->start, w->cfg.tsc_hz) : 0U;
        record.answer_count = response->answer_count;
        record.answers = response->answers;
        record.answers_truncated = response->answers_truncated;
        record.ip_count = response->ip_count;
        record.ips = response->ips;
        record.ips_truncated = response->ips_truncated;
    }
    record.qname_truncated = dns_name_text(&txn->question, record.dns_qname, w->cfg.qname_limit);
    if (w->cfg.emit != NULL && !w->cfg.emit(w->cfg.arg, &record)) {
        w->stats.output_dropped++;
    }
    --s->count;
    if (index != s->count) {
        s->txn[index] = s->txn[s->count];
    }
}

static void expire(struct dns_session *s, uint64_t tsc)
{
    for (unsigned scanned = 0U, i = 0U; scanned < DNS_TXN_MAX && i < s->count; scanned++) {
        const struct dns_transaction *txn = &s->txn[i];
        if (tsc >= txn->start && tsc - txn->start >= s->worker->timeout_ticks) {
            emit_txn(s, i, DNS_TIMEOUT, tsc, NULL);
        } else {
            i++;
        }
    }
}

static unsigned oldest(const struct dns_session *s)
{
    unsigned index = 0U;
    for (unsigned i = 1U; i < s->count; i++) {
        if (s->txn[i].seq < s->txn[index].seq) {
            index = i;
        }
    }
    return index;
}

static void flush(struct dns_session *s, enum dns_txn_state state, uint64_t tsc)
{
    expire(s, tsc);
    for (unsigned i = 0U; i < DNS_TXN_MAX && s->count != 0U; i++) {
        emit_txn(s, oldest(s), state, tsc, NULL);
    }
}

static void session_gap(struct dns_session *s, uint64_t tsc)
{
    if (s != NULL && s != &tcp_unavailable && !s->abandoned) {
        s->worker->stats.gaps++;
        s->abandoned = true;
        flush(s, DNS_GAP, tsc);
    }
}

static void session_free(struct dns_session *s, uint64_t tsc)
{
    if (s == NULL || s == &tcp_unavailable || s->flow == NULL) {
        return;
    }
    flush(s, DNS_INCOMPLETE, tsc);
    s->flow->cl2.parser_state = NULL;
    s->flow = NULL;
    struct dns_session **head =
        s->transport == DNS_TCP ? &s->worker->free_tcp : &s->worker->free_udp;
    s->next_free = *head;
    *head = s;
}

void dns_worker_destroy(struct dns_worker *w, uint64_t tsc)
{
    if (w != NULL) {
        for (uint32_t i = 0U; i < w->cfg.udp_sessions; i++) {
            session_free(&w->udp[i], tsc);
        }
        for (uint32_t i = 0U; i < w->cfg.tcp_sessions; i++) {
            session_free(&w->tcp[i].base, tsc);
        }
        rte_free(w->udp);
        rte_free(w->tcp);
        rte_free(w);
    }
}

void dns_worker_timer(struct dns_worker *w, uint64_t tsc)
{
    uint32_t total = w->cfg.udp_sessions + w->cfg.tcp_sessions;
    for (uint32_t i = 0U; i < DNS_TIMER_BUDGET && i < total; i++) {
        uint32_t slot = w->timer_cursor++;
        if (w->timer_cursor == total) {
            w->timer_cursor = 0U;
        }
        struct dns_session *s =
            slot < w->cfg.udp_sessions ? &w->udp[slot] : &w->tcp[slot - w->cfg.udp_sessions].base;
        if (s->flow != NULL) {
            expire(s, tsc);
        }
    }
}

static uint8_t ascii_lower(uint8_t c)
{
    return c >= 'A' && c <= 'Z' ? (uint8_t)(c + ('a' - 'A')) : c;
}

static bool same_question(const struct dns_question *a, const struct dns_question *b)
{
    if (a->type != b->type || a->class != b->class || a->length != b->length) {
        return false;
    }
    for (unsigned i = 0U; i < a->length; i++) {
        if (ascii_lower(a->name[i]) != ascii_lower(b->name[i])) {
            return false;
        }
    }
    return true;
}

static enum proto_parse_status message(struct dns_session *s, const uint8_t *data, uint32_t length,
                                       uint8_t dir, uint64_t tsc)
{
    struct dns_worker *w = s->worker;
    struct dns_message *msg = &w->message;
    if (!dns_message_read(data, length, &w->cfg, msg)) {
        w->stats.malformed++;
        return PROTO_PARSE_REJECT;
    }
    w->stats.messages++;
    bool response = (msg->flags & 0x8000U) != 0U;
    if (!response && msg->question.length != 0U && w->cfg.inspect != NULL) {
        char name[254];
        struct detect_buf buffer;
        bool trunc = dns_name_text(&msg->question, name, w->cfg.qname_limit);
        if (detect_buf_init(&buffer, DNS_QUERY_BUFFER_ID, (const uint8_t *)name, strlen(name),
                            trunc ? DETECT_BUF_F_TRUNCATED : 0U)) {
            w->cfg.inspect(w->cfg.arg, s->flow, &buffer);
        }
    }
    unsigned match = DNS_TXN_MAX, fallback = DNS_TXN_MAX, fallback_count = 0U;
    for (unsigned i = 0U; i < s->count; i++) {
        struct dns_transaction *txn = &s->txn[i];
        if (txn->id == msg->id && (txn->direction != dir) == response &&
            ((txn->flags ^ msg->flags) & 0x7800U) == 0U) {
            if (same_question(&txn->question, &msg->question)) {
                if (match != DNS_TXN_MAX) {
                    w->stats.unpaired++;
                    return PROTO_PARSE_OK;
                }
                match = i;
            } else if (response && msg->question.length == 0U) {
                fallback = i;
                fallback_count++;
            }
        }
    }
    if (response) {
        if (match == DNS_TXN_MAX && fallback_count == 1U) {
            match = fallback;
        }
        if (match == DNS_TXN_MAX) {
            w->stats.unpaired++;
        } else {
            emit_txn(s, match, DNS_COMPLETE, tsc, msg);
        }
    } else if (match != DNS_TXN_MAX) {
        if (s->txn[match].retrans != UINT32_MAX) {
            s->txn[match].retrans++;
        }
    } else {
        if (s->flow->cl2.txn_seq == UINT32_MAX) {
            w->stats.seq_full++;
            return PROTO_PARSE_LIMIT;
        }
        if (s->count == DNS_TXN_MAX) {
            w->stats.evicted++;
            emit_txn(s, oldest(s), DNS_INCOMPLETE, tsc, NULL);
        }
        s->txn[s->count++] = (struct dns_transaction){
            .start = tsc,
            .seq = ++s->flow->cl2.txn_seq,
            .id = msg->id,
            .flags = msg->flags,
            .direction = dir,
            .question = msg->question,
        };
    }
    return PROTO_PARSE_OK;
}

static enum proto_parse_status parse(struct proto_parse_ctx *ctx, const uint8_t *data,
                                     uint32_t length, uint8_t dir)
{
    struct dns_session *s = ctx->session_state;
    if (s == NULL || s == &tcp_unavailable || s->abandoned || s->flow != ctx->flow ||
        ctx->meta == NULL || dir > 1U) {
        return PROTO_PARSE_REJECT;
    }
    uint64_t tsc = ctx->meta->timestamp_tsc;
    expire(s, tsc);
    if (s->transport == DNS_UDP) {
        return message(s, data, length, dir, tsc);
    }
    struct dns_stream *stream = &((struct dns_tcp_session *)s)->stream[dir];
    enum proto_parse_status status = PROTO_PARSE_NEED_MORE;
    for (uint32_t i = 0U; length != 0U && i < PROTO_PARSER_MAX_INPUT; i++) {
        if (stream->prefix_bytes < 2U) {
            stream->expected = (uint16_t)(stream->expected << 8U | *data++);
            stream->prefix_bytes++;
            length--;
            if (stream->prefix_bytes != 2U) {
                continue;
            }
            if (stream->expected < DNS_HEADER_SIZE) {
                s->worker->stats.malformed++;
                session_gap(s, tsc);
                return PROTO_PARSE_REJECT;
            }
        }
        uint32_t take = stream->expected - stream->used;
        if (take <= length && stream->used == 0U) {
            status = message(s, data, take, dir, tsc);
        } else {
            take = RTE_MIN(take, length);
            memcpy(stream->data + stream->used, data, take);
            stream->used += take;
            if (stream->used != stream->expected) {
                return PROTO_PARSE_NEED_MORE;
            }
            status = message(s, stream->data, stream->used, dir, tsc);
        }
        data += take;
        length -= take;
        stream->prefix_bytes = stream->expected = stream->used = 0U;
    }
    return status;
}

static void reset(struct proto_parse_ctx *ctx)
{
    if (ctx != NULL && ctx->meta != NULL) {
        session_gap(ctx->session_state, ctx->meta->timestamp_tsc);
    }
}

static bool probe(enum dns_transport transport, const uint8_t *data, uint32_t length)
{
    if (data == NULL || (transport != DNS_TCP && transport != DNS_UDP)) {
        return false;
    }
    if (transport == DNS_TCP) {
        if (length < DNS_HEADER_SIZE + 2U) {
            return false;
        }
        uint16_t framed = dns_u16(data);
        if (framed < DNS_HEADER_SIZE || framed > length - 2U) {
            return false;
        }
        length = framed;
        data += 2U;
    }
    if (length < DNS_HEADER_SIZE || length > DNS_MESSAGE_MAX ||
        (dns_u16(data + 2U) & 0x0040U) != 0U) {
        return false;
    }
    uint16_t qd = dns_u16(data + 4U);
    if (qd != 0U) {
        return qd <= (length - DNS_HEADER_SIZE) / 5U;
    }
    uint32_t records = (uint32_t)dns_u16(data + 6U) + dns_u16(data + 8U) + dns_u16(data + 10U);
    return records != 0U && records <= (length - DNS_HEADER_SIZE) / 11U;
}

static const struct proto_parser parser = {
    .name = "dns",
    .app_proto_id = DNS_APP_ID,
    .parse = parse,
    .reset = reset,
};

static const struct dns_parser_entry registered = {
    .parser = &parser,
    .probe = probe,
    .session_init = session_init,
    .gap = session_gap,
    .session_free = session_free,
    .buffers = {{"dns.query", DNS_QUERY_BUFFER_ID}},
};

const struct dns_parser_entry *dns_parser_lookup(uint16_t app_id)
{
    return app_id == parser.app_proto_id ? &registered : NULL;
}

static struct dns_session *get_session(struct dns_worker *w, struct dp_flow *flow,
                                       enum dns_transport transport)
{
    if (w == NULL || flow == NULL || (flow->cl2.app_id != 0U && flow->cl2.app_id != DNS_APP_ID)) {
        return NULL;
    }
    struct dns_session *s = flow->cl2.parser_state;
    if (s == NULL) {
        return session_init(w, flow, transport);
    }
    return flow->cl2.app_id == DNS_APP_ID && s != &tcp_unavailable && s->worker == w &&
                   s->transport == transport
               ? s
               : NULL;
}

enum proto_parse_status dns_tcp_stream(struct dns_worker *w, struct dp_flow *flow,
                                       const uint8_t *data, uint32_t length, uint8_t dir,
                                       uint64_t tsc)
{
    if (data == NULL || length == 0U || length > PROTO_PARSER_MAX_INPUT || dir > 1U) {
        return PROTO_PARSE_REJECT;
    }
    struct dns_session *s = get_session(w, flow, DNS_TCP);
    if (s == NULL) {
        return PROTO_PARSE_LIMIT;
    }
    struct pkt_meta meta = {.timestamp_tsc = tsc};
    struct proto_parse_ctx ctx = {.flow = flow, .meta = &meta, .session_state = s};
    return proto_parser_run(&parser, &ctx, data, length, dir);
}

void dns_tcp_gap(struct dns_worker *w, struct dp_flow *flow, uint64_t tsc)
{
    session_gap(get_session(w, flow, DNS_TCP), tsc);
}

void dns_flow_close(struct dns_worker *w, struct dp_flow *flow, uint64_t tsc)
{
    if (flow == NULL || flow->cl2.app_id != DNS_APP_ID) {
        return;
    }
    struct dns_session *s = flow->cl2.parser_state;
    if (s == &tcp_unavailable) {
        flow->cl2.parser_state = NULL;
    } else if (s != NULL && s->worker == w) {
        session_free(s, tsc);
    }
}

static uint16_t stage_process(struct dp_stage_ctx *ctx, struct rte_mbuf **packets, uint16_t count,
                              uint8_t *next)
{
    struct dns_worker *w = ctx->user_data;
    for (uint16_t i = 0U; i < count; i++) {
        next[i] = DP_NEXT_CONTINUE;
        struct pkt_meta *meta = pkt_meta_from_mbuf(packets[i]);
        if (meta->key.l4_proto != DNS_UDP || meta->flow == NULL || meta->direction > 1U ||
            (meta->flags & (PKT_META_F_TRUNCATED | PKT_META_F_FRAGMENT)) != 0U ||
            (meta->app_proto_id != DNS_APP_ID && meta->key.src_port != rte_cpu_to_be_16(53U) &&
             meta->key.dst_port != rte_cpu_to_be_16(53U))) {
            continue;
        }
        if (meta->payload_length < DNS_HEADER_SIZE || meta->payload_length > DNS_MESSAGE_MAX ||
            packets[i]->nb_segs > DNS_STAGE_MAX_MBUF_SEGS) {
            w->stats.malformed++;
            continue;
        }
        const uint8_t *data = rte_pktmbuf_read(packets[i], meta->payload_offset,
                                               meta->payload_length, w->udp_scratch);
        if (data == NULL) {
            w->stats.malformed++;
            continue;
        }
        struct dns_session *s = get_session(w, meta->flow, DNS_UDP);
        if (s != NULL) {
            struct proto_parse_ctx parse_ctx = {
                .flow = meta->flow, .meta = meta, .session_state = s};
            (void)proto_parser_run(&parser, &parse_ctx, data, meta->payload_length,
                                   meta->direction);
        }
    }
    return count;
}

static int stage_init(struct dp_stage_ctx *ctx)
{
    return ctx != NULL && ctx->user_data != NULL ? 0 : -1;
}

static void stage_timer(struct dp_stage_ctx *ctx, uint64_t tsc)
{
    dns_worker_timer(ctx->user_data, tsc);
}

const struct dp_stage dp_dns_stage = {
    .name = "dns",
    .init = stage_init,
    .process = stage_process,
    .timer = stage_timer,
    .flags = DP_STAGE_F_FLOW_WRITE | DP_STAGE_F_MULTI_INSTANCE,
};
