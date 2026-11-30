/* author : devin_ai */
#include <rte_mempool.h>

#include "quic_internal.h"

/* 已定位的长首部包 / Located long-header packet. */
struct long_packet {
    struct tls_bytes dcid;
    size_t pn_offset, total;
    uint8_t type;
};

static bool varint(struct tls_bytes *in, uint64_t *out)
{
    if (!in->n) {
        return false;
    }
    struct tls_bytes bytes;
    if (!tls_take(in, 1U << (in->p[0] >> 6), &bytes)) {
        return false;
    }
    *out = bytes.p[0] & 0x3fU;
    for (size_t i = 1; i < bytes.n; ++i) {
        *out = (*out << 8) | bytes.p[i];
    }
    return true;
}

static bool long_header(struct tls_bytes in, struct long_packet *packet)
{
    size_t total = in.n;
    struct tls_bytes prefix, scid;
    uint64_t len;
    if (!tls_take(&in, 5, &prefix) || (prefix.p[0] & 0xc0U) != 0xc0U ||
        tls_be(prefix.p + 1, 4) != QUIC_V1 || !tls_vec(&in, 1, &packet->dcid) ||
        !tls_vec(&in, 1, &scid) || packet->dcid.n > QUIC_CID_MAX || scid.n > QUIC_CID_MAX) {
        return false;
    }
    packet->type = (prefix.p[0] >> 4) & 3U;
    if (packet->type == 3) {
        return false;
    }
    if (!packet->type && (!varint(&in, &len) || len > in.n || !tls_take(&in, (size_t)len, NULL))) {
        return false;
    }
    if (!varint(&in, &len) || len > in.n || len < 4 + QUIC_TAG_LEN) {
        return false;
    }
    packet->pn_offset = total - in.n;
    packet->total = packet->pn_offset + (size_t)len;
    return true;
}

static enum proto_parse_status probe(const uint8_t *data, uint32_t length)
{
    if (length > QUIC_DATAGRAM_MAX) {
        return PROTO_PARSE_LIMIT;
    }
    struct long_packet packet;
    return data && long_header((struct tls_bytes){data, length}, &packet) && !packet.type
               ? PROTO_PARSE_OK
               : PROTO_PARSE_REJECT;
}

static uint16_t capped(uint16_t n, uint16_t max) { return !n || n > max ? max : n; }

void quic_session_init(struct quic_session *s, struct quic_worker *worker,
                       const struct tls_limits *limits, struct tls_stats *stats, quic_emit_fn emit,
                       void *arg)
{
    s->worker = worker;
    s->stats = stats;
    s->emit = emit;
    s->arg = arg;
    s->now_ns = 0;
    s->contiguous = 0;
    s->have_keys = s->active = s->stopped = s->have_pn[0] = s->have_pn[1] = false;
    const struct tls_limits l = limits ? *limits : (struct tls_limits){0};
    s->limits = (struct tls_limits){.sni = capped(l.sni, 253),
                                    .alpn_entries = capped(l.alpn_entries, TLS_ALPN_MAX),
                                    .alpn_bytes = capped(l.alpn_bytes, TLS_TEXT_MAX)};
    memset(&s->record, 0, sizeof(s->record));
    memset(s->present, 0, sizeof(s->present));
}

void quic_session_time(struct quic_session *s, uint64_t utc_ns) { s->now_ns = utc_ns; }

static void finish(struct quic_session *s, enum tls_txn_state state)
{
    s->stopped = true;
    if (!s->active) {
        return;
    }
    s->active = false;
    s->record.end_ns = s->now_ns;
    s->record.txn_state = state;
    bool ok = s->emit && s->emit(s->arg, &s->record);
    if (s->stats) {
        tls_stat(&s->stats->emitted);
        if (!ok) {
            tls_stat(&s->stats->output_dropped);
        }
    }
}

void quic_session_end(struct quic_session *s, bool timeout)
{
    finish(s, timeout ? TLS_TIMEOUT : TLS_INCOMPLETE);
}

static void reset(struct proto_parse_ctx *ctx)
{
    if (ctx && ctx->session_state) {
        finish(ctx->session_state, TLS_GAP);
    }
}

static struct quic_session *pool_init(struct rte_mempool *pool, struct quic_worker *worker,
                                      const struct tls_limits *limits, struct tls_stats *stats,
                                      quic_emit_fn emit, void *arg)
{
    void *entry;
    if (!worker || !pool || pool->elt_size < sizeof(struct quic_session) ||
        rte_mempool_get(pool, &entry) != 0) {
        if (stats) {
            tls_stat(&stats->pool_full);
        }
        return NULL;
    }
    quic_session_init(entry, worker, limits, stats, emit, arg);
    return entry;
}

static void pool_free(struct rte_mempool *pool, struct quic_session *s, bool timeout)
{
    if (pool && s) {
        quic_session_end(s, timeout);
        rte_mempool_put(pool, s);
    }
}

static bool present(const struct quic_session *s, size_t i)
{
    return (s->present[i / 8] & (1U << (i % 8))) != 0;
}

static enum proto_parse_status insert(struct quic_session *s, uint64_t offset,
                                      struct tls_bytes data)
{
    if (offset > sizeof(s->crypto) || data.n > sizeof(s->crypto) - offset) {
        return PROTO_PARSE_LIMIT;
    }
    for (size_t j = 0; j < data.n; ++j) {
        size_t i = (size_t)offset + j;
        if (present(s, i) && s->crypto[i] != data.p[j]) {
            return PROTO_PARSE_REJECT;
        }
        s->crypto[i] = data.p[j];
        s->present[i / 8] |= (uint8_t)(1U << (i % 8));
    }
    while (s->contiguous < sizeof(s->crypto) && present(s, s->contiguous)) {
        ++s->contiguous;
    }
    return PROTO_PARSE_OK;
}

static bool ack(struct tls_bytes *in, bool ecn)
{
    uint64_t low, ignored, ranges, range, gap;
    if (!varint(in, &low) || !varint(in, &ignored) || !varint(in, &ranges) || !varint(in, &range) ||
        range > low || ranges > in->n / 2) {
        return false;
    }
    low -= range;
    for (uint64_t i = 0; i < ranges; ++i) {
        if (!varint(in, &gap) || !varint(in, &range) || low < gap + 2 || range > low - gap - 2) {
            return false;
        }
        low -= gap + 2 + range;
    }
    return !ecn || (varint(in, &ignored) && varint(in, &ignored) && varint(in, &ignored));
}

enum proto_parse_status quic_frames(struct quic_session *s, struct tls_bytes plain, bool client)
{
    bool closed = false;
    while (plain.n) {
        struct tls_bytes body;
        uint64_t type, offset, len;
        if (!varint(&plain, &type)) {
            return PROTO_PARSE_REJECT;
        }
        switch (type) {
        case 0: /* PADDING */
        case 1: /* PING */
            break;
        case 2:
        case 3:
            if (!ack(&plain, type == 3)) {
                return PROTO_PARSE_REJECT;
            }
            break;
        case 6: /* CRYPTO */
            if (!varint(&plain, &offset) || !varint(&plain, &len) || len > plain.n ||
                !tls_take(&plain, (size_t)len, &body)) {
                return PROTO_PARSE_REJECT;
            }
            if (client && len) {
                enum proto_parse_status status = insert(s, offset, body);
                if (status != PROTO_PARSE_OK) {
                    return status;
                }
            }
            break;
        case 0x1c: /* CONNECTION_CLOSE */
            if (!varint(&plain, &offset) || !varint(&plain, &offset) || !varint(&plain, &len) ||
                len > plain.n || !tls_take(&plain, (size_t)len, NULL)) {
                return PROTO_PARSE_REJECT;
            }
            closed = true;
            break;
        default:
            return PROTO_PARSE_REJECT;
        }
    }
    if (client && s->contiguous >= 4) {
        size_t len = tls_be(s->crypto + 1, 3);
        if (s->crypto[0] != 1) {
            return PROTO_PARSE_REJECT;
        }
        if (len > TLS_HANDSHAKE_MAX) {
            return PROTO_PARSE_LIMIT;
        }
        if (s->contiguous >= len + 4) {
            struct quic_record *r = &s->record;
            enum proto_parse_status status = tls_client_hello_metadata(
                (struct tls_bytes){s->crypto + 4, len}, &s->limits, &r->sni, &r->sni_cut, r->alpn,
                &r->alpn_count, &r->alpn_cut);
            if (status == PROTO_PARSE_OK) {
                finish(s, TLS_COMPLETE);
            }
            return status;
        }
    }
    if (closed) {
        finish(s, TLS_INCOMPLETE);
        return PROTO_PARSE_OK;
    }
    return PROTO_PARSE_NEED_MORE;
}

static enum proto_parse_status initial(struct quic_session *s, struct tls_bytes packet,
                                       const struct long_packet *header, uint8_t dir)
{
    const bool client = dir == PKT_DIR_C2S;
    struct quic_keys candidate[2];
    const struct quic_keys *keys = s->keys;
    if (!s->have_keys) {
        if (!client) {
            return PROTO_PARSE_NEED_MORE;
        }
        quic_initial_keys(header->dcid, candidate);
        keys = candidate;
    }

    const uint64_t expected = s->have_pn[dir] ? s->largest_pn[dir] + 1 : 0;
    uint64_t pn;
    struct tls_bytes plain;
    if (!quic_open(s->worker, &keys[dir], packet, header->pn_offset, expected, &pn, &plain)) {
        return PROTO_PARSE_REJECT;
    }
    if (!s->have_keys) {
        memcpy(s->keys, candidate, sizeof(s->keys));
        s->have_keys = s->active = true;
        s->record.version = QUIC_V1;
        s->record.txn_seq = 1;
        s->record.start_ns = s->now_ns;
    }
    if (!s->have_pn[dir] || pn > s->largest_pn[dir]) {
        s->largest_pn[dir] = pn;
        s->have_pn[dir] = true;
    }
    enum proto_parse_status status = quic_frames(s, plain, client);
    if (status == PROTO_PARSE_LIMIT || status == PROTO_PARSE_REJECT) {
        finish(s, TLS_INCOMPLETE);
    }
    return status;
}

static enum proto_parse_status parse(struct proto_parse_ctx *ctx, const uint8_t *data,
                                     uint32_t length, uint8_t dir)
{
    if (!ctx || !ctx->session_state || !data || !length || dir > 1) {
        return PROTO_PARSE_REJECT;
    }
    struct quic_session *s = ctx->session_state;
    if (!s->worker) {
        return PROTO_PARSE_REJECT;
    }
    if (s->stopped) {
        return PROTO_PARSE_OK;
    }
    enum proto_parse_status status = PROTO_PARSE_LIMIT;
    if (length <= QUIC_DATAGRAM_MAX) {
        struct tls_bytes in = {data, length};
        status = PROTO_PARSE_NEED_MORE;
        while (in.n && !s->stopped) {
            struct long_packet header;
            struct tls_bytes packet;
            if (!long_header(in, &header)) {
                if (in.n == length && !s->have_keys) {
                    status = PROTO_PARSE_REJECT;
                }
                break;
            }
            (void)tls_take(&in, header.total, &packet);
            if (!header.type) {
                status = initial(s, packet, &header, dir);
            }
        }
    }
    if (s->stats && (status == PROTO_PARSE_REJECT || status == PROTO_PARSE_LIMIT)) {
        tls_stat(status == PROTO_PARSE_LIMIT ? &s->stats->limit : &s->stats->malformed);
    }
    if (ctx->flow && s->record.txn_seq) {
        ctx->flow->cl2.txn_seq = s->record.txn_seq;
    }
    return status;
}

static const struct proto_parser parser = {.name = "quic", .parse = parse, .reset = reset};

const struct quic_parser_entry quic_parser_registry[] = {
    {&parser, probe, pool_init, pool_free, "quic.sni"},
};
const size_t quic_parser_registry_count =
    sizeof(quic_parser_registry) / sizeof(quic_parser_registry[0]);

bool quic_detect_sni(const struct quic_record *r, struct detect_buf *buffer)
{
    return r && r->sni.len &&
           detect_buf_init(buffer, 1, r->sni.data, r->sni.len,
                           r->sni_cut ? DETECT_BUF_F_TRUNCATED : 0);
}
