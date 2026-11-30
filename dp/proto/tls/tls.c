#include <rte_mempool.h>

#include "tls_internal.h"

#define TLS_RECORD_PLAIN_MAX 16384U
#define TLS_RECORD_CIPHER_MAX (TLS_RECORD_PLAIN_MAX + 2048U)

enum content { CHANGE_CIPHER = 20, ALERT = 21, HANDSHAKE = 22, APPLICATION = 23, HEARTBEAT = 24 };
enum alert_level { ALERT_WARNING = 1, ALERT_FATAL = 2 };

static uint16_t capped(uint16_t n, uint16_t max) { return !n || n > max ? max : n; }

static void stream_init(struct tls_stream *stream)
{
    stream->record_left = stream->message_left = stream->used = 0;
    memset(stream->record_header, 0, sizeof(stream->record_header));
    memset(stream->message_header, 0, sizeof(stream->message_header));
    memset(stream->alert, 0, sizeof(stream->alert));
    stream->rh_used = stream->mh_used = stream->content = stream->alert_used = 0;
    stream->ccs = stream->finished = false;
}

void tls_session_init(struct tls_session *s, const struct tls_limits *limits,
                      struct tls_stats *stats, tls_emit_fn emit, void *arg)
{
    s->now_ns = 0;
    s->sequence = 0;
    s->client_dir = 0;
    s->active = s->have_server = s->retry = s->stopped = false;
    memset(s->session_id, 0, sizeof(s->session_id));
    s->session_id_len = 0;
    for (size_t i = 0; i < 2; ++i) {
        stream_init(&s->stream[i]);
    }
    memset(&s->record, 0, sizeof(s->record));
    s->stats = stats;
    s->emit = emit;
    s->arg = arg;
    const struct tls_limits l = limits ? *limits : (struct tls_limits){0};
    s->limits = (struct tls_limits){
        .sni = capped(l.sni, 253),
        .alpn_entries = capped(l.alpn_entries, TLS_ALPN_MAX),
        .alpn_bytes = capped(l.alpn_bytes, TLS_TEXT_MAX),
        .name = capped(l.name, TLS_NAME_MAX),
        .serial = capped(l.serial, 256),
        .san_entries = capped(l.san_entries, TLS_SAN_MAX),
        .san_bytes = capped(l.san_bytes, TLS_TEXT_MAX),
    };
}

void tls_session_time(struct tls_session *s, uint64_t utc_ns) { s->now_ns = utc_ns; }

static void output(struct tls_session *s, enum tls_txn_state state, enum tls_result result)
{
    if (!s->active) {
        return;
    }
    s->active = false;
    s->record.end_ns = s->now_ns;
    s->record.txn_state = state;
    s->record.result = result;
    bool ok = s->emit && s->emit(s->arg, &s->record);
    if (s->stats) {
        tls_stat(&s->stats->emitted);
        if (!ok) {
            tls_stat(&s->stats->output_dropped);
        }
    }
}

void tls_session_end(struct tls_session *s, bool timeout)
{
    output(s, timeout ? TLS_TIMEOUT : TLS_INCOMPLETE, TLS_UNFINISHED);
    s->stopped = true;
}

static void gap(struct tls_session *s)
{
    output(s, TLS_GAP, TLS_UNFINISHED);
    s->stopped = true;
}

static struct tls_session *pool_init(struct rte_mempool *pool, const struct tls_limits *limits,
                                     struct tls_stats *stats, tls_emit_fn emit, void *arg)
{
    void *entry;
    if (!pool || pool->elt_size < sizeof(struct tls_session) ||
        rte_mempool_get(pool, &entry) != 0) {
        if (stats) {
            tls_stat(&stats->pool_full);
        }
        return NULL;
    }
    tls_session_init(entry, limits, stats, emit, arg);
    return entry;
}

static void pool_free(struct rte_mempool *pool, struct tls_session *s, bool timeout)
{
    if (pool && s) {
        tls_session_end(s, timeout);
        rte_mempool_put(pool, s);
    }
}

static enum proto_parse_status probe(const uint8_t *data, uint32_t n)
{
    if ((!data && n) || (n && data[0] != HANDSHAKE) || (n >= 2 && data[1] != 3) ||
        (n >= 3 && data[2] > 3)) {
        return PROTO_PARSE_REJECT;
    }
    if (n < 5) {
        return PROTO_PARSE_NEED_MORE;
    }
    const uint32_t length = tls_be(data + 3, 2);
    if (!length || length > TLS_RECORD_PLAIN_MAX || (n >= 6 && data[5] != 1 && data[5] != 2)) {
        return PROTO_PARSE_REJECT;
    }
    return n >= 6 ? PROTO_PARSE_OK : PROTO_PARSE_NEED_MORE;
}

static bool begin(struct tls_session *s, uint8_t dir)
{
    if (s->sequence == UINT32_MAX) {
        return false;
    }
    if (s->active) {
        if (s->stats) {
            tls_stat(&s->stats->evicted);
        }
        output(s, TLS_INCOMPLETE, TLS_UNFINISHED);
    }
    memset(&s->record, 0, sizeof(s->record));
    s->record.txn_seq = ++s->sequence;
    s->record.start_ns = s->now_ns;
    s->client_dir = dir;
    s->have_server = s->retry = false;
    s->session_id_len = 0;
    s->active = true;
    for (size_t i = 0; i < 2; ++i) {
        s->stream[i].finished = false;
    }
    return true;
}

static enum proto_parse_status on_message(struct tls_session *s, struct tls_stream *r, uint8_t dir)
{
    const uint8_t type = r->message_header[0];
    struct tls_bytes msg = {r->body, r->used};
    bool retry;
    switch (type) {
    case 1:
        s->retry = false;
        return tls_hello(s, msg, true, &retry);
    case 2:
        if (dir == s->client_dir || s->have_server) {
            return PROTO_PARSE_REJECT;
        }
        {
            enum proto_parse_status status = tls_hello(s, msg, false, &retry);
            if (status == PROTO_PARSE_OK) {
                s->retry = retry;
                s->have_server = !retry;
            }
            return status;
        }
    case 11:
        if (s->active && s->have_server && dir != s->client_dir &&
            (s->record.cert.present || !tls_certificate(s, msg))) {
            return PROTO_PARSE_REJECT;
        }
        break;
    default:
        break;
    }
    return PROTO_PARSE_OK;
}

static enum proto_parse_status on_handshake(struct tls_session *s, struct tls_stream *r,
                                            struct tls_bytes in, uint8_t dir)
{
    while (in.n) {
        if (r->mh_used < sizeof(r->message_header)) {
            size_t n = sizeof(r->message_header) - r->mh_used;
            n = n > in.n ? in.n : n;
            memcpy(r->message_header + r->mh_used, in.p, n);
            r->mh_used += n;
            (void)tls_take(&in, n, NULL);
            if (r->mh_used < sizeof(r->message_header)) {
                break;
            }
            const uint8_t type = r->message_header[0];
            if (type == 2 && s->active && (dir == s->client_dir || s->have_server)) {
                return PROTO_PARSE_REJECT;
            }
            if ((type == 1 && !(s->active && s->retry && dir == s->client_dir) && !begin(s, dir)) ||
                (type == 2 && !s->active && !begin(s, dir ^ 1U))) {
                return PROTO_PARSE_LIMIT;
            }
            r->message_left = tls_be(r->message_header + 1, 3);
            if (r->message_left > TLS_HANDSHAKE_MAX) {
                return PROTO_PARSE_LIMIT;
            }
            r->used = 0;
        }
        size_t n = r->message_left > in.n ? in.n : r->message_left;
        const uint8_t type = r->message_header[0];
        if (type == 1 || type == 2 ||
            (type == 11 && !s->record.cert.present && dir != s->client_dir)) {
            memcpy(r->body + r->used, in.p, n);
        }
        (void)tls_take(&in, n, NULL);
        r->message_left -= n;
        r->used += n;
        if (!r->message_left) {
            enum proto_parse_status status = on_message(s, r, dir);
            r->mh_used = 0;
            if (status != PROTO_PARSE_OK) {
                return status;
            }
        }
    }
    return PROTO_PARSE_OK;
}

static enum proto_parse_status on_payload(struct tls_session *s, struct tls_stream *r,
                                          struct tls_bytes in, uint8_t dir)
{
    if (r->content == HANDSHAKE && !r->ccs) {
        return on_handshake(s, r, in, dir);
    }
    if (r->content == CHANGE_CIPHER) {
        return in.n == 1 && in.p[0] == 1 ? PROTO_PARSE_OK : PROTO_PARSE_REJECT;
    }
    if (r->content == ALERT && !r->ccs) {
        if (in.n > sizeof(r->alert) - r->alert_used) {
            return PROTO_PARSE_REJECT;
        }
        memcpy(r->alert + r->alert_used, in.p, in.n);
        r->alert_used += in.n;
        if (r->alert[0] != ALERT_WARNING && r->alert[0] != ALERT_FATAL) {
            return PROTO_PARSE_REJECT;
        }
    }
    return PROTO_PARSE_OK;
}

static void on_record_end(struct tls_session *s, struct tls_stream *r)
{
    if (r->content == ALERT && !r->ccs) {
        if (s->active && r->alert[0] == ALERT_FATAL) {
            s->record.alert = r->alert[1];
            output(s, TLS_COMPLETE, TLS_ALERT);
        }
    } else if (r->content == CHANGE_CIPHER && s->have_server && s->record.version < 0x0304) {
        r->ccs = true;
    } else if (s->active && s->have_server &&
               ((r->content == APPLICATION && s->record.version >= 0x0304 &&
                 (r != &s->stream[s->client_dir] || s->stream[s->client_dir ^ 1U].finished)) ||
                (r->content == HANDSHAKE && r->ccs))) {
        if (r->content == HANDSHAKE && r != &s->stream[s->client_dir] && !s->record.cert.present &&
            !s->stream[s->client_dir].finished) {
            s->record.resumed = true;
        }
        r->finished = true;
        if (s->stream[0].finished && s->stream[1].finished) {
            output(s, TLS_COMPLETE, TLS_OK);
        }
    }
}

static enum proto_parse_status record_header(struct tls_stream *r)
{
    r->content = r->record_header[0];
    r->record_left = tls_be(r->record_header + 3, 2);
    r->alert_used = 0;
    if (r->record_header[1] != 3 || r->record_header[2] > 3 || r->content < CHANGE_CIPHER ||
        r->content > HEARTBEAT || (!r->record_left && r->content != APPLICATION) ||
        (r->mh_used && r->content != HANDSHAKE) ||
        (r->content == CHANGE_CIPHER && r->record_left != 1) ||
        (r->content == ALERT && !r->ccs && r->record_left != 2)) {
        return PROTO_PARSE_REJECT;
    }
    return r->record_left > ((r->content == APPLICATION || r->ccs) ? TLS_RECORD_CIPHER_MAX
                                                                   : TLS_RECORD_PLAIN_MAX)
               ? PROTO_PARSE_LIMIT
               : PROTO_PARSE_OK;
}

static enum proto_parse_status feed(struct tls_session *s, struct tls_bytes in, uint8_t dir)
{
    struct tls_stream *r = &s->stream[dir];
    while (in.n) {
        if (r->rh_used < sizeof(r->record_header)) {
            size_t n = sizeof(r->record_header) - r->rh_used;
            n = n > in.n ? in.n : n;
            memcpy(r->record_header + r->rh_used, in.p, n);
            r->rh_used += n;
            (void)tls_take(&in, n, NULL);
            if (r->rh_used < sizeof(r->record_header)) {
                break;
            }
            enum proto_parse_status status = record_header(r);
            if (status != PROTO_PARSE_OK) {
                return status;
            }
        }
        size_t n = r->record_left > in.n ? in.n : r->record_left;
        if (n) {
            enum proto_parse_status status = on_payload(s, r, (struct tls_bytes){in.p, n}, dir);
            if (status != PROTO_PARSE_OK) {
                return status;
            }
            (void)tls_take(&in, n, NULL);
            r->record_left -= n;
        }
        if (!r->record_left) {
            if (r->content != APPLICATION || tls_be(r->record_header + 3, 2) != 0) {
                on_record_end(s, r);
            }
            r->rh_used = 0;
        }
    }
    return r->rh_used || r->mh_used ? PROTO_PARSE_NEED_MORE : PROTO_PARSE_OK;
}

static enum proto_parse_status parse(struct proto_parse_ctx *ctx, const uint8_t *data,
                                     uint32_t length, uint8_t dir)
{
    if (!ctx || !ctx->session_state || (!data && length) || dir > 1) {
        return PROTO_PARSE_REJECT;
    }
    struct tls_session *s = ctx->session_state;
    if (s->stopped) {
        return PROTO_PARSE_REJECT;
    }
    enum proto_parse_status status = length > PROTO_PARSER_MAX_INPUT
                                         ? PROTO_PARSE_LIMIT
                                         : feed(s, (struct tls_bytes){data, length}, dir);
    if (status == PROTO_PARSE_REJECT || status == PROTO_PARSE_LIMIT) {
        if (s->stats) {
            tls_stat(status == PROTO_PARSE_LIMIT ? &s->stats->limit : &s->stats->malformed);
        }
        tls_session_end(s, false);
    }
    if (ctx->flow) {
        ctx->flow->cl2.txn_seq = s->sequence;
    }
    return status;
}

static void reset(struct proto_parse_ctx *ctx)
{
    if (ctx && ctx->session_state) {
        gap(ctx->session_state);
    }
}

static const struct proto_parser tls_parser = {.name = "tls", .parse = parse, .reset = reset};
static const char *const names[TLS_BUF_COUNT] = {
    "tls.sni",          "tls.ja3",         "tls.ja3s",      "tls.ja4",
    "tls.cert_subject", "tls.cert_issuer", "tls.cert_sha1", "tls.cert_sha256",
};

const struct tls_parser_entry tls_parser_registry[] = {
    {&tls_parser, probe, pool_init, gap, pool_free, names},
};

const size_t tls_parser_registry_count =
    sizeof(tls_parser_registry) / sizeof(tls_parser_registry[0]);

bool tls_detect_buffer(const struct tls_record *r, enum tls_buffer which, struct detect_buf *buffer)
{
    if (!r) {
        return false;
    }
    const char *text;
    bool cut = false;
    switch (which) {
    case TLS_BUF_SNI:
        return r->sni.len && detect_buf_init(buffer, which + 1, r->sni.data, r->sni.len,
                                             r->sni_cut ? DETECT_BUF_F_TRUNCATED : 0);
    case TLS_BUF_JA3:
        text = r->ja3;
        break;
    case TLS_BUF_JA3S:
        text = r->ja3s;
        break;
    case TLS_BUF_JA4:
        text = r->ja4;
        break;
    case TLS_BUF_SUBJECT:
        if (!r->cert.present) {
            return false;
        }
        text = r->cert.subject;
        cut = r->cert.subject_cut;
        break;
    case TLS_BUF_ISSUER:
        if (!r->cert.present) {
            return false;
        }
        text = r->cert.issuer;
        cut = r->cert.issuer_cut;
        break;
    case TLS_BUF_SHA1:
        text = r->cert.present ? r->cert.sha1 : "";
        break;
    case TLS_BUF_SHA256:
        text = r->cert.present ? r->cert.sha256 : "";
        break;
    default:
        return false;
    }
    return *text && detect_buf_init(buffer, which + 1, (const uint8_t *)text, strlen(text),
                                    cut ? DETECT_BUF_F_TRUNCATED : 0);
}
