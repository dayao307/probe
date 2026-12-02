#include "ftp_int.h"

#include <stdio.h>
#include <string.h>

#include <rte_byteorder.h>
#include <rte_malloc.h>

#define FTP_FILE_LIMIT (50U * 1024U * 1024U)

void ftp_config_default(struct ftp_config *cfg, uint64_t hz)
{
    *cfg = (struct ftp_config){
        .sessions = 64U,
        .tsc_hz = hz,
        .expect_ttl = hz <= UINT64_MAX / 30U ? hz * 30U : UINT64_MAX,
        .file_limit = FTP_FILE_LIMIT,
        .user_limit = FTP_USER_MAX,
        .name_limit = FTP_NAME_MAX,
        .arg_limit = FTP_ARG_MAX,
    };
}

struct ftp_worker *ftp_worker_create(const struct ftp_config *cfg, struct ftp_expect_table *t)
{
    if (cfg == NULL || cfg->sessions == 0U || cfg->sessions > 65536U || cfg->tsc_hz == 0U ||
        cfg->expect_ttl == 0U || cfg->name_limit > FTP_NAME_MAX || cfg->arg_limit > FTP_ARG_MAX ||
        cfg->user_limit > FTP_USER_MAX) {
        return NULL;
    }
    struct ftp_worker *w = rte_zmalloc("ftp-worker", sizeof(*w), RTE_CACHE_LINE_SIZE);
    if (w == NULL) {
        return NULL;
    }
    w->cfg = *cfg;
    w->table = t;
    static _Atomic uint32_t pool_id;
    char name[RTE_MEMPOOL_NAMESIZE];
    const uint32_t id = atomic_fetch_add_explicit(&pool_id, 1U, memory_order_relaxed);
    (void)snprintf(name, sizeof(name), "ftp_%u", id);
    w->pool =
        rte_mempool_create(name, cfg->sessions, sizeof(struct ftp_session), 0U, 0U, NULL, NULL,
                           NULL, NULL, SOCKET_ID_ANY, RTE_MEMPOOL_F_SP_PUT | RTE_MEMPOOL_F_SC_GET);
    if (w->pool == NULL) {
        rte_free(w);
        return NULL;
    }
    return w;
}

void ftp_worker_destroy(struct ftp_worker *w)
{
    if (w != NULL) {
        rte_mempool_free(w->pool);
        rte_free(w);
    }
}

const struct ftp_stats *ftp_worker_stats(const struct ftp_worker *w) { return &w->stats; }

size_t ftp_session_size(void) { return sizeof(struct ftp_session); }

struct ftp_text ftp_copy(uint8_t *out, uint16_t cap, const uint8_t *input, uint32_t n)
{
    const uint16_t len = n > cap ? cap : (uint16_t)n;
    if (len != 0U) {
        memcpy(out, input, len);
    }
    return (struct ftp_text){len, n > cap};
}

static uint8_t upper(uint8_t c) { return c >= 'a' && c <= 'z' ? c - ('a' - 'A') : c; }

bool ftp_word(const uint8_t *text, uint32_t n, const char *word)
{
    if (strlen(word) != n) {
        return false;
    }
    for (uint32_t i = 0U; i < n; ++i) {
        if (upper(text[i]) != (uint8_t)word[i]) {
            return false;
        }
    }
    return true;
}

uint16_t ftp_number(const uint8_t *p, uint32_t len)
{
    uint32_t n = 0U;
    if (len == 0U || len > 5U) {
        return 0U;
    }
    for (uint32_t i = 0U; i < len; ++i) {
        if (p[i] < '0' || p[i] > '9') {
            return 0U;
        }
        n = n * 10U + p[i] - '0';
    }
    return n <= UINT16_MAX ? (uint16_t)n : 0U;
}

uint64_t ftp_elapsed(const struct ftp_worker *w, uint64_t start, uint64_t end)
{
    return end > start ? (uint64_t)((__uint128_t)(end - start) * 1000U / w->cfg.tsc_hz) : 0U;
}

void ftp_emit(struct ftp_worker *w, const struct ftp_record *r)
{
    if (w->cfg.emit != NULL && !w->cfg.emit(w->cfg.arg, r)) {
        w->stats.event_drop++;
    }
}

void ftp_inspect(struct ftp_session *s, uint8_t dir, uint16_t id, const uint8_t *data, uint32_t len,
                 bool truncated)
{
    struct detect_buf buffer;
    if (len != 0U && s->worker->cfg.inspect != NULL &&
        detect_buf_init(&buffer, id, data, len, truncated ? DETECT_BUF_F_TRUNCATED : 0U)) {
        s->worker->cfg.inspect(s->worker->cfg.arg, s->flow, dir, &buffer);
    }
}

void ftp_file_data(struct ftp_session *s, uint8_t dir, const uint8_t *bytes, uint32_t len)
{
    struct ftp_data *d = &s->u.data;
    struct ftp_transfer *t = &d->transfer;
    struct ftp_config *cfg = &s->worker->cfg;
    const uint64_t size = t->record.file_size;
    const uint64_t limit =
        cfg->file_limit < UINT64_MAX - t->offset ? cfg->file_limit : UINT64_MAX - t->offset;
    const uint64_t avail = size < limit ? limit - size : 0U;
    const uint32_t n = avail < len ? (uint32_t)avail : len;
    t->record.file_size = UINT64_MAX - size < len ? UINT64_MAX : size + len;
    ftp_inspect(s, dir, FTP_BUF_DATA, bytes, len, false);
    if (!d->capped && n < len) {
        d->capped = true;
        s->worker->stats.file_limit++;
    }
    if (cfg->file == NULL) {
        return;
    }
    if (!d->opened) {
        d->opened = true;
        const struct ftp_file start = {
            .action = FTP_FILE_BEGIN, .record = &t->record, .offset = t->offset};
        cfg->file(cfg->arg, &start);
    }
    if (n != 0U) {
        const struct ftp_file chunk = {.action = FTP_FILE_DATA,
                                       .record = &t->record,
                                       .data = bytes,
                                       .offset = t->offset + size,
                                       .length = n};
        cfg->file(cfg->arg, &chunk);
    }
}

void ftp_file_end(struct ftp_session *s, enum ftp_state state)
{
    struct ftp_data *d = &s->u.data;
    if (d->opened) {
        d->opened = false;
        const uint64_t written =
            RTE_MIN(d->transfer.record.file_size,
                    RTE_MIN(s->worker->cfg.file_limit, UINT64_MAX - d->transfer.offset));
        const struct ftp_file end = {.action = FTP_FILE_END,
                                     .record = &d->transfer.record,
                                     .offset = d->transfer.offset + written,
                                     .state = state == FTP_COMPLETE && d->capped ? FTP_INCOMPLETE
                                                                                 : state};
        s->worker->cfg.file(s->worker->cfg.arg, &end);
    }
}

struct ftp_session *ftp_session_init(struct ftp_worker *w, struct dp_flow *flow, enum ftp_kind kind,
                                     const struct pkt_meta *meta, const uint8_t *data, uint32_t len)
{
    if (w == NULL || flow == NULL || meta == NULL || (unsigned)kind > TFTP_DATA ||
        (data == NULL && len != 0U) || len > PROTO_PARSER_MAX_INPUT ||
        ((kind == FTP_CONTROL || kind == FTP_DATA) ? meta->key.l4_proto != 6U
                                                   : meta->key.l4_proto != 17U)) {
        return NULL;
    }
    if (flow->cl2.parser_state != NULL) {
        return NULL;
    }
    uint8_t dir = meta->direction;
    struct ftp_route peers;
    if (!ftp_peers(&meta->key, dir, &peers)) {
        return NULL;
    }
    struct ftp_session *s;
    if (rte_mempool_get(w->pool, (void **)&s) != 0) {
        w->stats.session_full++;
        return NULL;
    }
    s->worker = w;
    s->flow = flow;
    s->kind = kind;
    s->stopped = false;
    if (kind == FTP_DATA || kind == TFTP_DATA) {
        s->u.data = (struct ftp_data){.next_block = 1U};
        s->u.data.lease = ftp_claim(w, &meta->key, data, len, flow->cl0.session_id,
                                    meta->timestamp_tsc, &s->u.data.transfer, &dir);
        if (s->u.data.lease.generation == 0U) {
            rte_mempool_put(w->pool, s);
            return NULL;
        }
        (void)ftp_peers(&meta->key, dir, &peers);
        if (w->cfg.parent != NULL) {
            w->cfg.parent(w->cfg.arg, flow, s->u.data.transfer.record.session_id);
        }
    } else if (kind == FTP_CONTROL) {
        s->u.ctl = (struct ftp_control){0};
    } else {
        if (dir != 0U || !tftp_probe(data, len, dir)) {
            rte_mempool_put(w->pool, s);
            return NULL;
        }
        s->u.data = (struct ftp_data){0};
    }
    s->peers = peers;
    s->client_port = dir == 0U ? meta->key.src_port : meta->key.dst_port;
    s->server_port = dir == 0U ? meta->key.dst_port : meta->key.src_port;
    flow->cl2.parser_state = s;
    flow->cl2.app_id = kind == FTP_CONTROL ? FTP_APP_ID
                       : kind == FTP_DATA  ? FTP_DATA_APP_ID
                                           : TFTP_APP_ID;
    return s;
}

bool ftp_packet_direction(const struct ftp_session *s, const struct pkt_flow_key *key, uint8_t *dir)
{
    if (s == NULL || dir == NULL) {
        return false;
    }
    for (uint8_t d = 0U; d < 2U; ++d) {
        struct ftp_route peers;
        if (ftp_peers(key, d, &peers) && ftp_peers_equal(&s->peers, &peers) &&
            key->src_port == (d == 0U ? s->client_port : s->server_port) &&
            key->dst_port == (d == 0U ? s->server_port : s->client_port)) {
            *dir = d;
            return true;
        }
    }
    return false;
}

enum proto_parse_status ftp_process(struct ftp_session *s, const uint8_t *data, uint32_t len,
                                    uint8_t dir, uint64_t tsc)
{
    if (s == NULL || dir > 1U || (data == NULL && len != 0U)) {
        return PROTO_PARSE_REJECT;
    }
    if (len > PROTO_PARSER_MAX_INPUT) {
        return PROTO_PARSE_LIMIT;
    }
    if (s->kind == TFTP_DATA) {
        const bool request_port = s->server_port == rte_cpu_to_be_16(69U);
        const bool new_start =
            request_port ? tftp_probe(data, len, dir) : dir == 1U && tftp_server_start(data, len);
        if (new_start && (s->stopped || !ftp_lease_live(s->worker, s->u.data.lease, tsc))) {
            ftp_file_end(s, FTP_TIMEOUT);
            s->stopped = true;
            if (!request_port) {
                return tftp_claim_data(s, data, len, s->flow->cl0.session_id, tsc);
            }
            s->kind = TFTP_REQUEST;
            s->u.data = (struct ftp_data){0};
            s->stopped = false;
        }
    }
    if (s->stopped) {
        return PROTO_PARSE_REJECT;
    }
    switch (s->kind) {
    case FTP_CONTROL:
        return ftp_control_parse(s, data, len, dir, tsc);
    case FTP_DATA:
        if (len != 0U && dir == (uint8_t)(s->u.data.transfer.record.direction == FTP_DOWNLOAD)) {
            ftp_file_data(s, dir, data, len);
            ftp_data_refresh(s, tsc);
        }
        return PROTO_PARSE_OK;
    case TFTP_REQUEST:
        return tftp_request(s, data, len, dir, tsc);
    case TFTP_DATA:
        return tftp_data(s, data, len, dir, tsc);
    }
    return PROTO_PARSE_REJECT;
}

static void flush(struct ftp_session *s, enum ftp_state state, uint64_t tsc)
{
    s->stopped = true;
    if (s->kind == FTP_CONTROL) {
        ftp_control_flush(s, state, tsc);
    } else if (s->kind == TFTP_REQUEST) {
        ftp_control_done(s, s->u.data.lease, state, 0U, tsc);
    } else {
        if (s->kind == FTP_DATA && state == FTP_COMPLETE && !s->u.data.opened &&
            s->u.data.transfer.record.file_size == 0U) {
            ftp_file_data(s, 0U, NULL, 0U);
        }
        ftp_data_done(s, state, FTP_NO_REPLY, tsc);
    }
}

void ftp_gap(struct ftp_session *s, uint64_t tsc)
{
    if (s != NULL && !s->stopped) {
        s->worker->stats.gaps++;
        flush(s, FTP_GAP, tsc);
    }
}

void ftp_session_free(struct ftp_session *s, enum ftp_state state, uint64_t tsc)
{
    if (s != NULL) {
        if (!s->stopped) {
            if (s->kind != FTP_DATA) {
                state = state == FTP_COMPLETE ? FTP_INCOMPLETE : state;
            }
            flush(s, state, tsc);
        }
        s->flow->cl2.parser_state = NULL;
        rte_mempool_put(s->worker->pool, s);
    }
}

static enum proto_parse_status parse(struct proto_parse_ctx *ctx, const uint8_t *data,
                                     uint32_t length, uint8_t dir)
{
    return ftp_process(ctx->session_state, data, length, dir,
                       ctx->meta == NULL ? 0U : ctx->meta->timestamp_tsc);
}

static void reset(struct proto_parse_ctx *ctx)
{
    ftp_gap(ctx->session_state, ctx->meta == NULL ? 0U : ctx->meta->timestamp_tsc);
}

static const struct proto_parser ftp_parsers[] = {
    {.name = "ftp", .app_proto_id = FTP_APP_ID, .parse = parse, .reset = reset},
    {.name = "tftp", .app_proto_id = TFTP_APP_ID, .parse = parse, .reset = reset},
};
static const uint16_t ftp_buffers[] = {FTP_BUF_COMMAND, FTP_BUF_REPLY, FTP_BUF_FILENAME,
                                       FTP_BUF_DATA};
static const uint16_t tftp_buffers[] = {FTP_BUF_COMMAND, FTP_BUF_FILENAME, FTP_BUF_DATA};

const struct ftp_parser_entry ftp_parser_registry[2] = {
    {&ftp_parsers[0], ftp_control_probe, ftp_session_init, ftp_gap, ftp_session_free, ftp_buffers,
     RTE_DIM(ftp_buffers)},
    {&ftp_parsers[1], tftp_probe, ftp_session_init, ftp_gap, ftp_session_free, tftp_buffers,
     RTE_DIM(tftp_buffers)},
};
