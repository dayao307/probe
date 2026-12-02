/* T38 会话池、事务和检测缓冲区。author : devin_ai */
#include "db_internal.h"

#include <stdio.h>
#include <rte_malloc.h>

void db_config_default(struct db_config *c, uint64_t hz)
{
    *c = (struct db_config){.sessions = 64U,
                            .tsc_hz = hz,
                            .sql_max = DB_SQL_MAX,
                            .user_max = DB_NAME_MAX,
                            .name_max = DB_NAME_MAX,
                            .msg_max = DB_MSG_MAX};
}

struct db_worker *db_worker_create(const struct db_config *c)
{
    if (c == NULL || c->sessions == 0U || c->sessions > 65536U || c->tsc_hz == 0U ||
        c->tsc_hz > UINT64_MAX / 1000U || c->sql_max > DB_SQL_MAX || c->user_max > DB_NAME_MAX ||
        c->name_max > DB_NAME_MAX || c->msg_max > DB_MSG_MAX) {
        return NULL;
    }
    struct db_worker *w = rte_zmalloc("db-worker", sizeof(*w), RTE_CACHE_LINE_SIZE);
    if (w == NULL) {
        return NULL;
    }
    static _Atomic uint32_t pool_id;
    char name[RTE_MEMPOOL_NAMESIZE];
    (void)snprintf(name, sizeof(name), "db_%u",
                   atomic_fetch_add_explicit(&pool_id, 1U, memory_order_relaxed));
    w->pool =
        rte_mempool_create(name, c->sessions, sizeof(struct db_session), 0U, 0U, NULL, NULL, NULL,
                           NULL, SOCKET_ID_ANY, RTE_MEMPOOL_F_SP_PUT | RTE_MEMPOOL_F_SC_GET);
    if (w->pool == NULL) {
        rte_free(w);
        return NULL;
    }
    w->cfg = *c;
    return w;
}

void db_worker_destroy(struct db_worker *w)
{
    if (w != NULL) {
        rte_mempool_free(w->pool);
        rte_free(w);
    }
}

const struct db_stats *db_worker_stats(const struct db_worker *w) { return &w->stats; }
size_t db_session_size(void) { return sizeof(struct db_session); }

static struct db_session *session_init(struct db_worker *w, enum db_proto proto, struct dp_flow *f,
                                       const struct pkt_meta *m)
{
    if (w == NULL || (unsigned)proto >= DB_COUNT || f == NULL || m == NULL ||
        m->key.l4_proto != 6U || m->direction > 1U || f->cl2.parser_state != NULL) {
        return NULL;
    }
    struct db_session *s;
    if (rte_mempool_get(w->pool, (void **)&s) != 0) {
        w->stats.session_full++;
        return NULL;
    }
    memset(s, 0, offsetof(struct db_session, dir));
    memset(&s->dir[0], 0, offsetof(struct db_dir, buf));
    memset(&s->dir[1], 0, offsetof(struct db_dir, buf));
    s->proto = proto;
    s->started = m->timestamp_tsc;
    s->w = w;
    s->flow = f;
    s->seq = f->cl2.txn_seq;
    f->cl2.parser_state = s;
    f->cl2.app_id = db_registry[proto].parser->app_proto_id;
    return s;
}

uint32_t db_header(struct db_dir *d, const uint8_t *p, uint32_t n, uint32_t size)
{
    if (d->have >= size) {
        return 0U;
    }
    n = RTE_MIN(n, size - d->have);
    memcpy(d->hdr + d->have, p, n);
    d->have += n;
    return n;
}

uint32_t db_body(struct db_dir *d, const uint8_t *p, uint32_t n)
{
    n = RTE_MIN(n, d->left);
    const uint32_t save = RTE_MIN(n, DB_PREFIX - d->used);
    memcpy(d->buf + d->used, p, save);
    d->used += save;
    d->left -= n;
    return n;
}

uint16_t db_utf16(uint8_t *dst, uint16_t cap, const uint8_t *p, uint32_t n, bool *cut)
{
    uint16_t used = 0U;
    uint32_t i = 0U;
    while (n - i >= 2U) {
        uint32_t cp = db_le(p + i, 2U);
        i += 2U;
        if (cp >= 0xd800U && cp <= 0xdbffU && n - i >= 2U) {
            const uint32_t low = db_le(p + i, 2U);
            if (low >= 0xdc00U && low <= 0xdfffU) {
                cp = 0x10000U + ((cp - 0xd800U) << 10U) + low - 0xdc00U;
                i += 2U;
            }
        }
        if (cp >= 0xd800U && cp <= 0xdfffU) {
            cp = 0xfffdU;
        }
        const unsigned width = cp < 0x80U ? 1U : cp < 0x800U ? 2U : cp < 0x10000U ? 3U : 4U;
        if (width > (unsigned)(cap - used)) {
            *cut = true;
            return used;
        }
        static const uint8_t mask[] = {0U, 0U, 0xc0U, 0xe0U, 0xf0U};
        for (unsigned j = width - 1U; j > 0U; --j) {
            dst[used + j] = (uint8_t)(0x80U | (cp & 0x3fU));
            cp >>= 6U;
        }
        dst[used] = (uint8_t)(mask[width] | cp);
        used = (uint16_t)(used + width);
    }
    *cut |= i != n;
    return used;
}

static uint16_t byte_text(uint8_t *out, uint16_t cap, const uint8_t *p, uint32_t n, bool *cut)
{
    uint32_t i = 0U;
    while (i < n && i < cap) {
        const uint8_t first = p[i];
        const unsigned width = first < 0x80U                      ? 1U
                               : first >= 0xc2U && first <= 0xdfU ? 2U
                               : first >= 0xe0U && first <= 0xefU ? 3U
                               : first >= 0xf0U && first <= 0xf4U ? 4U
                                                                  : 0U;
        bool valid = width != 0U && width <= n - i;
        for (unsigned j = 1U; valid && j < width; ++j) {
            valid = (p[i + j] & 0xc0U) == 0x80U;
        }
        if (valid && width > 2U) {
            const uint8_t second = p[i + 1U];
            valid = !((first == 0xe0U && second < 0xa0U) || (first == 0xedU && second >= 0xa0U) ||
                      (first == 0xf0U && second < 0x90U) || (first == 0xf4U && second >= 0x90U));
        }
        if (!valid) {
            out[i++] = '?';
        } else if (width > cap - i) {
            break;
        } else {
            memcpy(out + i, p + i, width);
            i += width;
        }
    }
    *cut |= i < n;
    return (uint16_t)i;
}

static void inspect(struct db_session *s, uint8_t dir, uint16_t id, struct db_text t)
{
    struct detect_buf buf;
    if (s->w->cfg.inspect != NULL && (t.len != 0U || t.truncated) &&
        detect_buf_init(&buf, id, t.bytes, t.len, t.truncated ? DETECT_BUF_F_TRUNCATED : 0U)) {
        s->w->cfg.inspect(s->w->cfg.arg, s->flow, dir, &buf);
    }
}

void db_identity_set(struct db_session *s, bool user, const uint8_t *p, uint32_t n, bool wide)
{
    struct db_identity *i = &s->identity;
    bool cut = false;
    uint8_t *dst = user ? i->user : i->name;
    const uint16_t cap = user ? s->w->cfg.user_max : s->w->cfg.name_max;
    const uint16_t len = wide ? db_utf16(dst, cap, p, n, &cut) : byte_text(dst, cap, p, n, &cut);
    if (user) {
        i->user_len = len;
        i->user_cut = cut;
    } else {
        i->name_len = len;
        i->name_cut = cut;
    }
    inspect(s, 0U, user ? DB_BUFFER_USER : DB_BUFFER_NAME, (struct db_text){dst, len, cut});
}

static uint32_t next_seq(struct db_session *s)
{
    if (s->seq == UINT32_MAX) {
        s->stopped = true;
        s->w->stats.input_limit++;
        return 0U;
    }
    s->flow->cl2.txn_seq = ++s->seq;
    return s->seq;
}

static void emit(struct db_session *s, const struct db_txn *t, enum db_state state)
{
    const struct db_identity *id = t == NULL ? &s->identity : &t->identity;
    struct db_record r = {
        .session_id = s->flow->cl0.session_id,
        .tsc = s->now,
        .proto = s->proto,
        .state = state,
        .encrypted = s->encrypted,
        .statement = t != NULL,
        .txn_seq = t == NULL ? next_seq(s) : t->seq,
        .user = {id->user, id->user_len, id->user_cut},
        .name = {id->name, id->name_len, id->name_cut},
    };
    if (t != NULL) {
        r.sql = (struct db_text){t->sql, t->sql_len, t->sql_cut};
        r.ret_msg = (struct db_text){t->msg, t->msg_len, t->msg_cut};
        r.sql_type = t->sql_type;
        r.ret_code = t->code;
        r.affected_rows = t->affected_rows;
        r.has_code = t->has_code;
        r.has_rows = t->has_rows;
        if (state == DB_COMPLETE) {
            const uint64_t hz = s->w->cfg.tsc_hz;
            const uint64_t elapsed = s->now >= t->start ? s->now - t->start : 0U;
            r.has_response = true;
            r.resp_time_ms = elapsed / hz >= UINT64_MAX / 1000U
                                 ? UINT64_MAX
                                 : elapsed / hz * 1000U + elapsed % hz * 1000U / hz;
        }
    }
    if (r.txn_seq != 0U && s->w->cfg.emit != NULL && !s->w->cfg.emit(s->w->cfg.arg, &r)) {
        s->w->stats.event_drop++;
    }
}

static void pop(struct db_session *s, enum db_state state)
{
    emit(s, &s->pending[s->oldest], state);
    s->oldest = (uint8_t)((s->oldest + 1U) % DB_TXN_MAX);
    --s->count;
}

struct db_txn *db_front(struct db_session *s)
{
    return s->debt != 0U || s->count == 0U ? NULL : &s->pending[s->oldest];
}

static enum db_sql_type classify(const uint8_t *p, uint16_t n)
{
    static const struct {
        const char *word;
        enum db_sql_type type;
    } words[] = {{"select", DB_SELECT}, {"insert", DB_INSERT}, {"update", DB_UPDATE},
                 {"delete", DB_DELETE}, {"create", DB_DDL},    {"drop", DB_DDL},
                 {"alter", DB_DDL},     {"truncate", DB_DDL}};
    uint16_t begin = 0U;
    while (begin < n &&
           (p[begin] == ' ' || p[begin] == '\t' || p[begin] == '\r' || p[begin] == '\n')) {
        ++begin;
    }
    uint16_t end = begin;
    while (end < n && ((p[end] | 32U) >= 'a' && (p[end] | 32U) <= 'z')) {
        ++end;
    }
    for (size_t i = 0U; i < RTE_DIM(words); ++i) {
        if ((size_t)(end - begin) != strlen(words[i].word)) {
            continue;
        }
        uint16_t j = begin;
        while (j < end && (p[j] | 32U) == (uint8_t)words[i].word[j - begin]) {
            ++j;
        }
        if (j == end) {
            return words[i].type;
        }
    }
    return DB_OTHER;
}

struct db_txn *db_statement(struct db_session *s, const uint8_t *p, uint32_t n, bool wide,
                            bool more)
{
    const uint32_t seq = next_seq(s);
    if (seq == 0U) {
        return NULL;
    }
    if (s->count == DB_TXN_MAX) {
        s->w->stats.txn_full++;
        pop(s, DB_INCOMPLETE);
        ++s->debt;
    }
    struct db_txn *t = &s->pending[(s->oldest + s->count) % DB_TXN_MAX];
    memset(t, 0, offsetof(struct db_txn, sql));
    t->identity = s->identity;
    t->seq = seq;
    t->start = s->now;
    t->sql_cut = more;
    const uint16_t cap = s->w->cfg.sql_max;
    t->sql_len =
        wide ? db_utf16(t->sql, cap, p, n, &t->sql_cut) : byte_text(t->sql, cap, p, n, &t->sql_cut);
    t->sql_type = classify(t->sql, t->sql_len);
    ++s->count;
    inspect(s, 0U, DB_BUFFER_SQL, (struct db_text){t->sql, t->sql_len, t->sql_cut});
    return t;
}

void db_drop(struct db_session *s)
{
    if (s->debt != 0U) {
        --s->debt;
    } else if (s->count != 0U) {
        pop(s, DB_INCOMPLETE);
    }
}

void db_result(struct db_session *s, int64_t code, const uint8_t *p, uint32_t n, bool cut)
{
    struct db_txn *t = db_front(s);
    if (t != NULL) {
        t->code = code;
        t->has_code = true;
        t->msg_cut = cut;
        t->msg_len = byte_text(t->msg, s->w->cfg.msg_max, p, n, &t->msg_cut);
    }
}

void db_rows(struct db_session *s, uint64_t rows)
{
    struct db_txn *t = db_front(s);
    if (t != NULL) {
        t->has_rows = true;
        t->affected_rows += RTE_MIN(rows, UINT64_MAX - t->affected_rows);
    }
}

void db_finish(struct db_session *s)
{
    if (s->debt != 0U) {
        --s->debt;
    } else if (s->count != 0U) {
        pop(s, DB_COMPLETE);
    }
}

void db_handshake(struct db_session *s, bool encrypted)
{
    if (!s->handshake) {
        while (s->count != 0U) {
            pop(s, DB_INCOMPLETE);
        }
        s->handshake = true;
        s->encrypted = encrypted;
        emit(s, NULL, DB_COMPLETE);
    }
}

static void gap(struct db_session *s, uint64_t now)
{
    if (s != NULL && !s->stopped && !s->encrypted) {
        s->now = now;
        s->stopped = true;
        s->w->stats.gaps++;
        while (s->count != 0U) {
            pop(s, DB_GAP);
        }
    }
}

static void session_free(struct db_session *s, enum db_state state, uint64_t now)
{
    if (s == NULL) {
        return;
    }
    s->now = now;
    while (s->count != 0U) {
        pop(s, state == DB_TIMEOUT ? DB_TIMEOUT : DB_INCOMPLETE);
    }
    s->flow->cl2.parser_state = NULL;
    rte_mempool_put(s->w->pool, s);
}

static enum proto_parse_status parse(struct proto_parse_ctx *ctx, const uint8_t *p, uint32_t n,
                                     uint8_t dir)
{
    struct db_session *s = ctx->session_state;
    if (s == NULL || dir > 1U || s->stopped || (p == NULL && n != 0U)) {
        return PROTO_PARSE_REJECT;
    }
    if (n == 0U || s->encrypted) {
        return PROTO_PARSE_OK;
    }
    if (n > PROTO_PARSER_MAX_INPUT) {
        s->w->stats.input_limit++;
        s->stopped = true;
        return PROTO_PARSE_LIMIT;
    }
    s->now = ctx->meta == NULL ? s->started : ctx->meta->timestamp_tsc;
    static enum proto_parse_status (*const handle[])(struct db_session *, uint8_t, const uint8_t *,
                                                     uint32_t) = {
        mysql_parse, pgsql_parse, tds_parse, tns_parse, redis_parse, mongodb_parse,
    };
    const enum proto_parse_status r = handle[s->proto](s, dir, p, n);
    if (r == PROTO_PARSE_REJECT || r == PROTO_PARSE_LIMIT) {
        s->stopped = true;
        if (r == PROTO_PARSE_REJECT) {
            s->w->stats.bad_frame++;
        } else {
            s->w->stats.input_limit++;
        }
    }
    return r;
}

static void reset(struct proto_parse_ctx *ctx)
{
    struct db_session *s = ctx->session_state;
    if (s != NULL) {
        gap(s, ctx->meta == NULL ? s->now : ctx->meta->timestamp_tsc);
    }
}

enum proto_parse_status db_feed(struct db_session *s, struct pkt_meta *m, uint8_t dir,
                                const uint8_t *p, uint32_t n)
{
    if (s == NULL) {
        return PROTO_PARSE_REJECT;
    }
    struct proto_parse_ctx ctx = {.session_state = s, .flow = s->flow, .meta = m};
    return db_registry[s->proto].parser->parse(&ctx, p, n, dir);
}

static const struct proto_parser parsers[] = {
    {"mysql", 20U, parse, reset},          {"pgsql", 19U, parse, reset},
    {"tds", 114U, parse, reset},           {"tns", 167U, parse, reset},
    {"redis", DB_APP_REDIS, parse, reset}, {"mongodb", 60U, parse, reset},
};
static const uint16_t buffers[] = {DB_BUFFER_USER, DB_BUFFER_NAME, DB_BUFFER_SQL};
#define ENTRY(id, name)                                                                            \
    {                                                                                              \
        &parsers[id], name##_probe, session_init, gap, session_free, buffers, RTE_DIM(buffers)     \
    }
const struct db_entry db_registry[DB_COUNT] = {
    ENTRY(DB_MYSQL, mysql), ENTRY(DB_PGSQL, pgsql), ENTRY(DB_TDS, tds),
    ENTRY(DB_TNS, tns),     ENTRY(DB_REDIS, redis), ENTRY(DB_MONGODB, mongodb),
};
