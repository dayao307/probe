/* MongoDB OP_MSG/OP_QUERY 命令与应答流式解析。author : devin_ai */
#include <stdint.h>
#include <stdio.h>
#include "../db/db_internal.h"

#define MONGO_HEADER 8U
#define MONGO_MESSAGE_MAX 48000000U
#define MONGO_DEPTH 16U
#define OP_REPLY 1U
#define OP_QUERY 2004U
#define OP_MSG 2013U
#define MSG_CHECKSUM 1U
#define MSG_MORE 2U
#define K_STATEMENT 0x80U
#define K_INSERT 1U
#define K_UPDATE 2U
#define K_DELETE 3U

/* BSON 元素视图。 / BSON element view. */
struct bson_el {
    const uint8_t *key, *val;
    uint32_t key_len, val_len;
    uint8_t type;
};

static int32_t i32(const uint8_t *p) { return (int32_t)db_le(p, 4U); }

static int64_t i64(const uint8_t *p)
{
    return (int64_t)((uint64_t)db_le(p + 4U, 4U) << 32U | db_le(p, 4U));
}

bool mongodb_probe(const uint8_t *p, uint32_t n, uint8_t dir)
{
    if (p == NULL || dir != 0U || n < 16U) {
        return p != NULL && dir == 0U && n >= 5U && p[0] == 22U && p[1] == 3U && p[2] <= 4U;
    }
    const uint32_t len = db_le(p, 4U), op = db_le(p + 12U, 4U);
    const bool mongo = op == OP_MSG || op == OP_QUERY || op == 2012U;
    if (!mongo) {
        return p[0] == 22U && p[1] == 3U && p[2] <= 4U;
    }
    return len >= 21U && len <= MONGO_MESSAGE_MAX && db_le(p + 8U, 4U) == 0U;
}

/* 返回值长度；数据不足返回 UINT32_MAX。 / Value size, UINT32_MAX when unavailable. */
static uint32_t value_size(uint8_t type, const uint8_t *p, uint32_t n)
{
    uint32_t len;
    switch (type) {
    case 0x01U:
    case 0x09U:
    case 0x11U:
    case 0x12U:
        return n >= 8U ? 8U : UINT32_MAX;
    case 0x07U:
        return n >= 12U ? 12U : UINT32_MAX;
    case 0x08U:
        return n >= 1U ? 1U : UINT32_MAX;
    case 0x06U:
    case 0x0aU:
    case 0x7fU:
    case 0xffU:
        return 0U;
    case 0x10U:
        return n >= 4U ? 4U : UINT32_MAX;
    case 0x13U:
        return n >= 16U ? 16U : UINT32_MAX;
    case 0x02U:
    case 0x0dU:
    case 0x0eU:
        if (n < 4U || i32(p) < 1) {
            return UINT32_MAX;
        }
        len = 4U + (uint32_t)i32(p);
        return len <= n && len > 4U ? len : UINT32_MAX;
    case 0x0cU:
        if (n < 4U || i32(p) < 1) {
            return UINT32_MAX;
        }
        len = 16U + (uint32_t)i32(p);
        return len <= n && len > 16U ? len : UINT32_MAX;
    case 0x03U:
    case 0x04U:
    case 0x0fU:
        if (n < 4U || i32(p) < 5) {
            return UINT32_MAX;
        }
        len = (uint32_t)i32(p);
        return len <= n ? len : UINT32_MAX;
    case 0x05U:
        if (n < 5U || i32(p) < 0) {
            return UINT32_MAX;
        }
        len = 5U + (uint32_t)i32(p);
        return len <= n && len >= 5U ? len : UINT32_MAX;
    case 0x0bU: {
        uint32_t i = 0U;
        unsigned z = 0U;
        for (; i < n && z < 2U; ++i) {
            z += p[i] == 0U;
        }
        return z == 2U ? i : UINT32_MAX;
    }
    default:
        return UINT32_MAX;
    }
}

/* 迭代读取下一个元素；文档结束或不完整返回 false。 / Read next element. */
static bool next(const uint8_t *p, uint32_t end, uint32_t *pos, struct bson_el *e)
{
    if (*pos >= end || p[*pos] == 0U) {
        return false;
    }
    e->type = p[(*pos)++];
    e->key = p + *pos;
    const uint8_t *z = memchr(e->key, 0, end - *pos);
    if (z == NULL) {
        return false;
    }
    e->key_len = (uint32_t)(z - e->key);
    *pos += e->key_len + 1U;
    e->val = p + *pos;
    e->val_len = value_size(e->type, e->val, end - *pos);
    if (e->val_len == UINT32_MAX) {
        return false;
    }
    *pos += e->val_len;
    return true;
}

static bool key_is(const struct bson_el *e, const char *k)
{
    const size_t n = strlen(k);
    return e->key_len == n && memcmp(e->key, k, n) == 0;
}

static uint32_t doc_end(const uint8_t *p, uint32_t n)
{
    if (n < 5U || i32(p) < 5) {
        return 0U;
    }
    return (uint32_t)i32(p) < n ? (uint32_t)i32(p) : n;
}

static bool find(const uint8_t *p, uint32_t n, const char *k, struct bson_el *out)
{
    const uint32_t end = doc_end(p, n);
    uint32_t pos = 4U;
    for (struct bson_el e; end != 0U && next(p, end, &pos, &e);) {
        if (key_is(&e, k)) {
            *out = e;
            return true;
        }
    }
    return false;
}

static bool number(const struct bson_el *e, int64_t *v)
{
    switch (e->type) {
    case 0x01U: {
        double d;
        memcpy(&d, e->val, sizeof(d));
        if (!(d > -9.0e18 && d < 9.0e18)) {
            return false;
        }
        *v = (int64_t)d;
        return true;
    }
    case 0x08U:
        *v = e->val[0] != 0U;
        return true;
    case 0x10U:
        *v = i32(e->val);
        return true;
    case 0x12U:
        *v = i64(e->val);
        return true;
    default:
        return false;
    }
}

/* 有界文本输出。 / Bounded text output. */
struct out {
    uint8_t *p;
    uint32_t len, cap;
    bool cut;
};

static void put(struct out *o, const void *p, uint32_t n)
{
    const uint32_t room = o->cap - o->len, take = n < room ? n : room;
    memcpy(o->p + o->len, p, take);
    o->len += take;
    o->cut = o->cut || take < n;
}

static void puts_(struct out *o, const char *s) { put(o, s, (uint32_t)strlen(s)); }

static void quoted(struct out *o, const uint8_t *p, uint32_t n)
{
    static const char hex[] = "0123456789abcdef";
    puts_(o, "\"");
    for (uint32_t i = 0U; i < n && !o->cut; ++i) {
        const uint8_t c = p[i];
        if (c == '"' || c == '\\') {
            const uint8_t esc[2] = {'\\', c};
            put(o, esc, 2U);
        } else if (c < 0x20U) {
            const uint8_t esc[6] = {
                '\\', 'u', '0', '0', (uint8_t)hex[c >> 4U], (uint8_t)hex[c & 15U]};
            put(o, esc, 6U);
        } else {
            put(o, &c, 1U);
        }
    }
    puts_(o, "\"");
}

static void integer(struct out *o, int64_t v)
{
    uint8_t buf[24];
    unsigned i = sizeof(buf);
    uint64_t u = v < 0 ? (uint64_t)0 - (uint64_t)v : (uint64_t)v;
    do {
        buf[--i] = (uint8_t)('0' + u % 10U);
        u /= 10U;
    } while (u != 0U);
    if (v < 0) {
        buf[--i] = '-';
    }
    put(o, buf + i, (uint32_t)(sizeof(buf) - i));
}

static bool skipped(const struct bson_el *e, unsigned depth)
{
    static const char *const top[] = {
        "$db",        "lsid",      "$clusterTime",         "$readPreference",
        "apiVersion", "apiStrict", "apiDeprecationErrors", "$audit",
        "signature"};
    if (depth != 1U) {
        return false;
    }
    for (size_t i = 0U; i < sizeof(top) / sizeof(top[0]); ++i) {
        if (key_is(e, top[i])) {
            return true;
        }
    }
    return false;
}

static bool secret(const struct bson_el *e)
{
    return key_is(e, "pwd") || key_is(e, "password") || key_is(e, "payload") || key_is(e, "key") ||
           key_is(e, "digestPassword");
}

static void scalar(struct out *o, const struct bson_el *e)
{
    static const char hex[] = "0123456789abcdef";
    switch (e->type) {
    case 0x01U: {
        double d;
        char buf[32];
        memcpy(&d, e->val, sizeof(d));
        if (d > -1.0e15 && d < 1.0e15 && (double)(int64_t)d == d) {
            integer(o, (int64_t)d);
        } else {
            const int len = snprintf(buf, sizeof(buf), "%.17g", d);
            put(o, buf, len > 0 && (size_t)len < sizeof(buf) ? (uint32_t)len : 0U);
        }
        break;
    }
    case 0x02U:
    case 0x0dU:
    case 0x0eU:
        quoted(o, e->val + 4U, e->val_len - 5U);
        break;
    case 0x05U:
        puts_(o, "{\"$binary\":");
        integer(o, i32(e->val));
        puts_(o, "}");
        break;
    case 0x07U:
        puts_(o, "{\"$oid\":\"");
        for (unsigned i = 0U; i < 12U; ++i) {
            const uint8_t x[2] = {(uint8_t)hex[e->val[i] >> 4U], (uint8_t)hex[e->val[i] & 15U]};
            put(o, x, 2U);
        }
        puts_(o, "\"}");
        break;
    case 0x08U:
        puts_(o, e->val[0] != 0U ? "true" : "false");
        break;
    case 0x09U:
        puts_(o, "{\"$date\":");
        integer(o, i64(e->val));
        puts_(o, "}");
        break;
    case 0x0bU: {
        const uint32_t n = (uint32_t)strlen((const char *)e->val);
        puts_(o, "{\"$regex\":");
        quoted(o, e->val, n);
        puts_(o, ",\"$options\":");
        quoted(o, e->val + n + 1U, e->val_len - n - 2U);
        puts_(o, "}");
        break;
    }
    case 0x10U:
        integer(o, i32(e->val));
        break;
    case 0x11U:
        puts_(o, "{\"$timestamp\":{\"t\":");
        integer(o, (int64_t)db_le(e->val + 4U, 4U));
        puts_(o, ",\"i\":");
        integer(o, (int64_t)db_le(e->val, 4U));
        puts_(o, "}}");
        break;
    case 0x12U:
        integer(o, i64(e->val));
        break;
    case 0x7fU:
        puts_(o, "{\"$maxKey\":1}");
        break;
    case 0xffU:
        puts_(o, "{\"$minKey\":1}");
        break;
    case 0x0fU:
    case 0x0cU:
    case 0x13U:
        puts_(o, "\"<opaque>\"");
        break;
    default:
        puts_(o, "null");
        break;
    }
}

/* 迭代渲染 BSON 为扩展 JSON，最多 16 层。 / Render BSON as extended JSON, depth <= 16. */
static void render(struct out *o, const uint8_t *p, uint32_t n)
{
    struct {
        uint32_t end;
        bool array, first;
    } st[MONGO_DEPTH];
    unsigned depth = 1U;
    uint32_t pos = 4U;
    st[0].end = doc_end(p, n);
    st[0].array = false;
    st[0].first = true;
    if (st[0].end == 0U) {
        o->cut = true;
        return;
    }
    o->cut = o->cut || st[0].end < (uint32_t)i32(p);
    puts_(o, "{");
    while (depth != 0U && !o->cut) {
        struct bson_el e;
        const uint32_t at = pos;
        if (!next(p, st[depth - 1U].end, &pos, &e)) {
            if (at >= st[depth - 1U].end || p[at] != 0U) {
                o->cut = true;
                break;
            }
            puts_(o, st[depth - 1U].array ? "]" : "}");
            pos = at + 1U;
            --depth;
            continue;
        }
        if (skipped(&e, depth)) {
            continue;
        }
        if (!st[depth - 1U].first) {
            puts_(o, ",");
        }
        st[depth - 1U].first = false;
        if (!st[depth - 1U].array) {
            quoted(o, e.key, e.key_len);
            puts_(o, ":");
        }
        if (secret(&e)) {
            puts_(o, "\"***\"");
        } else if ((e.type == 0x03U || e.type == 0x04U) && depth < MONGO_DEPTH) {
            puts_(o, e.type == 0x04U ? "[" : "{");
            st[depth].end = (uint32_t)(e.val - p) + e.val_len;
            st[depth].array = e.type == 0x04U;
            st[depth].first = true;
            pos = (uint32_t)(e.val - p) + 4U;
            ++depth;
        } else if (e.type == 0x03U || e.type == 0x04U) {
            puts_(o, "\"...\"");
        } else {
            scalar(o, &e);
        }
    }
}

static uint8_t command_kind(const struct bson_el *first)
{
    static const struct {
        const char *name;
        enum db_sql_type type;
        uint8_t rows;
    } commands[] = {
        {"find", DB_SELECT, 0U},
        {"aggregate", DB_SELECT, 0U},
        {"count", DB_SELECT, 0U},
        {"distinct", DB_SELECT, 0U},
        {"getMore", DB_SELECT, 0U},
        {"insert", DB_INSERT, K_INSERT},
        {"update", DB_UPDATE, K_UPDATE},
        {"findAndModify", DB_UPDATE, 0U},
        {"delete", DB_DELETE, K_DELETE},
        {"create", DB_DDL, 0U},
        {"drop", DB_DDL, 0U},
        {"createIndexes", DB_DDL, 0U},
        {"dropIndexes", DB_DDL, 0U},
        {"dropDatabase", DB_DDL, 0U},
        {"renameCollection", DB_DDL, 0U},
        {"collMod", DB_DDL, 0U},
    };
    for (size_t i = 0U; i < sizeof(commands) / sizeof(commands[0]); ++i) {
        if (key_is(first, commands[i].name)) {
            return (uint8_t)(commands[i].type << 4U | commands[i].rows);
        }
    }
    return (uint8_t)(DB_OTHER << 4U);
}

static bool handshake_command(const struct bson_el *first)
{
    static const char *const names[] = {"hello",        "isMaster",     "ismaster", "saslStart",
                                        "saslContinue", "authenticate", "getnonce"};
    for (size_t i = 0U; i < sizeof(names) / sizeof(names[0]); ++i) {
        if (key_is(first, names[i])) {
            return true;
        }
    }
    return false;
}

/* 从 SASL 载荷或 authenticate 命令取用户名。 / Extract user from SASL payload or authenticate. */
static void auth_user(struct db_session *s, const uint8_t *doc, uint32_t n, uint32_t id)
{
    struct db_mongo *m = &s->wire.mongo;
    struct bson_el e;
    const uint8_t *u = NULL;
    uint32_t len = 0U;
    if (find(doc, n, "speculativeAuthenticate", &e) && e.type == 0x03U) {
        doc = e.val;
        n = e.val_len;
    }
    if (find(doc, n, "user", &e) && e.type == 0x02U) {
        u = e.val + 4U;
        len = e.val_len - 5U;
    } else if (find(doc, n, "payload", &e) && e.type == 0x05U) {
        const uint8_t *p = e.val + 5U;
        const uint32_t pn = e.val_len - 5U;
        struct bson_el mech;
        const bool plain = find(doc, n, "mechanism", &mech) && mech.type == 0x02U &&
                           mech.val_len == 10U && memcmp(mech.val + 4U, "PLAIN", 5U) == 0;
        if (plain) {
            const uint8_t *z = memchr(p, 0, pn);
            if (z != NULL) {
                u = z + 1U;
                const uint8_t *z2 = memchr(u, 0, pn - (uint32_t)(u - p));
                len = z2 != NULL ? (uint32_t)(z2 - u) : 0U;
            }
        } else {
            for (uint32_t i = 0U; i + 4U < pn; ++i) {
                if (p[i] == ',' && p[i + 1U] == ',' && p[i + 2U] == 'n' && p[i + 3U] == '=') {
                    u = p + i + 4U;
                    const uint8_t *c = memchr(u, ',', pn - i - 4U);
                    len = c != NULL ? (uint32_t)(c - u) : pn - i - 4U;
                    break;
                }
            }
        }
    }
    if (u != NULL && len != 0U) {
        m->change = true;
        m->change_id = id;
        m->change_len = (uint16_t)(len < DB_NAME_MAX ? len : DB_NAME_MAX);
        memcpy(m->user, u, m->change_len);
    }
}

static void push(struct db_session *s, uint32_t id, uint8_t kind)
{
    struct db_mongo *m = &s->wire.mongo;
    if (m->fifo == DB_FIFO_MAX) {
        if ((m->kinds[m->head] & K_STATEMENT) != 0U) {
            db_drop(s);
        }
        m->head = (uint8_t)((m->head + 1U) % DB_FIFO_MAX);
        --m->fifo;
    }
    const unsigned at = (m->head + m->fifo) % DB_FIFO_MAX;
    m->ids[at] = id;
    m->kinds[at] = kind;
    ++m->fifo;
}

static void command(struct db_session *s, uint32_t id, bool more, const uint8_t *doc, uint32_t n,
                    const uint8_t *seq, uint32_t seq_n, const uint8_t *db, uint32_t db_len,
                    bool cut)
{
    struct db_mongo *m = &s->wire.mongo;
    struct bson_el first, e;
    uint32_t pos = 4U;
    const uint32_t end = doc_end(doc, n);
    if (end == 0U || !next(doc, end, &pos, &first)) {
        return;
    }
    if (db == NULL && find(doc, n, "$db", &e) && e.type == 0x02U) {
        db = e.val + 4U;
        db_len = e.val_len - 5U;
    }
    if (db != NULL && db_len != 0U &&
        (db_len != s->identity.name_len || memcmp(db, s->identity.name, db_len) != 0)) {
        db_identity_set(s, false, db, db_len, false);
    }
    if (handshake_command(&first)) {
        auth_user(s, doc, n, id);
        if (!more) {
            push(s, id, 0U);
        }
        return;
    }
    struct out o = {m->sql, 0U, s->w->cfg.sql_max, false};
    render(&o, doc, n);
    for (uint32_t at = 0U; seq != NULL && at + 5U <= seq_n && !o.cut;) {
        const uint32_t size = db_le(seq + at + 1U, 4U);
        if (seq[at] != 1U || size < 5U || size > seq_n - at - 1U) {
            break;
        }
        const uint8_t *ident = seq + at + 5U;
        const uint8_t *z = memchr(ident, 0, size - 4U);
        if (z == NULL || o.len == 0U || o.p[o.len - 1U] != '}') {
            break;
        }
        --o.len;
        puts_(&o, ",");
        quoted(&o, ident, (uint32_t)(z - ident));
        puts_(&o, ":[");
        for (uint32_t dp = (uint32_t)(z + 1U - (seq + at)); dp < size + 1U && !o.cut;) {
            const uint32_t dl = doc_end(seq + at + dp, size + 1U - dp);
            if (dl == 0U) {
                break;
            }
            if (o.p[o.len - 1U] != '[') {
                puts_(&o, ",");
            }
            render(&o, seq + at + dp, dl);
            dp += dl;
        }
        puts_(&o, "]}");
        at += size + 1U;
    }
    const uint8_t kind = command_kind(&first);
    struct db_txn *t = db_statement(s, o.p, o.len, false, o.cut || cut);
    if (t == NULL) {
        return;
    }
    t->sql_type = (enum db_sql_type)(kind >> 4U);
    if (more) {
        db_finish(s);
    } else {
        push(s, id, (uint8_t)(K_STATEMENT | (kind & 15U)));
    }
}

static void request(struct db_session *s, const uint8_t *p, uint32_t n, uint32_t id, bool cut)
{
    const uint32_t op = db_le(p + 4U, 4U);
    p += 8U;
    n -= 8U;
    if (op == OP_MSG && n >= 9U) {
        const uint32_t flags = db_le(p, 4U);
        uint32_t end = n;
        if ((flags & MSG_CHECKSUM) != 0U && !cut) {
            end -= 4U;
        }
        const uint8_t *body = NULL, *seq = NULL;
        uint32_t body_n = 0U, seq_n = 0U;
        for (uint32_t at = 4U; at < end;) {
            if (p[at] == 0U && body == NULL) {
                body = p + at + 1U;
                body_n = doc_end(body, end - at - 1U);
                if (body_n == 0U) {
                    return;
                }
                at += 1U + body_n;
            } else if (p[at] == 1U && at + 5U <= end) {
                if (seq == NULL) {
                    seq = p + at;
                }
                const uint32_t size = db_le(p + at + 1U, 4U);
                at += 1U + (size < end - at - 1U ? size : end - at - 1U);
                seq_n = (uint32_t)(p + at - seq);
                if (size < 5U) {
                    break;
                }
            } else {
                break;
            }
        }
        if (body != NULL) {
            command(s, id, (flags & MSG_MORE) != 0U, body, body_n, seq, seq_n, NULL, 0U, cut);
        }
    } else if (op == OP_QUERY && n >= 4U) {
        const uint8_t *name = p + 4U;
        const uint8_t *z = memchr(name, 0, n - 4U);
        if (z == NULL || (uint32_t)(z + 9U - p) > n) {
            return;
        }
        const uint8_t *dot = memchr(name, '.', (size_t)(z - name));
        const uint8_t *doc = z + 9U;
        const uint32_t doc_n = n - (uint32_t)(doc - p);
        if (dot != NULL && (size_t)(z - dot) == 5U && memcmp(dot, ".$cmd", 5U) == 0) {
            command(s, id, false, doc, doc_n, NULL, 0U, name, (uint32_t)(dot - name), cut);
        }
    }
}

static void reply(struct db_session *s, const uint8_t *p, uint32_t n, uint32_t id)
{
    struct db_mongo *m = &s->wire.mongo;
    const uint32_t to = db_le(p, 4U), op = db_le(p + 4U, 4U);
    const uint8_t *doc;
    bool more = false;
    if (op == OP_MSG && n >= 14U && p[12] == 0U) {
        more = (db_le(p + 8U, 4U) & MSG_MORE) != 0U;
        doc = p + 13U;
    } else if (op == OP_REPLY && n >= 33U) {
        doc = p + 28U;
    } else {
        return;
    }
    const uint32_t doc_n = n - (uint32_t)(doc - p);
    unsigned i = 0U;
    while (i < m->fifo && m->ids[(m->head + i) % DB_FIFO_MAX] != to) {
        ++i;
    }
    if (i == m->fifo) {
        return;
    }
    for (; i != 0U; --i) {
        if ((m->kinds[m->head] & K_STATEMENT) != 0U) {
            db_drop(s);
        }
        m->head = (uint8_t)((m->head + 1U) % DB_FIFO_MAX);
        --m->fifo;
    }
    const uint8_t kind = m->kinds[m->head];
    struct bson_el e;
    int64_t ok = 0, code = -1, rows = 0;
    const uint8_t *msg = NULL;
    uint32_t msg_len = 0U;
    const bool has_ok = find(doc, doc_n, "ok", &e) && number(&e, &ok);
    if (find(doc, doc_n, "code", &e)) {
        (void)number(&e, &code);
    }
    if (find(doc, doc_n, "errmsg", &e) && e.type == 0x02U) {
        msg = e.val + 4U;
        msg_len = e.val_len - 5U;
    }
    bool failed = has_ok ? ok == 0 : find(doc, doc_n, "$err", &e);
    if (!has_ok && failed && e.type == 0x02U) {
        msg = e.val + 4U;
        msg_len = e.val_len - 5U;
    }
    if (!failed && find(doc, doc_n, "writeErrors", &e) && e.type == 0x04U) {
        struct bson_el first, f;
        uint32_t pos = 4U;
        if (next(e.val, e.val_len, &pos, &first) && first.type == 0x03U) {
            failed = true;
            code = -1;
            if (find(first.val, first.val_len, "code", &f)) {
                (void)number(&f, &code);
            }
            if (find(first.val, first.val_len, "errmsg", &f) && f.type == 0x02U) {
                msg = f.val + 4U;
                msg_len = f.val_len - 5U;
            }
        }
    }
    static const uint8_t write_errors[] = "\x04writeErrors";
    uint32_t at = 4U, start = 4U;
    struct bson_el top;
    while (!failed && !has_ok) {
        start = at;
        if (!next(doc, doc_n, &at, &top)) {
            break;
        }
    }
    if (!failed && !has_ok && start + sizeof(write_errors) <= doc_n &&
        memcmp(doc + start, write_errors, sizeof(write_errors)) == 0) {
        failed = true;
        code = -1;
    }
    if ((kind & K_STATEMENT) != 0U) {
        db_result(s, failed ? code : 0, failed ? msg : NULL, failed ? msg_len : 0U, false);
        const char *key = (kind & 15U) == K_UPDATE ? "nModified" : "n";
        if ((kind & 15U) != 0U && find(doc, doc_n, key, &e) && number(&e, &rows) && rows >= 0) {
            db_rows(s, (uint64_t)rows);
        }
    } else if (m->change && m->change_id == to && !failed) {
        db_identity_set(s, true, m->user, m->change_len, false);
        m->change = false;
    }
    if (more) {
        m->ids[m->head] = id;
        return;
    }
    if ((kind & K_STATEMENT) != 0U) {
        db_finish(s);
    }
    m->head = (uint8_t)((m->head + 1U) % DB_FIFO_MAX);
    --m->fifo;
}

/* 首个客户端帧形如 TLS 记录且操作码不是 MongoDB 时视为加密。 / TLS-like first frame without a
 * MongoDB opcode. */
static bool maybe_tls(const struct db_session *s, const struct db_dir *d, uint8_t dir)
{
    return dir == 0U && s->seq == 0U && s->wire.mongo.fifo == 0U && d->hdr[0] == 22U &&
           d->hdr[1] == 3U && d->hdr[2] <= 4U;
}

enum proto_parse_status mongodb_parse(struct db_session *s, uint8_t dir, const uint8_t *p,
                                      uint32_t n)
{
    struct db_dir *d = &s->dir[dir];
    if (dir == 1U && n != 0U && p[0] == 22U && s->dir[0].have != 0U &&
        maybe_tls(s, &s->dir[0], 0U)) {
        db_handshake(s, true);
        return PROTO_PARSE_OK;
    }
    while (n != 0U && !s->encrypted && !s->stopped) {
        if (d->have < MONGO_HEADER) {
            const uint32_t got = db_header(d, p, n, MONGO_HEADER);
            p += got;
            n -= got;
            if (d->have < MONGO_HEADER) {
                break;
            }
            const uint32_t len = db_le(d->hdr, 4U);
            const bool bad = len < 16U || len > MONGO_MESSAGE_MAX;
            if (bad && !maybe_tls(s, d, dir)) {
                return len < 16U ? PROTO_PARSE_REJECT : PROTO_PARSE_LIMIT;
            }
            d->left = d->total = bad ? 8U : len - MONGO_HEADER;
            d->used = 0U;
        }
        const uint32_t got = db_body(d, p, n);
        p += got;
        n -= got;
        if (d->used >= 8U && maybe_tls(s, d, dir)) {
            const uint32_t op = db_le(d->buf + 4U, 4U), len = db_le(d->hdr, 4U);
            if (op != OP_MSG && op != OP_QUERY && op != 2012U) {
                db_handshake(s, true);
                return PROTO_PARSE_OK;
            }
            if (len < 16U || len > MONGO_MESSAGE_MAX) {
                return len < 16U ? PROTO_PARSE_REJECT : PROTO_PARSE_LIMIT;
            }
        }
        if (d->left == 0U) {
            d->have = 0U;
            const uint32_t id = db_le(d->hdr + 4U, 4U);
            if (dir == 0U) {
                request(s, d->buf, d->used, id, d->used < d->total);
            } else {
                reply(s, d->buf, d->used, id);
            }
        }
    }
    return d->have == 0U ? PROTO_PARSE_OK : PROTO_PARSE_NEED_MORE;
}
