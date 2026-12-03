/* Oracle TNS 连接与 TTC 请求/状态流式解析。author : devin_ai */
#include <stdint.h>
#include "../db/db_internal.h"

#define TNS_CONNECT 1U
#define TNS_ACCEPT 2U
#define TNS_DATA 6U
#define TNS_LARGE_VERSION 315U
#define TNS_EOF 0x40U
#define TTC_FUNCTION 3U
#define TTC_PIGGYBACK 0x11U
#define TTC_COMMIT 0x0eU
#define TTC_ROLLBACK 0x0fU
#define TTC_AUTH 0x73U
#define TTC_SESSION_KEY 0x76U
#define TTC_NO_DATA 1403

static uint8_t upper(uint8_t c) { return c >= 'a' && c <= 'z' ? (uint8_t)(c - 32U) : c; }

static bool tls(const uint8_t *h) { return h[0] == 22U && h[1] == 3U && h[2] <= 4U; }

bool tns_probe(const uint8_t *p, uint32_t n, uint8_t dir)
{
    if (p == NULL || dir != 0U || n < 5U) {
        return false;
    }
    if (tls(p)) {
        return true;
    }
    if (n < 8U) {
        return false;
    }
    const uint32_t len = db_be(p, 2U);
    return n >= 12U && p[4] == TNS_CONNECT && len >= 34U && db_be(p + 8U, 2U) >= 300U &&
           db_be(p + 8U, 2U) <= 400U;
}

/* 读取 TTC 变长 ub4。 / Read a TTC variable-length ub4. */
static bool ub(const uint8_t *p, uint32_t n, uint32_t *pos, uint32_t *v)
{
    if (*pos >= n) {
        return false;
    }
    const uint8_t k = p[(*pos)++] & 0x7fU;
    if (k > 4U || n - *pos < k) {
        return false;
    }
    *v = db_be(p + *pos, k);
    *pos += k;
    return true;
}

static bool printable(const uint8_t *p, uint32_t n)
{
    for (uint32_t i = 0U; i < n; ++i) {
        if ((p[i] < 0x20U && p[i] != '\t' && p[i] != '\r' && p[i] != '\n') || p[i] == 0x7fU) {
            return false;
        }
    }
    return true;
}

static bool keyword(const uint8_t *p, uint32_t n)
{
    static const char *const words[] = {"SELECT", "INSERT",   "UPDATE", "DELETE",   "MERGE",
                                        "BEGIN",  "DECLARE",  "CALL",   "CREATE",   "DROP",
                                        "ALTER",  "TRUNCATE", "WITH",   "GRANT",    "REVOKE",
                                        "LOCK",   "EXPLAIN",  "COMMIT", "ROLLBACK", "SET"};
    uint32_t i = 0U;
    while (i < n && i < 16U &&
           (p[i] == ' ' || p[i] == '\t' || p[i] == '\r' || p[i] == '\n' || p[i] == '(')) {
        ++i;
    }
    for (size_t w = 0U; w < sizeof(words) / sizeof(words[0]); ++w) {
        const uint32_t len = (uint32_t)strlen(words[w]);
        uint32_t k = 0U;
        while (k < len && i + k < n && upper(p[i + k]) == (uint8_t)words[w][k]) {
            ++k;
        }
        if (k == len &&
            (i + k == n || !((upper(p[i + k]) >= 'A' && upper(p[i + k]) <= 'Z') ||
                             p[i + k] == '_' || (p[i + k] >= '0' && p[i + k] <= '9')))) {
            return true;
        }
    }
    return false;
}

/* 在 OALL8 中查找 CLR 编码的 SQL 文本。 / Find CLR-encoded SQL text in an OALL8 call. */
static const uint8_t *find_sql(const uint8_t *p, uint32_t n, uint32_t *len, bool *cut, uint8_t *buf,
                               uint32_t cap)
{
    for (uint32_t i = 3U; i + 2U < n; ++i) {
        const uint8_t l = p[i];
        if (l >= 1U && l <= 252U && n - i - 1U >= l && keyword(p + i + 1U, l) &&
            printable(p + i + 1U, l)) {
            *len = l;
            *cut = false;
            return p + i + 1U;
        }
        if (l == 0xfeU) {
            uint32_t pos = i + 1U, chunk;
            if (!ub(p, n, &pos, &chunk) || chunk == 0U) {
                continue;
            }
            uint32_t avail = n - pos < chunk ? n - pos : chunk;
            if (avail != 0U && keyword(p + pos, avail) && printable(p + pos, avail)) {
                uint32_t got = 0U;
                bool over = false;
                for (;;) {
                    const uint32_t take = avail < cap - got ? avail : cap - got;
                    memcpy(buf + got, p + pos, take);
                    got += take;
                    over = over || take < avail;
                    uint32_t after = pos + chunk;
                    if (avail < chunk || after >= n || !ub(p, n, &after, &chunk)) {
                        *cut = true;
                        break;
                    }
                    if (chunk == 0U) {
                        *cut = over;
                        break;
                    }
                    pos = after;
                    avail = n - pos < chunk ? n - pos : chunk;
                }
                *len = got;
                return buf;
            }
        }
    }
    return NULL;
}

static void push(struct db_tns *t, bool statement)
{
    if (t->fifo == DB_FIFO_MAX) {
        return;
    }
    t->fifo_bits = (uint16_t)(t->fifo_bits | (statement ? 1U << t->fifo : 0U));
    ++t->fifo;
}

static bool pop(struct db_tns *t, bool *statement)
{
    if (t->fifo == 0U) {
        return false;
    }
    *statement = (t->fifo_bits & 1U) != 0U;
    t->fifo_bits >>= 1U;
    --t->fifo;
    return true;
}

/* OSESSKEY/OAUTH：has_user, ub4 user_len, ub4 mode, ptr, ub4 pairs, ptr, ptr, user. */
static void auth_user(struct db_tns *t, const uint8_t *p, uint32_t n)
{
    uint32_t pos = 4U, len, mode, pairs;
    if (n < 4U || p[3] != 1U || !ub(p, n, &pos, &len) || !ub(p, n, &pos, &mode)) {
        return;
    }
    pos += 1U;
    if (!ub(p, n, &pos, &pairs)) {
        return;
    }
    pos += 2U;
    if (len == 0U || len > DB_NAME_MAX || pos > n || n - pos < len || !printable(p + pos, len)) {
        return;
    }
    memcpy(t->user, p + pos, len);
    t->user_len = (uint16_t)len;
    t->user_pending = true;
}

static void service(struct db_session *s, const uint8_t *p, uint32_t n)
{
    static const char *const keys[] = {"SERVICE_NAME=", "SID="};
    for (size_t k = 0U; k < 2U; ++k) {
        const uint32_t kl = (uint32_t)strlen(keys[k]);
        for (uint32_t i = 0U; i + kl < n; ++i) {
            uint32_t j = 0U;
            while (j < kl && upper(p[i + j]) == (uint8_t)keys[k][j]) {
                ++j;
            }
            if (j != kl || (i != 0U && p[i - 1U] != '(')) {
                continue;
            }
            const uint8_t *v = p + i + kl;
            const uint8_t *end = memchr(v, ')', n - i - kl);
            if (end != NULL && end != v) {
                db_identity_set(s, false, v, (uint32_t)(end - v), false);
            }
            return;
        }
    }
}

static void client_message(struct db_session *s, const uint8_t *p, uint32_t n, bool cut)
{
    struct db_tns *t = &s->wire.tns;
    if (n == 0U) {
        return;
    }
    if (t->connect_pending) {
        t->connect_pending = false;
        service(s, p, n);
        return;
    }
    if (t->ano == 0U && n >= 4U && db_be(p, 4U) == 0xdeadbeefU) {
        t->ano = 1U;
        push(t, false);
        return;
    }
    if (t->ano == 2U) {
        t->ano = 3U;
        if (n < 2U || p[0] != 1U || p[1] == 0U || p[1] > 6U) {
            db_handshake(s, true);
            return;
        }
    }
    if (n >= 3U && p[0] == TTC_FUNCTION && (p[1] == TTC_SESSION_KEY || p[1] == TTC_AUTH)) {
        auth_user(t, p, n);
        push(t, false);
        return;
    }
    uint32_t len = 0U;
    bool more = false;
    uint8_t buf[DB_SQL_MAX];
    const uint8_t *sql = p[0] == TTC_FUNCTION || p[0] == TTC_PIGGYBACK
                             ? find_sql(p, n, &len, &more, buf, s->w->cfg.sql_max)
                             : NULL;
    if (sql == NULL && n >= 2U && p[0] == TTC_FUNCTION &&
        (p[1] == TTC_COMMIT || p[1] == TTC_ROLLBACK)) {
        sql = (const uint8_t *)(p[1] == TTC_COMMIT ? "COMMIT" : "ROLLBACK");
        len = (uint32_t)strlen((const char *)sql);
    }
    if (sql != NULL && db_statement(s, sql, len, false, more || (cut && sql + len == p + n))) {
        push(t, true);
    } else {
        push(t, false);
    }
}

/* 在应答尾部查找 ORA-NNNNN 错误。 / Find an ORA-NNNNN error in the reply tail. */
static void server_message(struct db_session *s)
{
    struct db_tns *t = &s->wire.tns;
    const uint8_t *p = t->tail;
    const uint32_t n = t->tail_len;
    int64_t code = 0;
    const uint8_t *msg = NULL;
    uint32_t msg_len = 0U;
    for (uint32_t i = 0U; i + 9U <= n; ++i) {
        if (memcmp(p + i, "ORA-", 4U) != 0) {
            continue;
        }
        int64_t v = 0;
        uint32_t k = 4U;
        while (k < 9U && p[i + k] >= '0' && p[i + k] <= '9') {
            v = v * 10 + (p[i + k++] - '0');
        }
        if (k != 9U) {
            continue;
        }
        if (v == TTC_NO_DATA) {
            continue;
        }
        code = v;
        msg = p + i;
        while (i + msg_len < n && p[i + msg_len] >= 0x20U && p[i + msg_len] != 0x7fU) {
            ++msg_len;
        }
        break;
    }
    bool statement;
    if (t->ano == 1U && n >= 4U && db_be(p, 4U) == 0xdeadbeefU) {
        t->ano = 2U;
    }
    if (!pop(t, &statement)) {
        return;
    }
    if (statement) {
        db_result(s, code, msg, msg_len, false);
        db_finish(s);
    } else if (t->user_pending && code == 0) {
        db_identity_set(s, true, t->user, t->user_len, false);
        t->user_pending = false;
    }
}

static void tail_append(struct db_tns *t, const uint8_t *p, uint32_t n)
{
    if (n >= DB_TNS_TAIL) {
        memcpy(t->tail, p + n - DB_TNS_TAIL, DB_TNS_TAIL);
        t->tail_len = DB_TNS_TAIL;
        return;
    }
    if (t->tail_len + n > DB_TNS_TAIL) {
        const uint32_t drop = t->tail_len + n - DB_TNS_TAIL;
        memmove(t->tail, t->tail + drop, t->tail_len - drop);
        t->tail_len -= drop;
    }
    memcpy(t->tail + t->tail_len, p, n);
    t->tail_len += n;
}

static bool control(struct db_session *s, uint8_t dir, const struct db_dir *d, uint8_t type)
{
    struct db_tns *t = &s->wire.tns;
    const uint8_t *b = d->buf;
    if (dir == 0U && type == TNS_CONNECT) {
        if (d->used < 20U) {
            return false;
        }
        const uint32_t len = db_be(b + 16U, 2U), off = db_be(b + 18U, 2U);
        if (off >= 8U && len != 0U && off - 8U + len <= d->used) {
            service(s, b + off - 8U, len);
        } else if (len != 0U) {
            t->connect_pending = true;
        }
    } else if (dir == 1U && type == TNS_ACCEPT && d->used >= 6U) {
        t->version = (uint16_t)db_be(b, 2U);
        t->sdu = db_be(b + 4U, 2U);
        if (t->version >= TNS_LARGE_VERSION) {
            t->large = true;
            if (d->used >= 28U && db_be(b + 24U, 4U) != 0U) {
                t->sdu = db_be(b + 24U, 4U);
            }
        }
    }
    return true;
}

enum proto_parse_status tns_parse(struct db_session *s, uint8_t dir, const uint8_t *p, uint32_t n)
{
    struct db_dir *d = &s->dir[dir];
    struct db_tns *t = &s->wire.tns;
    while (n != 0U && !s->encrypted && !s->stopped) {
        if (d->have < 8U) {
            const uint32_t got = db_header(d, p, n, 8U);
            p += got;
            n -= got;
            if (dir == 0U && s->seq == 0U && t->version == 0U && d->have >= 3U && tls(d->hdr)) {
                db_handshake(s, true);
                return PROTO_PARSE_OK;
            }
            if (d->have < 8U) {
                break;
            }
            const uint32_t len = t->large ? db_be(d->hdr, 4U) : db_be(d->hdr, 2U);
            if (len < 8U || d->hdr[4] == 0U || d->hdr[4] > 19U) {
                return PROTO_PARSE_REJECT;
            }
            if (len > DB_WIRE_MAX) {
                return PROTO_PARSE_LIMIT;
            }
            t->type[dir] = d->hdr[4];
            d->left = d->total = len - 8U;
            if (t->type[dir] != TNS_DATA || !t->in_msg[dir]) {
                t->in_msg[dir] = false;
                t->msg_len = dir == 0U ? 0U : t->msg_len;
                if (dir == 1U) {
                    t->tail_len = 0U;
                }
            }
            d->used = dir == 0U ? (t->type[dir] == TNS_DATA ? t->msg_len : 0U)
                                : (t->in_msg[1] ? DB_PREFIX : 0U);
        }
        const uint32_t start = d->total - d->left;
        const uint32_t got = db_body(d, p, n);
        if (dir == 1U && t->type[1] == TNS_DATA && start + got > 2U) {
            const uint32_t skip = start < 2U ? 2U - start : 0U;
            tail_append(t, p + skip, got - skip);
        }
        p += got;
        n -= got;
        if (d->left != 0U) {
            continue;
        }
        d->have = 0U;
        const uint8_t type = t->type[dir];
        if (type != TNS_DATA) {
            if (!control(s, dir, d, type)) {
                return PROTO_PARSE_REJECT;
            }
            continue;
        }
        if (d->total < 2U) {
            return PROTO_PARSE_REJECT;
        }
        const bool eof = t->sdu == 0U || d->total + 8U < t->sdu;
        if (dir == 0U) {
            const uint32_t base = t->msg_len;
            if (d->used >= base + 2U) {
                memmove(d->buf + base, d->buf + base + 2U, d->used - base - 2U);
                t->msg_len = d->used - 2U;
            }
            t->in_msg[0] = !eof;
            if (eof) {
                const uint32_t len = t->msg_len;
                t->msg_len = 0U;
                client_message(s, d->buf, len, len >= DB_PREFIX - 2U);
            }
        } else {
            t->in_msg[1] = !eof;
            if (eof) {
                server_message(s);
                t->tail_len = 0U;
            }
        }
    }
    return d->have == 0U ? PROTO_PARSE_OK : PROTO_PARSE_NEED_MORE;
}
