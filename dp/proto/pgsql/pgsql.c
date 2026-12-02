/* PostgreSQL v3 启动、查询及响应分帧。author : devin_ai */
#include "../db/db_internal.h"

#define PG_MAJOR_V3 3U
#define PG_SSL 80877103U
#define PG_GSS 80877104U
#define PG_CANCEL 80877102U

enum pg_phase { PG_START, PG_AUTH, PG_READY };

static bool tls_header(const uint8_t *p)
{
    return p[0] == 22U && p[1] == 3U && p[2] <= 4U && db_be(p + 3U, 2U) != 0U &&
           db_be(p + 3U, 2U) <= 16384U;
}

bool pgsql_probe(const uint8_t *p, uint32_t n, uint8_t dir)
{
    if (p == NULL || dir != 0U) {
        return false;
    }
    if (n >= 5U && tls_header(p)) {
        return true;
    }
    if (n < 8U) {
        return false;
    }
    const uint32_t len = db_be(p, 4U), type = db_be(p + 4U, 4U);
    return ((type >> 16U) == PG_MAJOR_V3 && len >= 9U && len <= 10000U) ||
           ((type == PG_SSL || type == PG_GSS) && len == 8U);
}

static const uint8_t *cstring(const uint8_t **p, uint32_t *n, uint32_t *len)
{
    const uint8_t *start = *p;
    const uint8_t *end = memchr(start, 0, *n);
    if (end == NULL) {
        return NULL;
    }
    *len = (uint32_t)(end - start);
    *n -= *len + 1U;
    *p = end + 1U;
    return start;
}

static bool startup(struct db_session *s, const struct db_dir *d)
{
    const uint32_t type = db_be(d->buf, 4U);
    if ((type == PG_SSL || type == PG_GSS) && d->total == 4U) {
        s->wire.pg.negotiation = type == PG_SSL ? 'S' : 'G';
        return true;
    }
    if (type == PG_CANCEL && d->total == 12U) {
        s->stopped = true;
        return true;
    }
    if ((type >> 16U) != PG_MAJOR_V3 || d->total != d->used || d->used < 5U) {
        return false;
    }
    const uint8_t *p = d->buf + 4U;
    uint32_t n = d->used - 4U;
    const uint8_t *user = NULL, *db = NULL;
    uint32_t ulen = 0U, dlen = 0U;
    while (n > 1U) {
        uint32_t klen, vlen;
        const uint8_t *key = cstring(&p, &n, &klen);
        const uint8_t *val = cstring(&p, &n, &vlen);
        if (key == NULL || val == NULL || klen == 0U) {
            return false;
        }
        if (klen == 4U && memcmp(key, "user", 4U) == 0) {
            user = val;
            ulen = vlen;
        } else if (klen == 8U && memcmp(key, "database", 8U) == 0) {
            db = val;
            dlen = vlen;
        }
    }
    if (n != 1U || p[0] != 0U || user == NULL || ulen == 0U) {
        return false;
    }
    db_identity_set(s, true, user, ulen, false);
    db_identity_set(s, false, db == NULL ? user : db, db == NULL ? ulen : dlen, false);
    s->phase = PG_AUTH;
    return true;
}

static void error_response(struct db_session *s, const uint8_t *p, uint32_t n, bool clipped)
{
    const uint8_t *msg = NULL;
    uint32_t msg_len = 0U;
    int64_t code = -1;
    bool msg_cut = false;
    while (n != 0U && p[0] != 0U) {
        const uint8_t field = *p++;
        --n;
        const uint8_t *start = p;
        const uint32_t avail = n;
        uint32_t len;
        const uint8_t *value = cstring(&p, &n, &len);
        if (value == NULL) {
            if (field == 'M' && clipped) {
                msg = start;
                msg_len = avail;
                msg_cut = true;
            }
            break;
        }
        if (field == 'M') {
            msg = value;
            msg_len = len;
        } else if (field == 'C' && len == 5U) {
            int64_t base36 = 0, decimal = 0;
            bool numeric = true, valid = true;
            for (unsigned i = 0U; i < 5U; ++i) {
                const uint8_t v = value[i];
                if (v >= '0' && v <= '9') {
                    base36 = base36 * 36 + v - '0';
                    decimal = decimal * 10 + v - '0';
                } else if (v >= 'A' && v <= 'Z') {
                    base36 = base36 * 36 + v - 'A' + 10;
                    numeric = false;
                } else {
                    valid = false;
                }
            }
            if (valid) {
                code = numeric ? decimal : -base36;
            }
        }
    }
    db_result(s, code, msg, msg_len, msg_cut);
}

static void command_tag(struct db_session *s, const uint8_t *p, uint32_t n)
{
    static const char *const tags[] = {"INSERT ", "UPDATE ", "DELETE ", "SELECT ",
                                       "MERGE ",  "COPY ",   "MOVE ",   "FETCH "};
    if (n == 0U || p[n - 1U] != 0U) {
        return;
    }
    for (unsigned i = 0U; i < RTE_DIM(tags); ++i) {
        const size_t len = strlen(tags[i]);
        if (n <= len || memcmp(p, tags[i], len) != 0) {
            continue;
        }
        unsigned end = n - 1U, start = end;
        while (start > 0U && p[start - 1U] >= '0' && p[start - 1U] <= '9') {
            --start;
        }
        if (start == end || start < len || p[start - 1U] != ' ') {
            return;
        }
        uint64_t rows = 0U;
        for (unsigned j = start; j < end; ++j) {
            const uint64_t digit = p[j] - '0';
            if (rows > (UINT64_MAX - digit) / 10U) {
                return;
            }
            rows = rows * 10U + digit;
        }
        db_rows(s, rows);
        return;
    }
}

static bool group(struct db_session *s, bool statement)
{
    if (s->wire.pg.grouped == 16U) {
        return false;
    }
    if (statement) {
        s->wire.pg.groups |= (uint16_t)(1U << s->wire.pg.grouped);
    }
    ++s->wire.pg.grouped;
    return true;
}

static bool request(struct db_session *s, uint8_t type, const uint8_t *p, uint32_t n,
                    uint32_t total)
{
    if (type == 'Q') {
        const uint8_t *term = memchr(p, 0, n);
        if (s->wire.pg.executing || (total == n && (term == NULL || term != p + n - 1U)) ||
            !group(s, true)) {
            return false;
        }
        db_statement(s, p, term == NULL ? n : (uint32_t)(term - p), false, term == NULL);
    } else if (type == 'P' || type == 'B' || type == 'E') {
        const bool clipped = n != total;
        uint32_t name_len, other_len;
        const uint8_t *name = cstring(&p, &n, &name_len);
        if (name == NULL || name_len > DB_NAME_MAX) {
            return false;
        }
        if (type == 'P') {
            const uint8_t *term = memchr(p, 0, n);
            if (!clipped && (term == NULL || p + n - term < 3 ||
                             (uint32_t)(p + n - term) != 3U + db_be(term + 1U, 2U) * 4U)) {
                return false;
            }
            const uint32_t sql_len = term == NULL ? n : (uint32_t)(term - p);
            s->wire.pg.known = true;
            s->wire.pg.bound = false;
            s->wire.pg.statement_len = (uint16_t)name_len;
            s->wire.pg.sql_len = (uint16_t)RTE_MIN(sql_len, DB_SQL_MAX);
            s->wire.pg.sql_cut = term == NULL || sql_len > DB_SQL_MAX;
            memcpy(s->wire.pg.statement, name, name_len);
            memcpy(s->wire.pg.sql, p, s->wire.pg.sql_len);
        } else if (type == 'B') {
            const uint8_t *other = cstring(&p, &n, &other_len);
            if (other == NULL || !s->wire.pg.known || other_len != s->wire.pg.statement_len ||
                memcmp(other, s->wire.pg.statement, other_len) != 0) {
                return false;
            }
            s->wire.pg.bound = true;
            s->wire.pg.portal_len = (uint16_t)name_len;
            memcpy(s->wire.pg.portal, name, name_len);
        } else {
            if (s->wire.pg.executing || !s->wire.pg.bound || name_len != s->wire.pg.portal_len ||
                memcmp(name, s->wire.pg.portal, name_len) != 0 || n != 4U) {
                return false;
            }
            s->wire.pg.executing = true;
            db_statement(s, s->wire.pg.sql, s->wire.pg.sql_len, false, s->wire.pg.sql_cut);
        }
    } else if (type == 'C') {
        if (n > 1U && p[0] == 'S') {
            s->wire.pg.known = false;
        } else if (n > 1U && p[0] == 'P') {
            s->wire.pg.bound = false;
        }
    } else if (type == 'S') {
        if (n != 0U || !group(s, s->wire.pg.executing)) {
            return false;
        }
        s->wire.pg.executing = false;
    }
    return true;
}

static bool frame(struct db_session *s, uint8_t dir, const struct db_dir *d)
{
    if (s->phase == PG_START) {
        return dir == 0U && startup(s, d);
    }
    const uint8_t type = d->hdr[0];
    if (s->phase == PG_AUTH) {
        if (dir == 1U && type == 'Z' && d->used == 1U) {
            s->phase = PG_READY;
        }
        return true;
    }
    if (dir == 0U) {
        return request(s, type, d->buf, d->used, d->total);
    }
    const bool tracked =
        s->wire.pg.grouped != 0U ? (s->wire.pg.groups & 1U) != 0U : s->wire.pg.executing;
    if (type == 'E' && tracked) {
        error_response(s, d->buf, d->used, d->used != d->total);
    } else if (type == 'C' && tracked) {
        command_tag(s, d->buf, d->used);
    } else if (type == 'Z') {
        if (d->used != 1U || s->wire.pg.grouped == 0U) {
            return false;
        }
        if (tracked) {
            struct db_txn *t = db_front(s);
            if (t != NULL && !t->has_code) {
                db_result(s, 0, NULL, 0U, false);
            }
            db_finish(s);
        }
        s->wire.pg.groups >>= 1U;
        --s->wire.pg.grouped;
    }
    return true;
}

enum proto_parse_status pgsql_parse(struct db_session *s, uint8_t dir, const uint8_t *p, uint32_t n)
{
    struct db_dir *d = &s->dir[dir];
    if (s->wire.pg.negotiation != 0U) {
        if (dir != 1U) {
            return PROTO_PARSE_REJECT;
        }
        const uint8_t reply = *p++;
        --n;
        if (reply == s->wire.pg.negotiation) {
            db_handshake(s, true);
            return PROTO_PARSE_OK;
        }
        if (reply != 'N') {
            return PROTO_PARSE_REJECT;
        }
        s->wire.pg.negotiation = 0U;
    }
    while (n != 0U && !s->encrypted && !s->stopped) {
        const bool plain_header = s->phase == PG_START;
        const uint32_t hdr = plain_header ? 4U : 5U;
        if (d->have < hdr || (plain_header && d->hdr[0] == 22U)) {
            uint32_t got = db_header(d, p, n, hdr);
            p += got;
            n -= got;
            if (d->have < hdr) {
                break;
            }
            if (plain_header && dir == 0U && d->hdr[0] == 22U) {
                got = db_header(d, p, n, 5U);
                p += got;
                n -= got;
                if (d->have < 5U) {
                    break;
                }
                if (!tls_header(d->hdr)) {
                    return PROTO_PARSE_REJECT;
                }
                db_handshake(s, true);
                return PROTO_PARSE_OK;
            }
            const uint32_t len = db_be(d->hdr + (plain_header ? 0U : 1U), 4U);
            if (len < (plain_header ? 8U : 4U)) {
                return PROTO_PARSE_REJECT;
            }
            if (len > DB_WIRE_MAX) {
                return PROTO_PARSE_LIMIT;
            }
            d->left = d->total = len - 4U;
            d->used = 0U;
        }
        const uint32_t got = db_body(d, p, n);
        p += got;
        n -= got;
        if (d->left == 0U) {
            d->have = 0U;
            if (!frame(s, dir, d)) {
                return PROTO_PARSE_REJECT;
            }
        }
    }
    return d->have == 0U ? PROTO_PARSE_OK : PROTO_PARSE_NEED_MORE;
}
