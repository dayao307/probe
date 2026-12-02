/* MySQL Classic Protocol 分帧、认证及查询。author : devin_ai */
#include "../db/db_internal.h"

#define MY_DB 0x00000008U
#define MY_COMPRESS 0x00000020U
#define MY_PROTOCOL_41 0x00000200U
#define MY_SSL 0x00000800U
#define MY_SECURE 0x00008000U
#define MY_LEN_AUTH 0x00200000U
#define MY_DEPRECATE_EOF 0x01000000U
#define MY_ZSTD 0x04000000U
#define MY_QUERY_ATTR 0x08000000U
#define MY_MORE 8U
#define MY_MAX 0xffffffU

enum mysql_phase { MY_START, MY_LOGIN, MY_AUTH, MY_COMMAND };
enum mysql_result { MY_FIRST, MY_COLUMNS, MY_COLUMN_END, MY_ROWS };
enum mysql_change_db { MY_DB_NONE, MY_DB_COMMAND, MY_DB_QUERY };

static unsigned lenenc(const uint8_t *p, uint32_t n, uint64_t *value)
{
    if (n == 0U) {
        return 0U;
    }
    if (p[0] < 0xfbU) {
        *value = p[0];
        return 1U;
    }
    const unsigned count = p[0] == 0xfcU ? 2U : p[0] == 0xfdU ? 3U : p[0] == 0xfeU ? 8U : 0U;
    if (count == 0U || n <= count) {
        return 0U;
    }
    *value = 0U;
    for (unsigned i = count; i != 0U; --i) {
        *value = (*value << 8U) | p[i];
    }
    return count + 1U;
}

bool mysql_probe(const uint8_t *p, uint32_t n, uint8_t dir)
{
    if (p == NULL || n < 5U || db_le(p, 3U) == 0U) {
        return false;
    }
    return dir == 1U ? p[3] == 0U && p[4] == 10U && db_le(p, 3U) >= 16U
                     : dir == 0U && p[3] == 1U && n >= 8U && db_le(p, 3U) >= 32U &&
                           (db_le(p + 4U, 4U) & MY_PROTOCOL_41) != 0U;
}

static bool login(struct db_session *s, const uint8_t *p, uint32_t n, uint32_t total)
{
    if (n < 32U) {
        return false;
    }
    const uint32_t caps = db_le(p, 4U) & s->wire.my.server_caps;
    if ((caps & MY_PROTOCOL_41) == 0U) {
        return false;
    }
    if ((caps & MY_SSL) != 0U && total == 32U) {
        db_handshake(s, true);
        return true;
    }
    if ((caps & MY_COMPRESS) != 0U || (caps & MY_ZSTD) != 0U) {
        return false;
    }
    const uint8_t *end = memchr(p + 32U, 0, n - 32U);
    if (end == NULL) {
        return false;
    }
    const uint8_t *user = p + 32U;
    uint32_t pos = (uint32_t)(end - p) + 1U;
    if (pos == n) {
        return false;
    }
    uint64_t auth_len;
    if ((caps & MY_LEN_AUTH) != 0U) {
        const unsigned width = lenenc(p + pos, n - pos, &auth_len);
        if (width == 0U) {
            return false;
        }
        pos += width;
    } else if ((caps & MY_SECURE) != 0U) {
        auth_len = p[pos++];
    } else {
        const uint8_t *auth_end = memchr(p + pos, 0, n - pos);
        if (auth_end == NULL) {
            return false;
        }
        auth_len = (uint64_t)(auth_end - (p + pos)) + 1U;
    }
    if (auth_len > n - pos) {
        return false;
    }
    const uint8_t *database = p + pos + (uint32_t)auth_len;
    const uint8_t *last =
        (caps & MY_DB) != 0U ? memchr(database, 0, (size_t)(p + n - database)) : database;
    if (last == NULL) {
        return false;
    }
    db_identity_set(s, true, user, (uint32_t)(end - user), false);
    db_identity_set(s, false, database, (uint32_t)(last - database), false);
    s->wire.my.caps = caps;
    s->phase = MY_AUTH;
    return true;
}

static bool ok(struct db_session *s, const uint8_t *p, uint32_t n, uint32_t *status)
{
    uint64_t affected, id;
    const unsigned a = lenenc(p + 1U, n - 1U, &affected);
    if (a == 0U) {
        return false;
    }
    const unsigned b = lenenc(p + 1U + a, n - 1U - a, &id);
    if (b == 0U || n - 1U - a - b < 4U) {
        return false;
    }
    *status = db_le(p + 1U + a + b, 2U);
    db_rows(s, affected);
    return true;
}

static bool sql_space(uint8_t c) { return c == ' ' || (c >= '\t' && c <= '\r'); }

static bool identifier_byte(uint8_t c)
{
    return ((c | 32U) >= 'a' && (c | 32U) <= 'z') || (c >= '0' && c <= '9') || c == '_' ||
           c == '$' || c >= 0x80U;
}

static uint16_t use_database(uint8_t *out, uint32_t cap, const uint8_t *p, uint32_t n)
{
    uint32_t i = 0U, len = 0U;
    while (i < n && sql_space(p[i])) {
        ++i;
    }
    if (n - i < 4U || (p[i] | 32U) != 'u' || (p[i + 1U] | 32U) != 's' || (p[i + 2U] | 32U) != 'e' ||
        (!sql_space(p[i + 3U]) && p[i + 3U] != '`')) {
        return 0U;
    }
    i += 3U;
    while (i < n && sql_space(p[i])) {
        ++i;
    }
    if (i < n && p[i] == '`') {
        bool closed = false;
        ++i;
        while (i < n) {
            const uint8_t c = p[i++];
            if (c == 0U) {
                return 0U;
            }
            if (c == '`') {
                if (i == n || p[i] != '`') {
                    closed = true;
                    break;
                }
                ++i;
            }
            if (len < cap) {
                out[len++] = c;
            }
        }
        if (!closed) {
            return 0U;
        }
    } else {
        while (i < n && identifier_byte(p[i])) {
            if (len < cap) {
                out[len++] = p[i];
            }
            ++i;
        }
    }
    while (i < n && sql_space(p[i])) {
        ++i;
    }
    if (i < n && p[i] == ';') {
        ++i;
        while (i < n && sql_space(p[i])) {
            ++i;
        }
    }
    return i == n ? (uint16_t)len : 0U;
}

static bool response(struct db_session *s, const uint8_t *p, uint32_t n, uint32_t total)
{
    const uint8_t change_db = s->wire.my.change_db;
    if (s->count == 0U && s->debt == 0U && change_db == MY_DB_NONE) {
        return true;
    }
    uint32_t status = 0U;
    const bool legacy = (s->wire.my.caps & MY_DEPRECATE_EOF) == 0U;
    if (p[0] == 0xffU) {
        if (n < 3U) {
            return false;
        }
        const unsigned msg = n >= 9U && p[3] == '#' ? 9U : 3U;
        db_result(s, db_le(p + 1U, 2U), p + msg, n - msg, total > n);
    } else if (s->wire.my.result == MY_COLUMNS) {
        if (--s->wire.my.columns == 0U) {
            s->wire.my.result = legacy ? MY_COLUMN_END : MY_ROWS;
        }
        return true;
    } else if (s->wire.my.result == MY_COLUMN_END) {
        if (p[0] != 0xfeU || n != 5U) {
            return false;
        }
        s->wire.my.result = MY_ROWS;
        return true;
    } else if (s->wire.my.result == MY_ROWS) {
        if (p[0] != 0xfeU || total >= MY_MAX || (legacy && n != 5U)) {
            return true;
        }
        if (legacy) {
            status = db_le(p + 3U, 2U);
        } else if (!ok(s, p, n, &status)) {
            return false;
        }
        db_result(s, 0, NULL, 0U, false);
    } else if (p[0] == 0x00U) {
        if (!ok(s, p, n, &status)) {
            return false;
        }
        if (change_db != MY_DB_NONE && (status & MY_MORE) == 0U) {
            db_identity_set(s, false, s->wire.my.database, s->wire.my.database_len, false);
        }
        db_result(s, 0, NULL, 0U, false);
    } else {
        uint64_t columns;
        if (lenenc(p, n, &columns) == 0U || columns == 0U || columns > 65535U ||
            change_db != MY_DB_NONE) {
            return false;
        }
        s->wire.my.columns = (uint32_t)columns;
        s->wire.my.result = MY_COLUMNS;
        return true;
    }
    if ((status & MY_MORE) == 0U) {
        if (change_db != MY_DB_COMMAND) {
            db_finish(s);
        }
        s->wire.my.change_db = MY_DB_NONE;
    }
    s->wire.my.result = MY_FIRST;
    return true;
}

static bool frame(struct db_session *s, uint8_t dir, const struct db_dir *d)
{
    const uint8_t *p = d->buf;
    const uint32_t n = d->used;
    const uint8_t seq = d->hdr[3];
    if (n == 0U) {
        if (dir == 0U && s->wire.my.continuation) {
            s->wire.my.continuation = false;
        }
        if (dir == 1U && s->wire.my.server_continuation) {
            s->wire.my.server_continuation = false;
        }
        return true;
    }
    if (s->phase == MY_START && dir == 1U && seq == 0U && p[0] == 10U) {
        const uint8_t *end = memchr(p + 1U, 0, n - 1U);
        if (end == NULL || p + n - end < 21) {
            return false;
        }
        s->wire.my.server_caps = db_le(end + 14U, 2U) | db_le(end + 19U, 2U) << 16U;
        s->phase = MY_LOGIN;
        return true;
    }
    if (dir == 0U && (s->phase == MY_LOGIN || (s->phase == MY_START && seq == 1U))) {
        if (s->phase == MY_START) {
            s->wire.my.server_caps = UINT32_MAX;
        }
        return login(s, p, n, d->total);
    }
    if (s->phase == MY_AUTH) {
        if (dir == 1U && p[0] == 0U) {
            s->phase = MY_COMMAND;
        }
        return true;
    }
    if (dir == 1U) {
        const bool skip = s->wire.my.server_continuation;
        s->wire.my.server_continuation = d->total == MY_MAX;
        if (skip) {
            return true;
        }
        return response(s, p, n, d->total);
    }
    if (s->wire.my.continuation) {
        s->wire.my.continuation = d->total == MY_MAX;
        return true;
    }
    if (seq != 0U || s->wire.my.change_db != MY_DB_NONE) {
        return false;
    }
    s->phase = MY_COMMAND;
    s->wire.my.continuation = d->total == MY_MAX;
    if (p[0] == 0x03U) {
        unsigned start = 1U;
        if ((s->wire.my.caps & MY_QUERY_ATTR) != 0U) {
            uint64_t params, sets;
            const unsigned a = lenenc(p + start, n - start, &params);
            const unsigned b = a == 0U ? 0U : lenenc(p + start + a, n - start - a, &sets);
            if (b == 0U || params != 0U || sets != 1U) {
                return false;
            }
            start += a + b;
        }
        if (s->count == 0U && s->debt == 0U && n == d->total && n - start <= s->w->cfg.sql_max) {
            s->wire.my.database_len = use_database(s->wire.my.database, sizeof(s->wire.my.database),
                                                   p + start, n - start);
            if (s->wire.my.database_len != 0U) {
                s->wire.my.change_db = MY_DB_QUERY;
            }
        }
        db_statement(s, p + start, n - start, false, d->total > n);
    } else if (p[0] == 0x02U && s->count == 0U && s->debt == 0U) {
        s->wire.my.change_db = MY_DB_COMMAND;
        s->wire.my.database_len = (uint16_t)RTE_MIN(n - 1U, sizeof(s->wire.my.database));
        memcpy(s->wire.my.database, p + 1U, s->wire.my.database_len);
    } else if (p[0] != 0x01U) {
        return false;
    }
    return true;
}

enum proto_parse_status mysql_parse(struct db_session *s, uint8_t dir, const uint8_t *p, uint32_t n)
{
    struct db_dir *d = &s->dir[dir];
    while (n != 0U && !s->encrypted && !s->stopped) {
        if (d->have < 4U) {
            const uint32_t got = db_header(d, p, n, 4U);
            p += got;
            n -= got;
            if (d->have < 4U) {
                break;
            }
            d->left = d->total = db_le(d->hdr, 3U);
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
