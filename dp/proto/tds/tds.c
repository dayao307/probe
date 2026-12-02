/* SQL Server TDS 7.x PRELOGIN、LOGIN7、SQL Batch 和响应。author : devin_ai */
#include "../db/db_internal.h"

#define TDS_BATCH 1U
#define TDS_REPLY 4U
#define TDS_ATTENTION 6U
#define TDS_LOGIN 0x10U
#define TDS_PRELOGIN 0x12U
#define TDS_COLS 128U
#define TDS_DONE_ATTN 0x20U

static bool tls(const uint8_t *p)
{
    return p[0] == 22U && p[1] == 3U && p[2] <= 4U && db_be(p + 3U, 2U) != 0U &&
           db_be(p + 3U, 2U) <= 16384U;
}

bool tds_probe(const uint8_t *p, uint32_t n, uint8_t dir)
{
    return p != NULL && dir == 0U &&
           ((n >= 5U && tls(p)) ||
            (n >= 8U && (p[0] == TDS_PRELOGIN || p[0] == TDS_LOGIN) && db_be(p + 2U, 2U) >= 8U));
}

static bool prelogin(struct db_session *s, const uint8_t *p, uint32_t n, uint8_t dir)
{
    if (n >= 5U && tls(p)) {
        if (s->count != 0U || s->debt != 0U) {
            return false;
        }
        db_handshake(s, true);
        return true;
    }
    for (uint32_t pos = 0U; pos < n;) {
        if (p[pos] == 0xffU) {
            return true;
        }
        if (n - pos < 5U) {
            return false;
        }
        const uint32_t off = db_be(p + pos + 1U, 2U), len = db_be(p + pos + 3U, 2U);
        if (off > n || len > n - off) {
            return false;
        }
        if (p[pos] == 1U) {
            if (len != 1U || p[off] > 3U) {
                return false;
            }
            if (dir == 1U && (p[off] == 1U || p[off] == 3U)) {
                if (s->count != 0U || s->debt != 0U) {
                    return false;
                }
                db_handshake(s, true);
                return true;
            }
        }
        pos += 5U;
    }
    return false;
}

static bool login7(struct db_session *s, const uint8_t *p, uint32_t n, uint32_t total)
{
    if (n < 86U || db_le(p, 4U) != total) {
        return false;
    }
    const uint32_t v = db_le(p + 4U, 4U);
    if (v < 0x70000000U || v > 0x7fffffffU) {
        return false;
    }
    s->wire.tds.modern = v >= 0x72000000U;
    const bool integrated = (p[25] & 0x80U) != 0U;
    const uint32_t u = db_le(p + 40U, 2U), ul = db_le(p + 42U, 2U) * 2U;
    const uint32_t d = db_le(p + 68U, 2U), dl = db_le(p + 70U, 2U) * 2U;
    if ((!integrated && (u > n || ul > n - u)) || d > n || dl > n - d) {
        return false;
    }
    if (!integrated && ul != 0U) {
        db_identity_set(s, true, p + u, ul, true);
    }
    if (dl != 0U) {
        db_identity_set(s, false, p + d, dl, true);
    }
    return true;
}

static bool batch(struct db_session *s, const uint8_t *p, uint32_t n, uint32_t total)
{
    uint32_t skip = 0U;
    if (s->wire.tds.modern) {
        if (n < 4U) {
            return false;
        }
        skip = db_le(p, 4U);
        if (skip < 4U || skip > n) {
            return false;
        }
        for (uint32_t pos = 4U; pos < skip;) {
            if (skip - pos < 6U) {
                return false;
            }
            const uint32_t len = db_le(p + pos, 4U);
            if (len < 6U || len > skip - pos) {
                return false;
            }
            pos += len;
        }
    }
    if (((total - skip) & 1U) != 0U) {
        return false;
    }
    db_statement(s, p + skip, n - skip, true, total > n);
    return true;
}

static void error_token(struct db_session *s, const uint8_t *p, uint32_t n)
{
    if (n < 8U) {
        return;
    }
    const uint32_t len = db_le(p + 6U, 2U) * 2U;
    if (len <= n - 8U) {
        uint8_t msg[DB_MSG_MAX];
        bool cut = false;
        const uint16_t size = db_utf16(msg, s->w->cfg.msg_max, p + 8U, len, &cut);
        db_result(s, db_le(p, 4U), msg, size, cut);
    }
}

static uint64_t le64(const uint8_t *p)
{
    return (uint64_t)db_le(p, 4U) | (uint64_t)db_le(p + 4U, 4U) << 32U;
}

enum row_encoding { FIXED, BYTE_LEN, WORD_LEN };

struct column {
    uint8_t kind, size;
};

static bool column_type(const uint8_t **p, uint32_t *n, struct column *col)
{
    if (*n == 0U) {
        return false;
    }
    const uint8_t type = **p;
    ++*p;
    --*n;
    unsigned extra = 0U;
    *col = (struct column){FIXED, 0U};
    switch (type) {
    case 0x30:
    case 0x32:
        col->size = 1U;
        break;
    case 0x34:
        col->size = 2U;
        break;
    case 0x38:
    case 0x3a:
    case 0x3b:
    case 0x7a:
        col->size = 4U;
        break;
    case 0x3c:
    case 0x3d:
    case 0x3e:
    case 0x7f:
        col->size = 8U;
        break;
    case 0x24:
    case 0x26:
    case 0x68:
    case 0x6d:
    case 0x6e:
    case 0x6f:
        col->kind = BYTE_LEN;
        extra = 1U;
        break;
    case 0x6a:
    case 0x6c:
        col->kind = BYTE_LEN;
        extra = 3U;
        break;
    case 0x28:
        col->kind = BYTE_LEN;
        break;
    case 0x29:
    case 0x2a:
    case 0x2b:
        col->kind = BYTE_LEN;
        extra = 1U;
        break;
    case 0xa5:
    case 0xad:
        col->kind = WORD_LEN;
        extra = 2U;
        break;
    case 0xa7:
    case 0xaf:
    case 0xe7:
    case 0xef:
        col->kind = WORD_LEN;
        extra = 7U;
        break;
    default:
        return false;
    }
    if (extra > *n || (col->kind == WORD_LEN && db_le(*p, 2U) == UINT16_MAX)) {
        return false;
    }
    *p += extra;
    *n -= extra;
    return true;
}

static bool columns(const uint8_t **p, uint32_t *n, bool modern, struct column *cols,
                    unsigned *count)
{
    if (*n < 2U) {
        return false;
    }
    *count = db_le(*p, 2U);
    *p += 2U;
    *n -= 2U;
    if (*count == UINT16_MAX) {
        *count = 0U;
        return true;
    }
    if (*count > TDS_COLS) {
        return false;
    }
    const unsigned prefix = modern ? 6U : 4U;
    for (unsigned i = 0U; i < *count; ++i) {
        if (*n < prefix) {
            return false;
        }
        *p += prefix;
        *n -= prefix;
        if (!column_type(p, n, &cols[i]) || *n == 0U) {
            return false;
        }
        const unsigned len = 1U + (uint32_t)(**p) * 2U;
        if (len > *n) {
            return false;
        }
        *p += len;
        *n -= len;
    }
    return true;
}

static bool row(const uint8_t **p, uint32_t *n, bool nbc, const struct column *c, unsigned count)
{
    const uint32_t bitmap_len = nbc ? (count + 7U) / 8U : 0U;
    if (count == 0U || bitmap_len > *n) {
        return false;
    }
    const uint8_t *bitmap = *p;
    *p += bitmap_len;
    *n -= bitmap_len;
    for (unsigned i = 0U; i < count; ++i) {
        if (nbc && (bitmap[i / 8U] & (1U << (i % 8U))) != 0U) {
            continue;
        }
        uint32_t len = c[i].size;
        if (c[i].kind != FIXED) {
            const unsigned bytes = c[i].kind == BYTE_LEN ? 1U : 2U;
            if (*n < bytes) {
                return false;
            }
            len = db_le(*p, bytes);
            if (bytes == 2U && len == UINT16_MAX) {
                len = 0U;
            }
            *p += bytes;
            *n -= bytes;
        }
        if (len > *n) {
            return false;
        }
        *p += len;
        *n -= len;
    }
    return true;
}

static bool response(struct db_session *s, const uint8_t *p, uint32_t n, uint32_t total)
{
    if (n != total) {
        return false;
    }
    struct column cols[TDS_COLS];
    unsigned count = 0U;
    while (n != 0U) {
        const uint8_t token = *p++;
        --n;
        if (token == 0xfdU || token == 0xfeU || token == 0xffU) {
            const uint32_t len = s->wire.tds.modern ? 12U : 8U;
            if (n < len) {
                return false;
            }
            const uint32_t flags = db_le(p, 2U);
            const bool ack = (flags & TDS_DONE_ATTN) != 0U;
            if ((flags & 0x10U) != 0U && (!ack || s->wire.tds.attention)) {
                db_rows(s, s->wire.tds.modern ? le64(p + 4U) : db_le(p + 4U, 4U));
            }
            if (ack ? s->wire.tds.attention
                    : !s->wire.tds.attention && (flags & 1U) == 0U && token != 0xffU) {
                struct db_txn *t = db_front(s);
                if (t != NULL && !t->has_code) {
                    db_result(s, ack || (flags & 0x102U) != 0U ? -1 : 0, NULL, 0U, false);
                }
                db_finish(s);
                s->wire.tds.attention = false;
            }
            p += len;
            n -= len;
        } else if (token == 0x81U) {
            if (!columns(&p, &n, s->wire.tds.modern, cols, &count)) {
                return false;
            }
        } else if (token == 0xd1U || token == 0xd2U) {
            if (!row(&p, &n, token == 0xd2U, cols, count)) {
                return false;
            }
        } else if (token == 0x79U) {
            if (n < 4U) {
                return false;
            }
            p += 4U;
            n -= 4U;
        } else if (token == 0xaaU || token == 0xabU || token == 0xe3U || token == 0xadU ||
                   token == 0xa9U || token == 0xedU) {
            if (n < 2U) {
                return false;
            }
            const uint32_t len = db_le(p, 2U);
            p += 2U;
            n -= 2U;
            if (len > n) {
                return false;
            }
            if (token == 0xaaU) {
                error_token(s, p, len);
            } else if (token == 0xe3U && len >= 2U && p[0] == 1U &&
                       (uint32_t)p[1] * 2U <= len - 2U) {
                db_identity_set(s, false, p + 2U, (uint32_t)p[1] * 2U, true);
            }
            p += len;
            n -= len;
        } else {
            return false;
        }
    }
    return true;
}

static bool message(struct db_session *s, uint8_t dir, const struct db_dir *d)
{
    const uint8_t type = s->wire.tds.stream[dir].type;
    const uint8_t *p = d->buf;
    const uint32_t n = d->used;
    if (type == TDS_PRELOGIN || (dir == 1U && s->wire.tds.client_prelogin)) {
        s->wire.tds.client_prelogin = dir == 0U;
        return prelogin(s, p, n, dir);
    }
    if (dir == 0U && type == TDS_LOGIN) {
        return login7(s, p, n, d->total);
    }
    if (dir == 0U && type == TDS_BATCH) {
        return !s->wire.tds.attention && batch(s, p, n, d->total);
    }
    if (dir == 0U && type == TDS_ATTENTION && d->total == 0U) {
        s->wire.tds.attention = true;
        return true;
    }
    return dir == 1U && type == TDS_REPLY && response(s, p, n, d->total);
}

enum proto_parse_status tds_parse(struct db_session *s, uint8_t dir, const uint8_t *p, uint32_t n)
{
    struct db_dir *d = &s->dir[dir];
    struct db_tds_dir *wire = &s->wire.tds.stream[dir];
    while (n != 0U && !s->encrypted && !s->stopped) {
        if (d->have < 8U) {
            uint32_t got = db_header(d, p, n, 1U);
            p += got;
            n -= got;
            const uint32_t hdr = d->hdr[0] == 22U ? 5U : 8U;
            got = db_header(d, p, n, hdr);
            p += got;
            n -= got;
            if (d->have < hdr) {
                break;
            }
            if (hdr == 5U) {
                if (!tls(d->hdr) || wire->active || s->count != 0U || s->debt != 0U) {
                    return PROTO_PARSE_REJECT;
                }
                db_handshake(s, true);
                return PROTO_PARSE_OK;
            }
            const uint32_t size = db_be(d->hdr + 2U, 2U);
            if (size < 8U || (wire->active && wire->type != d->hdr[0])) {
                return PROTO_PARSE_REJECT;
            }
            if (!wire->active) {
                wire->type = d->hdr[0];
                d->total = d->used = 0U;
            }
            wire->eom = (d->hdr[1] & 1U) != 0U;
            wire->active = true;
            d->left = size - 8U;
            if (d->left > DB_WIRE_MAX - d->total) {
                return PROTO_PARSE_LIMIT;
            }
            d->total += d->left;
        }
        const uint32_t got = db_body(d, p, n);
        p += got;
        n -= got;
        if (d->left == 0U) {
            d->have = 0U;
            if (wire->eom) {
                wire->active = false;
                if (!message(s, dir, d)) {
                    return PROTO_PARSE_REJECT;
                }
            }
        }
    }
    return d->have == 0U && !wire->active ? PROTO_PARSE_OK : PROTO_PARSE_NEED_MORE;
}
