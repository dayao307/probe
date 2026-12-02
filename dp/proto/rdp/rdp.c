/* TPKT、X.224 及 RDP 安全协商（MS-RDPBCGR）。author : devin_ai */

#include "remote_internal.h"

bool rdp_probe(const uint8_t *p, uint32_t n, uint8_t dir)
{
    return p != NULL && n >= 7U && p[0] == 3U && p[1] == 0U && remote_be16(p + 2U) >= 11U &&
           p[4] >= 6U && p[5] == (dir == 0U ? 0xe0U : 0xd0U);
}

static const char *selected(uint32_t value)
{
    switch (value) {
    case 0U:
        return "RDP";
    case 1U:
        return "TLS";
    case 2U:
        return "CredSSP";
    case 4U:
        return "RDSTLS";
    case 8U:
        return "CredSSP-Extended";
    case 16U:
        return "RDS-AAD";
    default:
        return NULL;
    }
}

static bool negotiation(struct remote_session *s, const uint8_t *p, uint16_t n, uint8_t dir)
{
    static const char cookie[] = "Cookie: mstshash=";
    const uint8_t *user = NULL;
    uint16_t user_len = 0U;
    if (dir == 0U && n >= 2U && p[0] != 1U) {
        uint16_t pos = 0U;
        for (; pos + 1U < n && !(p[pos] == '\r' && p[pos + 1U] == '\n'); ++pos) {
        }
        if (pos + 1U == n) {
            return false;
        }
        if (pos >= sizeof(cookie) - 1U && memcmp(p, cookie, sizeof(cookie) - 1U) == 0) {
            user = p + sizeof(cookie) - 1U;
            user_len = (uint16_t)(pos - (sizeof(cookie) - 1U));
        }
        n = (uint16_t)(n - pos - 2U);
        p += pos + 2U;
    }
    const char *security = dir == 1U && n == 0U ? "RDP" : NULL;
    if (n != 0U) {
        if (n < 8U || p[2] != 8U || p[3] != 0U) {
            return false;
        }
        if (dir == 0U) {
            if (p[0] != 1U ||
                ((p[1] & 8U) == 0U ? n != 8U
                                   : (n != 44U || p[8] != 6U || p[10] != 36U || p[11] != 0U))) {
                return false;
            }
        } else if (n != 8U || (p[0] != 2U && p[0] != 3U)) {
            return false;
        } else if (p[0] == 2U) {
            security = selected(remote_le32(p + 4U));
        }
    }
    if (user != NULL) {
        remote_text_set(s, REMOTE_USER, dir, user, user_len, false);
    }
    if (security != NULL) {
        remote_text_set(s, REMOTE_SECURITY, dir, (const uint8_t *)security,
                        (uint16_t)strlen(security), false);
    }
    return true;
}

enum proto_parse_status rdp_parse(struct remote_session *s, uint8_t dir, const uint8_t *p,
                                  uint32_t len)
{
    struct remote_dir *d = &s->dir[dir];
    if (d->need == 0U) {
        d->need = 4U;
    }
    for (uint32_t i = 0U; i < len && !d->done;) {
        i += remote_take(d, p + i, len - i);
        if (d->used < d->need) {
            break;
        }
        if (d->need == 4U) {
            const uint16_t frame = remote_be16(d->bytes + 2U);
            if (d->bytes[0] != 3U || d->bytes[1] != 0U || frame < 11U) {
                return PROTO_PARSE_REJECT;
            }
            if (frame > 260U) {
                return PROTO_PARSE_LIMIT;
            }
            d->need = frame;
        } else {
            if (!rdp_probe(d->bytes, d->used, dir) || d->bytes[4] + 5U != d->used ||
                !negotiation(s, d->bytes + 11U, (uint16_t)(d->used - 11U), dir)) {
                return PROTO_PARSE_REJECT;
            }
            s->observed = true;
            d->done = true;
        }
    }
    s->complete = s->dir[0].done && s->dir[1].done;
    return s->complete ? PROTO_PARSE_OK : PROTO_PARSE_NEED_MORE;
}
