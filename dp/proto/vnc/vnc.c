/* RFB 握手及可观察的 SecurityResult（RFC 6143）。author : devin_ai */

#include "remote_internal.h"

enum vnc_phase { VERSION, SEC_HEADER, SEC_LIST, SEC_CHOICE, CHALLENGE, RESPONSE, SEC_RESULT };

bool vnc_probe(const uint8_t *p, uint32_t n, uint8_t dir)
{
    (void)dir;
    return p != NULL && n >= 4U && memcmp(p, "RFB ", 4U) == 0;
}

static void select_type(struct remote_session *s, uint32_t type, uint8_t dir)
{
    const char *name = type == 1U    ? "None"
                       : type == 2U  ? "VNCAuth"
                       : type == 16U ? "Tight"
                       : type == 18U ? "TLS"
                       : type == 19U ? "VeNCrypt"
                       : type == 20U ? "SASL"
                                     : "Other";
    remote_text_set(s, REMOTE_SECURITY, dir, (const uint8_t *)name, (uint16_t)strlen(name), false);
    if (type == 2U) {
        s->phase = CHALLENGE;
    } else if (type == 1U && s->minor >= 8U) {
        s->phase = SEC_RESULT;
    } else {
        s->complete = true;
    }
}

static uint8_t minor_version(const uint8_t *p)
{
    if (memcmp(p, "RFB 003.", 8U) != 0 || p[11] != '\n') {
        return 0U;
    }
    for (unsigned i = 8U; i < 11U; ++i) {
        if (p[i] < '0' || p[i] > '9') {
            return 0U;
        }
    }
    if (p[8] == '0' && p[9] == '0' && p[10] >= '3') {
        return (uint8_t)(p[10] - '0');
    }
    return 0U;
}

static bool advance(struct remote_session *s, const uint8_t *p, uint16_t n, uint8_t dir)
{
    switch (s->phase) {
    case VERSION: {
        const uint8_t minor = minor_version(p);
        if (minor == 0U) {
            return false;
        }
        s->dir[dir].done = true;
        s->dir[dir].phase = minor;
        s->observed = true;
        remote_text_set(s, dir == 0U ? REMOTE_CLIENT_VER : REMOTE_SERVER_VER, dir, p, 11U, false);
        if (s->dir[0].done && s->dir[1].done) {
            if (s->dir[0].phase > s->dir[1].phase) {
                return false;
            }
            s->minor = s->dir[0].phase;
            s->phase = SEC_HEADER;
        }
        break;
    }
    case SEC_HEADER:
        if (n == 4U) {
            const uint32_t type = remote_be32(p);
            if (type == 0U) {
                s->complete = true;
            } else {
                select_type(s, type, dir);
            }
        } else if (p[0] == 0U) {
            s->complete = true;
        } else {
            s->security = p[0];
            s->phase = SEC_LIST;
        }
        break;
    case SEC_LIST:
        for (uint16_t i = 0U; i < n; ++i) {
            s->vnc_offered[p[i] / 8U] |= (uint8_t)(1U << (p[i] % 8U));
        }
        s->phase = SEC_CHOICE;
        break;
    case SEC_CHOICE:
        if (p[0] == 0U || (s->vnc_offered[p[0] / 8U] & (1U << (p[0] % 8U))) == 0U) {
            return false;
        }
        select_type(s, p[0], dir);
        break;
    case CHALLENGE:
        s->phase = RESPONSE;
        break;
    case RESPONSE:
        s->rec.attempts = 1U;
        s->phase = SEC_RESULT;
        break;
    case SEC_RESULT: {
        const uint32_t code = remote_be32(p);
        if (code > 2U) {
            return false;
        }
        remote_auth_result(s, code == 0U ? REMOTE_SUCCESS : REMOTE_FAILED);
        s->complete = true;
        break;
    }
    }
    return true;
}

enum proto_parse_status vnc_parse(struct remote_session *s, uint8_t dir, const uint8_t *p,
                                  uint32_t len)
{
    struct remote_dir *d = &s->dir[dir];
    static const uint8_t directions[] = {0U, 1U, 1U, 0U, 1U, 0U, 1U};
    static const uint8_t lengths[] = {12U, 0U, 0U, 1U, 16U, 16U, 4U};
    for (uint32_t i = 0U; i < len && !s->complete;) {
        if (s->phase == VERSION ? d->done : directions[s->phase] != dir) {
            return PROTO_PARSE_NEED_MORE;
        }
        d->need = s->phase == SEC_HEADER ? (s->minor < 7U ? 4U : 1U)
                  : s->phase == SEC_LIST ? s->security
                                         : lengths[s->phase];
        if (s->phase == CHALLENGE || s->phase == RESPONSE) {
            const uint32_t take = RTE_MIN((uint32_t)(d->need - d->used), len - i);
            d->used = (uint16_t)(d->used + take);
            i += take;
        } else {
            i += remote_take(d, p + i, len - i);
        }
        if (d->used == d->need) {
            if (!advance(s, d->bytes, d->used, dir)) {
                return PROTO_PARSE_REJECT;
            }
            d->used = 0U;
        }
    }
    return s->complete ? PROTO_PARSE_OK : PROTO_PARSE_NEED_MORE;
}
