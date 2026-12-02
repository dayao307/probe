/* Telnet NVT / IAC 与明文登录提示（RFC 854、855）。author : devin_ai */

#include "remote_internal.h"

enum iac_state { TEXT, IAC, OPTION, SUBNEG, SUBNEG_IAC };
enum { ERASE_CHARACTER = 247, ERASE_LINE = 248 };
#define SERVER_WINDOW 64U

_Static_assert(REMOTE_TELNET_MAX / 8U <= REMOTE_SSH_FRAME_MAX, "Telnet edit bitmap exceeds buffer");
_Static_assert(SERVER_WINDOW + REMOTE_TEXT_MAX <= REMOTE_SSH_FRAME_MAX,
               "Telnet username exceeds buffer");

bool telnet_probe(const uint8_t *p, uint32_t len, uint8_t dir)
{
    (void)dir;
    return p != NULL && len >= 3U && p[0] == 255U && p[1] >= 251U && p[1] <= 254U;
}

static bool suffix(const struct remote_dir *d, const char *needle)
{
    const size_t n = strlen(needle);
    return d->used >= n && memcmp(d->bytes + d->used - n, needle, n) == 0;
}

static void clear_user(struct remote_dir *d)
{
    d->used = 0U;
    d->need = 0U;
}

static void server(struct remote_session *s, struct remote_dir *d, uint8_t c)
{
    if (c == '\r' || c == '\n') {
        d->used = 0U;
        return;
    }
    if (d->used == SERVER_WINDOW) {
        memmove(d->bytes, d->bytes + 1U, SERVER_WINDOW - 1U);
        --d->used;
    }
    d->bytes[d->used++] = c >= 'A' && c <= 'Z' ? (uint8_t)(c + ('a' - 'A')) : c;
    if ((suffix(d, "login:") && !suffix(d, "last login:")) || suffix(d, "username:")) {
        if (s->expect_result) {
            remote_auth_result(s, REMOTE_FAILED);
        }
        s->expect_result = false;
        s->expect_user = true;
        s->observed = true;
        clear_user(&s->dir[0]);
    } else if (suffix(d, "password:")) {
        s->expect_user = false;
        clear_user(&s->dir[0]);
    } else if (s->expect_result && (suffix(d, "login incorrect") || suffix(d, "login failed") ||
                                    suffix(d, "authentication failed"))) {
        remote_auth_result(s, REMOTE_FAILED);
        s->expect_result = false;
    } else if (s->expect_result && (suffix(d, "last login:") || suffix(d, "login successful"))) {
        remote_auth_result(s, REMOTE_SUCCESS);
        s->complete = true;
    }
}

static void erase_character(struct remote_dir *d)
{
    if (d->used > 0U) {
        --d->used;
        if ((d->bytes[d->used / 8U] & (1U << (d->used % 8U))) != 0U) {
            --d->need;
        }
    }
}

static void client(struct remote_session *s, struct remote_dir *d, uint8_t c)
{
    if (!s->expect_user) {
        return;
    }
    uint8_t *const username = s->dir[1].bytes + SERVER_WINDOW;
    if (c == '\r' || c == '\n') {
        if (d->need != 0U) {
            remote_auth_result(s, REMOTE_UNKNOWN);
            remote_text_set(s, REMOTE_USER, 0U, username,
                            RTE_MIN(d->need, (uint16_t)REMOTE_TEXT_MAX), d->need > REMOTE_TEXT_MAX);
            s->expect_user = false;
            s->expect_result = true;
            if (s->rec.attempts != UINT32_MAX) {
                ++s->rec.attempts;
            }
        }
        clear_user(d);
    } else if (c == 8U || c == 127U) {
        erase_character(d);
    } else if (d->used < UINT16_MAX) {
        /* 位图记录输入字符是否可见；用户名只保留可见前缀。 */
        uint8_t *const mask = &d->bytes[d->used / 8U];
        const uint8_t bit = (uint8_t)(1U << (d->used % 8U));
        if (bit == 1U) {
            *mask = 0U;
        }
        if (c >= 0x20U && c <= 0x7eU) {
            *mask |= bit;
            if (d->need < REMOTE_TEXT_MAX) {
                username[d->need] = c;
            }
            ++d->need;
        } else {
            *mask &= (uint8_t)~bit;
        }
        ++d->used;
    }
}

enum proto_parse_status telnet_parse(struct remote_session *s, uint8_t dir, const uint8_t *p,
                                     uint32_t len)
{
    struct remote_dir *d = &s->dir[dir];
    for (uint32_t i = 0U; i < len && !s->complete; ++i) {
        if (s->budget == REMOTE_TELNET_MAX) {
            return PROTO_PARSE_LIMIT;
        }
        ++s->budget;
        const uint8_t c = p[i];
        switch (d->phase) {
        case TEXT:
            if (c == 255U) {
                d->phase = IAC;
            } else if (dir == 0U) {
                client(s, d, c);
            } else {
                server(s, d, c);
            }
            break;
        case IAC:
            if (dir == 0U && s->expect_user) {
                if (c == ERASE_CHARACTER) {
                    erase_character(d);
                } else if (c == ERASE_LINE) {
                    clear_user(d);
                } else if (c == 255U) {
                    client(s, d, c);
                }
            }
            if (c >= 251U && c <= 254U) {
                d->phase = OPTION;
                s->observed = true;
            } else {
                d->phase = c == 250U ? SUBNEG : TEXT;
            }
            break;
        case OPTION:
            d->phase = TEXT;
            break;
        case SUBNEG:
            if (c == 255U) {
                d->phase = SUBNEG_IAC;
            }
            break;
        case SUBNEG_IAC:
            d->phase = c == 240U ? TEXT : SUBNEG;
            break;
        }
    }
    return s->complete ? PROTO_PARSE_OK : PROTO_PARSE_NEED_MORE;
}
