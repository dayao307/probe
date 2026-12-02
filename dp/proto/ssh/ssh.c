/* SSH 标识和首轮 KEXINIT（RFC 4253、HASSH）。author : devin_ai */

#define OPENSSL_API_COMPAT 0x10100000L
#include <openssl/md5.h>

#include "remote_internal.h"

bool ssh_probe(const uint8_t *p, uint32_t len, uint8_t dir)
{
    (void)dir;
    return p != NULL && len >= 4U && memcmp(p, "SSH-", 4U) == 0;
}

static bool banner(struct remote_session *s, struct remote_dir *d, uint8_t dir)
{
    const uint8_t *p = d->bytes;
    uint16_t len = d->used;
    if (len != 0U && p[len - 1U] == '\r') {
        --len;
    }
    if (len < 9U || len > 253U || !ssh_probe(p, len, dir)) {
        return false;
    }
    uint16_t i = 4U;
    for (; i < len && p[i] >= '0' && p[i] <= '9'; ++i) {
    }
    if (i == 4U || i == len || p[i++] != '.') {
        return false;
    }
    const uint16_t minor = i;
    for (; i < len && p[i] >= '0' && p[i] <= '9'; ++i) {
    }
    if (i == minor || i + 1U >= len || p[i] != '-' || p[i + 1U] <= ' ') {
        return false;
    }
    for (i++; i < len; ++i) {
        if (p[i] < 0x20U || p[i] > 0x7eU) {
            return false;
        }
    }
    remote_text_set(s, dir == 0U ? REMOTE_CLIENT_VER : REMOTE_SERVER_VER, dir, p, len, false);
    s->observed = true;
    if (memcmp(p + 4U, "2.0-", 4U) != 0 && !(len >= 10U && memcmp(p + 4U, "1.99-", 5U) == 0)) {
        d->done = true;
    }
    return true;
}

static bool kexinit(struct remote_session *s, uint8_t dir, const uint8_t *p, uint32_t len)
{
    const uint8_t *values[10];
    uint32_t sizes[10];
    if (len < 17U) {
        return false;
    }
    uint32_t at = 17U;
    for (unsigned i = 0U; i < RTE_DIM(sizes); ++i) {
        if (len - at < 4U) {
            return false;
        }
        sizes[i] = remote_be32(p + at);
        at += 4U;
        if (sizes[i] > len - at) {
            return false;
        }
        values[i] = p + at;
        at += sizes[i];
    }
    if (len - at != 5U || p[at] > 1U || remote_be32(p + at + 1U) != 0U) {
        return false;
    }
    const unsigned indexes[] = {0U, 2U + dir, 4U + dir, 6U + dir};
    MD5_CTX md5;
    uint8_t digest[MD5_DIGEST_LENGTH], hex[2U * MD5_DIGEST_LENGTH];
    static const char digits[] = "0123456789abcdef";
    (void)MD5_Init(&md5);
    for (unsigned i = 0U; i < RTE_DIM(indexes); ++i) {
        if (i != 0U) {
            (void)MD5_Update(&md5, ";", 1U);
        }
        (void)MD5_Update(&md5, values[indexes[i]], sizes[indexes[i]]);
    }
    (void)MD5_Final(digest, &md5);
    for (unsigned i = 0U; i < sizeof(digest); ++i) {
        hex[2U * i] = (uint8_t)digits[digest[i] >> 4U];
        hex[2U * i + 1U] = (uint8_t)digits[digest[i] & 15U];
    }
    remote_text_set(s, dir == 0U ? REMOTE_HASSH : REMOTE_HASSH_SERVER, dir, hex, sizeof(hex),
                    false);
    return true;
}

enum proto_parse_status ssh_parse(struct remote_session *s, uint8_t dir, const uint8_t *p,
                                  uint32_t len)
{
    struct remote_dir *d = &s->dir[dir];
    for (uint32_t i = 0U; i < len && !d->done;) {
        if (d->phase == 0U) {
            if (p[i] == '\n') {
                if (banner(s, d, dir)) {
                    d->phase = 1U;
                    d->need = 4U;
                } else if (dir == 0U || ssh_probe(d->bytes, d->used, dir)) {
                    return PROTO_PARSE_REJECT;
                } else if (++d->lines == 16U) {
                    return PROTO_PARSE_LIMIT;
                }
                d->used = 0U;
            } else if (d->used < 255U) {
                d->bytes[d->used++] = p[i];
            } else {
                return PROTO_PARSE_LIMIT;
            }
            ++i;
            continue;
        }
        i += remote_take(d, p + i, len - i);
        if (d->used != d->need) {
            break;
        }
        if (d->phase == 1U) {
            const uint32_t packet = remote_be32(d->bytes);
            if (packet < 12U || packet % 8U != 4U) {
                return PROTO_PARSE_REJECT;
            }
            if (packet > REMOTE_SSH_FRAME_MAX - 4U) {
                return PROTO_PARSE_LIMIT;
            }
            if (++d->lines == 32U) {
                return PROTO_PARSE_LIMIT;
            }
            d->need = (uint16_t)(packet + 4U);
            d->phase = 2U;
        } else {
            const uint8_t pad = d->bytes[4];
            if (pad < 4U || (uint32_t)pad + 5U >= d->need) {
                return PROTO_PARSE_REJECT;
            }
            if (d->bytes[5] == 20U) {
                if (!kexinit(s, dir, d->bytes + 5U, d->need - 5U - pad)) {
                    return PROTO_PARSE_REJECT;
                }
                d->done = true;
            } else if (d->bytes[5] == 21U) {
                d->done = true;
            }
            d->phase = 1U;
            d->need = 4U;
            d->used = 0U;
        }
    }
    s->complete = s->dir[0].done && s->dir[1].done;
    return s->complete ? PROTO_PARSE_OK : PROTO_PARSE_NEED_MORE;
}
