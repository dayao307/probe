/*
 * URI 多重解码与路径归一化（抗逃逸，DP-IDS-07）。
 * URI multi-round decoding and path normalization (anti-evasion).
 *
 * 处理顺序：定位路径（去 scheme://authority）→ 按原始 '?' 拆出查询 → 每轮执行 %XX、%uXXXX
 * 解码与 overlong/全角 UTF-8 折叠，直到不再变化或达到轮数上限 → '\' 转 '/' → 去除点段并
 * 合并连续 '/'。查询部分只做多轮解码。全部原地进行（解码只会变短），循环次数受长度约束。
 */
#include <string.h>

#include "http.h"

static int hexval(uint8_t c)
{
    if (c >= '0' && c <= '9') {
        return c - '0';
    }
    c = (uint8_t)(c | 0x20U);
    return c >= 'a' && c <= 'f' ? c - 'a' + 10 : -1;
}

static uint32_t utf8_put(uint8_t *out, uint32_t cp)
{
    if (cp < 0x80U) {
        out[0] = (uint8_t)cp;
        return 1U;
    }
    if (cp < 0x800U) {
        out[0] = (uint8_t)(0xC0U | (cp >> 6U));
        out[1] = (uint8_t)(0x80U | (cp & 0x3FU));
        return 2U;
    }
    out[0] = (uint8_t)(0xE0U | (cp >> 12U));
    out[1] = (uint8_t)(0x80U | ((cp >> 6U) & 0x3FU));
    out[2] = (uint8_t)(0x80U | (cp & 0x3FU));
    return 3U;
}

/* 全角 ASCII（U+FF01..U+FF5E）折叠为对应 ASCII，其余码点原样返回。 */
static uint32_t fold_cp(uint32_t cp, uint32_t *flags)
{
    if (cp >= 0xFF01U && cp <= 0xFF5EU) {
        *flags |= HTTP_URI_F_UNICODE;
        return cp - 0xFEE0U;
    }
    return cp;
}

static bool is_cont(uint8_t c) { return (c & 0xC0U) == 0x80U; }

/* 一轮解码；返回是否有变化。 */
static bool decode_round(uint8_t *buf, uint32_t *len, uint32_t *flags, bool first)
{
    const uint32_t n = *len;
    uint32_t o = 0;
    bool changed = false;
    for (uint32_t i = 0; i < n;) {
        const uint8_t c = buf[i];
        if (c == '%') {
            if (i + 2U < n && hexval(buf[i + 1U]) >= 0 && hexval(buf[i + 2U]) >= 0) {
                const uint8_t v = (uint8_t)(hexval(buf[i + 1U]) * 16 + hexval(buf[i + 2U]));
                if (v == '/' || v == '\\') {
                    *flags |= HTTP_URI_F_ENCODED_SLASH;
                }
                if (v == 0U) {
                    *flags |= HTTP_URI_F_NUL;
                }
                buf[o++] = v;
                i += 3U;
                changed = true;
                continue;
            }
            if (i + 5U < n && (buf[i + 1U] == 'u' || buf[i + 1U] == 'U') &&
                hexval(buf[i + 2U]) >= 0 && hexval(buf[i + 3U]) >= 0 && hexval(buf[i + 4U]) >= 0 &&
                hexval(buf[i + 5U]) >= 0) {
                uint32_t cp = 0;
                for (uint32_t k = 2; k < 6U; k++) {
                    cp = cp * 16U + (uint32_t)hexval(buf[i + k]);
                }
                *flags |= HTTP_URI_F_UNICODE;
                cp = fold_cp(cp, flags);
                if (cp == '/' || cp == '\\') {
                    *flags |= HTTP_URI_F_ENCODED_SLASH;
                }
                if (cp == 0U) {
                    *flags |= HTTP_URI_F_NUL;
                }
                o += utf8_put(buf + o, cp);
                i += 6U;
                changed = true;
                continue;
            }
            if (first) {
                *flags |= HTTP_URI_F_BAD_ESCAPE;
            }
        }
        /* overlong 2 字节（C0/C1）与 3 字节（E0 80..9F）编码的 ASCII 折叠为单字节。 */
        if ((c == 0xC0U || c == 0xC1U) && i + 1U < n && is_cont(buf[i + 1U])) {
            buf[o++] = (uint8_t)(((c & 1U) << 6U) | (buf[i + 1U] & 0x3FU));
            *flags |= HTTP_URI_F_OVERLONG;
            i += 2U;
            changed = true;
            continue;
        }
        if (c == 0xE0U && i + 2U < n && buf[i + 1U] >= 0x80U && buf[i + 1U] <= 0x81U &&
            is_cont(buf[i + 2U])) {
            buf[o++] = (uint8_t)(((buf[i + 1U] & 1U) << 6U) | (buf[i + 2U] & 0x3FU));
            *flags |= HTTP_URI_F_OVERLONG;
            i += 3U;
            changed = true;
            continue;
        }
        /* 全角 ASCII 的 UTF-8 形式：EF BC 81..BF（U+FF01..FF3F）、EF BD 80..9E（U+FF40..FF5E）。 */
        if (c == 0xEFU && i + 2U < n && is_cont(buf[i + 2U]) &&
            ((buf[i + 1U] == 0xBCU && buf[i + 2U] >= 0x81U) ||
             (buf[i + 1U] == 0xBDU && buf[i + 2U] <= 0x9EU))) {
            const uint32_t cp =
                0xF000U | ((uint32_t)(buf[i + 1U] & 0x3FU) << 6U) | (buf[i + 2U] & 0x3FU);
            buf[o++] = (uint8_t)fold_cp(cp, flags);
            i += 3U;
            changed = true;
            continue;
        }
        buf[o++] = c;
        i++;
    }
    *len = o;
    return changed;
}

static bool has_escape(const uint8_t *buf, uint32_t n)
{
    for (uint32_t i = 0; i + 2U < n; i++) {
        if (buf[i] == '%' && ((hexval(buf[i + 1U]) >= 0 && hexval(buf[i + 2U]) >= 0) ||
                              buf[i + 1U] == 'u' || buf[i + 1U] == 'U')) {
            return true;
        }
    }
    return false;
}

static void decode_all(uint8_t *buf, uint32_t *len, struct http_uri_norm *res)
{
    for (uint32_t r = 0; r < HTTP_URI_DECODE_ROUNDS; r++) {
        if (!decode_round(buf, len, &res->flags, r == 0U)) {
            return;
        }
        if (r + 1U > res->rounds) {
            res->rounds = (uint8_t)(r + 1U);
        }
        if (r != 0U) {
            res->flags |= HTTP_URI_F_MULTI_ENCODED;
        }
    }
    if (has_escape(buf, *len)) {
        res->flags |= HTTP_URI_F_ROUND_LIMIT | HTTP_URI_F_MULTI_ENCODED;
    }
}

/* RFC 3986 §5.2.4 去点段，同时合并连续 '/'；".." 越过根时停在根并计标志。 */
static uint32_t normalize_path(uint8_t *buf, uint32_t n, uint32_t *flags)
{
    uint32_t o = 0;
    const bool absolute = n != 0U && buf[0] == '/';
    uint32_t i = absolute ? 1U : 0U;
    if (absolute) {
        o = 1U;
    }
    while (i <= n) {
        uint32_t j = i;
        while (j < n && buf[j] != '/') {
            j++;
        }
        const uint32_t seg = j - i;
        const bool last = j >= n;
        if (seg == 0U) {
            if (!last) {
                *flags |= HTTP_URI_F_SLASHES;
            }
        } else if (seg == 1U && buf[i] == '.') {
            *flags |= HTTP_URI_F_DOT_SEGMENT;
        } else if (seg == 2U && buf[i] == '.' && buf[i + 1U] == '.') {
            *flags |= HTTP_URI_F_DOT_SEGMENT;
            const uint32_t floor = absolute ? 1U : 0U;
            if (o <= floor) {
                *flags |= HTTP_URI_F_TRAVERSAL_ROOT;
            } else {
                o--; /* 去掉末尾 '/' */
                while (o > floor && buf[o - 1U] != '/') {
                    o--;
                }
            }
        } else {
            memmove(buf + o, buf + i, seg);
            o += seg;
            if (!last) {
                buf[o++] = '/';
            }
        }
        if (last) {
            break;
        }
        i = j + 1U;
    }
    return o;
}

bool http_uri_normalize(const uint8_t *uri, uint32_t n, uint8_t *out, uint32_t cap,
                        struct http_uri_norm *res)
{
    if (res == NULL) {
        return false;
    }
    memset(res, 0, sizeof(*res));
    if (uri == NULL || out == NULL || cap < 2U || n == 0U) {
        return false;
    }
    if (n == 1U && uri[0] == '*') {
        out[0] = '*';
        res->path_len = res->length = 1U;
        return true;
    }
    uint32_t start = 0;
    if (uri[0] != '/') {
        /* absolute-form：scheme "://" authority；否则为 authority-form（CONNECT）等，无路径。 */
        uint32_t k = 0;
        while (k < n && k < 16U &&
               ((uri[k] >= 'a' && uri[k] <= 'z') || (uri[k] >= 'A' && uri[k] <= 'Z') ||
                (k != 0U && ((uri[k] >= '0' && uri[k] <= '9') || uri[k] == '+' || uri[k] == '-' ||
                             uri[k] == '.')))) {
            k++;
        }
        if (k == 0U || k + 3U > n || memcmp(uri + k, "://", 3U) != 0) {
            return false;
        }
        start = k + 3U;
        while (start < n && uri[start] != '/' && uri[start] != '?' && uri[start] != '#') {
            start++;
        }
        res->flags |= HTTP_URI_F_ABSOLUTE;
    }
    uint32_t qpos = start;
    while (qpos < n && uri[qpos] != '?' && uri[qpos] != '#') {
        qpos++;
    }
    uint32_t plen = qpos - start;
    if (plen > cap) {
        plen = cap;
        res->flags |= HTTP_URI_F_TRUNCATED;
    }
    uint32_t len = 0;
    if (start == qpos) {
        out[0] = '/'; /* absolute-form 无路径时按 "/" */
        len = 1U;
    } else {
        memcpy(out, uri + start, plen);
        len = plen;
        decode_all(out, &len, res);
        for (uint32_t i = 0; i < len; i++) {
            if (out[i] == '\\') {
                out[i] = '/';
                res->flags |= HTTP_URI_F_BACKSLASH;
            }
        }
        len = normalize_path(out, len, &res->flags);
        if (len == 0U) {
            out[0] = '/';
            len = 1U;
        }
    }
    res->path_len = len;
    if (qpos < n && uri[qpos] == '?' && (res->flags & HTTP_URI_F_TRUNCATED) == 0U) {
        uint32_t qend = qpos + 1U;
        while (qend < n && uri[qend] != '#') {
            qend++;
        }
        uint32_t qlen = qend - (qpos + 1U);
        if (len >= cap) {
            qlen = 0U; /* 路径已占满输出：丢弃查询 */
            res->flags |= HTTP_URI_F_TRUNCATED;
        } else {
            if (len + 1U + qlen > cap) {
                qlen = cap - len - 1U;
                res->flags |= HTTP_URI_F_TRUNCATED;
            }
            out[len] = '?';
            memcpy(out + len + 1U, uri + qpos + 1U, qlen);
            decode_all(out + len + 1U, &qlen, res);
            len += 1U + qlen;
        }
    }
    res->length = len;
    return true;
}
