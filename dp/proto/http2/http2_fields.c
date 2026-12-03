/* author : devin_ai */
#include "http2_internal.h"

#include <string.h>

#include "http_internal.h"

#define HTTP2_HEADER_LIST_CAP (64U * 1024U)

static const uint16_t defaults[HTTP_F_COUNT] = {
    [HTTP_F_METHOD] = 32U,     [HTTP_F_HOST] = 512U,
    [HTTP_F_URI] = 2048U,      [HTTP_F_URI_PATH] = 2048U,
    [HTTP_F_VERSION] = 16U,    [HTTP_F_USER_AGENT] = 2048U,
    [HTTP_F_REFERER] = 2048U,  [HTTP_F_XFF] = 1024U,
    [HTTP_F_COOKIE] = 2048U,   [HTTP_F_REQ_CONTENT_TYPE] = 256U,
    [HTTP_F_AUTH_USER] = 256U, [HTTP_F_RESP_CONTENT_TYPE] = 256U,
    [HTTP_F_LOCATION] = 2048U, [HTTP_F_SERVER] = 512U,
};

bool http2_equal(const uint8_t *p, uint32_t n, const char *str)
{
    return n == strlen(str) && memcmp(p, str, n) == 0;
}

int http2_b64(uint8_t c, bool url)
{
    if (c >= 'A' && c <= 'Z') {
        return c - 'A';
    }
    if (c >= 'a' && c <= 'z') {
        return c - 'a' + 26;
    }
    if (c >= '0' && c <= '9') {
        return c - '0' + 52;
    }
    return c == (url ? '-' : '+') ? 62 : c == (url ? '_' : '/') ? 63 : -1;
}

bool http2_decimal(const uint8_t *p, uint32_t n, uint64_t *v)
{
    if (n == 0U || n > 20U) {
        return false;
    }
    *v = 0U;
    for (uint32_t i = 0U; i < n; ++i) {
        const uint8_t digit = (uint8_t)(p[i] - '0');
        if (digit > 9U || *v > (UINT64_MAX - digit) / 10U) {
            return false;
        }
        *v = *v * 10U + digit;
    }
    return true;
}

static struct http_str string_at(const struct http2_stream *stream, enum http_field id)
{
    const struct http2_field *v = &stream->fields[id];
    return (struct http_str){stream->arena + v->off, v->len, v->truncated};
}

static uint32_t field_max(const struct http2_fields *f, enum http_field id)
{
    const uint32_t schema_max = id == HTTP_F_COOKIE ? 4096U : defaults[id];
    return f->s->cfg->field_max[id] == 0U
               ? defaults[id]
               : RTE_MIN(f->s->cfg->field_max[id], RTE_MIN(schema_max, HPACK_CAPTURE_CAP));
}

void http2_save(struct http2_fields *f, enum http_field id, const uint8_t *p, uint32_t n)
{
    struct http2_stream *t = f->stream;
    struct http2_field *v = &t->fields[id];
    const uint32_t len =
        RTE_MIN(RTE_MIN(n, field_max(f, id)), HTTP2_FIELD_ARENA - (uint32_t)t->used);
    v->off = t->used;
    v->len = (uint16_t)len;
    v->truncated = len != n;
    if (len != 0U) {
        memcpy(t->arena + t->used, p, len);
    }
    t->used += (uint16_t)len;
}

static void append_cookie(struct http2_fields *f, const uint8_t *p, uint32_t n)
{
    struct http2_stream *t = f->stream;
    struct http2_field *cookie = &t->fields[HTTP_F_COOKIE];
    if (cookie->truncated) {
        return;
    }
    if (cookie->len == 0U) {
        http2_save(f, HTTP_F_COOKIE, p, n);
        return;
    }
    const uint32_t cap =
        RTE_MIN(field_max(f, HTTP_F_COOKIE) - cookie->len, HTTP2_FIELD_ARENA - (uint32_t)t->used);
    const uint32_t add = RTE_MIN(n + 2U, cap);
    cookie->truncated = add != n + 2U;
    if (add == 0U) {
        return;
    }
    const uint32_t end = (uint32_t)cookie->off + cookie->len;
    uint8_t *at = t->arena + end;
    if (end < t->used) {
        memmove(at + add, at, t->used - end);
        for (unsigned id = 0U; id < HTTP_F_COUNT; ++id) {
            struct http2_field *v = &t->fields[id];
            if (v->len != 0U && v->off >= end) {
                v->off += (uint16_t)add;
            }
        }
    }
    const uint32_t sep = RTE_MIN(add, 2U);
    memcpy(at, "; ", sep);
    if (add > sep) {
        memcpy(at + sep, p, add - sep);
    }
    cookie->len += (uint16_t)add;
    t->used += (uint16_t)add;
}

static uint32_t utf8_width(uint8_t c)
{
    return c < 0x80U                    ? 1U
           : (c >= 0xc2U && c <= 0xdfU) ? 2U
           : (c >= 0xe0U && c <= 0xefU) ? 3U
           : (c >= 0xf0U && c <= 0xf4U) ? 4U
                                        : 0U;
}

static bool utf8_valid(const uint8_t *p, uint32_t len, uint32_t remaining)
{
    if (len == 0U || len > remaining) {
        return false;
    }
    for (uint32_t i = 1U; i < len; ++i) {
        if ((p[i] & 0xc0U) != 0x80U) {
            return false;
        }
    }
    return len < 3U || !((p[0] == 0xe0U && p[1] < 0xa0U) || (p[0] == 0xedU && p[1] > 0x9fU) ||
                         (p[0] == 0xf0U && p[1] < 0x90U) || (p[0] == 0xf4U && p[1] > 0x8fU));
}

static uint32_t escape(uint8_t *out, uint32_t cap, const uint8_t *p, uint32_t n)
{
    static const uint8_t hex[] = "0123456789abcdef";
    if (n > HPACK_CAPTURE_CAP) {
        return UINT32_MAX;
    }
    uint32_t len = 0U;
    for (uint32_t i = 0U; i < n;) {
        const uint8_t c = p[i];
        const uint32_t width = c >= 0x80U ? utf8_width(c) : 0U;
        const bool multibyte = width > 1U && utf8_valid(p + i, width, n - i);
        const uint32_t need = multibyte               ? width
                              : c < 32U || c >= 127U  ? 6U
                              : c == '"' || c == '\\' ? 2U
                                                      : 1U;
        if (need > cap - len) {
            return UINT32_MAX;
        }
        if (multibyte) {
            memcpy(out + len, p + i, width);
        } else if (need == 6U) {
            memcpy(out + len, "\\u00", 4U);
            out[len + 4U] = hex[c >> 4U];
            out[len + 5U] = hex[c & 15U];
        } else {
            if (need == 2U) {
                out[len] = '\\';
            }
            out[len + need - 1U] = c;
        }
        len += need;
        i += multibyte ? width : 1U;
    }
    return len;
}

static void json_header(struct http2_fields *f, const uint8_t *name, uint32_t nn, const uint8_t *v,
                        uint32_t nv)
{
    const uint32_t cap = RTE_MIN(f->s->cfg->header_max, HTTP2_HEADER_CAP);
    struct http2_stream *t = f->stream;
    const unsigned d = f->dir;
    const uint8_t bit = (uint8_t)(1U << d);
    if (cap == 0U || (t->json_cut & bit) != 0U) {
        return;
    }
    const uint32_t old = t->json_len[d];
    uint32_t pos = old == 0U ? 1U : old;
    uint8_t *out = t->json[d];
    if (cap - RTE_MIN(cap, pos) < 6U) {
        t->json_cut |= bit;
        return;
    }
    out[pos++] = '"';
    const uint32_t k = escape(out + pos, cap - pos - 5U, name, nn);
    if (k == UINT32_MAX) {
        t->json_cut |= bit;
        return;
    }
    pos += k;
    memcpy(out + pos, "\":\"", 3U);
    pos += 3U;
    const uint32_t n = escape(out + pos, cap - pos - 2U, v, nv);
    if (n == UINT32_MAX) {
        t->json_cut |= bit;
        return;
    }
    pos += n;
    out[pos++] = '"';
    out[pos++] = '}';
    if (old == 0U) {
        out[0] = '{';
    } else {
        out[old - 1U] = ',';
    }
    t->json_len[d] = (uint16_t)pos;
}

static void detection_header(struct http2_fields *f, const uint8_t *name, uint32_t nn,
                             const uint8_t *v, uint32_t nv)
{
    struct http2_stream *t = f->stream;
    const unsigned d = f->dir;
    const uint8_t bit = (uint8_t)(1U << d);
    uint16_t *len = &t->header_len[d];
    if ((t->header_cut & bit) != 0U) {
        return;
    }
    if (nn + nv + 4U > HTTP2_HEADER_CAP - (uint32_t)*len) {
        t->header_cut |= bit;
        return;
    }
    uint8_t *out = t->header[d] + *len;
    memcpy(out, name, nn);
    memcpy(out + nn, ": ", 2U);
    memcpy(out + nn + 2U, v, nv);
    memcpy(out + nn + 2U + nv, "\r\n", 2U);
    *len += (uint16_t)(nn + nv + 4U);
}

static bool iequal(const uint8_t *p, uint32_t n, const char *s)
{
    if (n != strlen(s)) {
        return false;
    }
    for (uint32_t i = 0U; i < n; ++i) {
        const uint8_t c = p[i];
        if ((c >= 'A' && c <= 'Z' ? c + 'a' - 'A' : c) != s[i]) {
            return false;
        }
    }
    return true;
}

static void digest_user(struct http2_fields *f, const uint8_t *v, uint32_t n)
{
    uint8_t user[256];
    for (uint32_t i = 0U; i < n;) {
        while (i < n && (v[i] == ' ' || v[i] == '\t' || v[i] == ',')) {
            ++i;
        }
        const uint32_t start = i;
        while (i < n && v[i] != '=' && v[i] != ',' && v[i] != ' ' && v[i] != '\t') {
            ++i;
        }
        const bool username = iequal(v + start, i - start, "username");
        while (i < n && (v[i] == ' ' || v[i] == '\t')) {
            ++i;
        }
        if (i == n || v[i++] != '=') {
            return;
        }
        while (i < n && (v[i] == ' ' || v[i] == '\t')) {
            ++i;
        }
        const bool quoted = i < n && v[i] == '"';
        i += quoted;
        uint32_t len = 0U;
        while (i < n && (quoted ? v[i] != '"' : v[i] != ',' && v[i] != ' ' && v[i] != '\t')) {
            if (quoted && v[i] == '\\' && i + 1U < n) {
                ++i;
            }
            if (username && len < sizeof(user)) {
                user[len] = v[i];
            }
            ++len;
            ++i;
        }
        if (quoted && (i == n || v[i++] != '"')) {
            return;
        }
        if (username) {
            http2_save(f, HTTP_F_AUTH_USER, user, RTE_MIN(len, (uint32_t)sizeof(user)));
            f->stream->fields[HTTP_F_AUTH_USER].truncated |= len > sizeof(user);
            return;
        }
    }
}

static void auth_user(struct http2_fields *f, const uint8_t *v, uint32_t n)
{
    if (n < 6U || n > HPACK_CAPTURE_CAP) {
        return;
    }
    uint8_t user[256];
    uint32_t bits = 0U, acc = 0U, len = 0U;
    if (n >= 7U && iequal(v, 7U, "digest ")) {
        digest_user(f, v + 7U, n - 7U);
    } else if (iequal(v, 6U, "basic ")) {
        for (uint32_t i = 6U; i < n; ++i) {
            const int digit = http2_b64(v[i], false);
            if (digit < 0) {
                return;
            }
            acc = (acc << 6U) | (uint32_t)digit;
            bits += 6U;
            if (bits >= 8U) {
                bits -= 8U;
                const uint8_t c = (uint8_t)(acc >> bits);
                if (c == ':') {
                    http2_save(f, HTTP_F_AUTH_USER, user, RTE_MIN(len, (uint32_t)sizeof(user)));
                    f->stream->fields[HTTP_F_AUTH_USER].truncated |= len > sizeof(user);
                    return;
                }
                if (len < sizeof(user)) {
                    user[len] = c;
                }
                ++len;
            }
        }
    }
}

static void pseudo(struct http2_fields *f, const uint8_t *name, uint32_t nn, const uint8_t *v,
                   uint32_t nv)
{
    static const char *const names[] = {":method",    ":path",   ":scheme",
                                        ":authority", ":status", ":protocol"};
    unsigned i = 0U;
    for (; i < RTE_DIM(names); ++i) {
        if (http2_equal(name, nn, names[i])) {
            break;
        }
    }
    if (f->ordinary || f->trailer || i == RTE_DIM(names) || (i == 4U) != (f->dir == PKT_DIR_S2C) ||
        (f->pseudo & (1U << i)) != 0U || nv == 0U) {
        f->bad = true;
        return;
    }
    f->pseudo |= (uint8_t)(1U << i);
    if (f->stream == NULL) {
        return;
    }
    switch (i) {
    case 0U:
        http2_save(f, HTTP_F_METHOD, v, nv);
        break;
    case 1U:
        http2_save(f, HTTP_F_URI, v, nv);
        break;
    case 3U:
        f->stream->authority = true;
        http2_save(f, HTTP_F_HOST, v, nv);
        break;
    case 4U: {
        uint64_t status;
        if (nv != 3U || !http2_decimal(v, nv, &status) || status < 100U || status > 599U ||
            status == 101U) {
            f->bad = true;
            break;
        }
        f->interim = status < 200U;
        if (!f->interim) {
            f->stream->status = (uint16_t)status;
            memcpy(f->stream->status_text, v, 3U);
        }
        break;
    }
    default:
        break;
    }
}

static bool token_char(uint8_t c)
{
    return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
           (c != 0U && strchr("!#$%&'*+-.^`_|~", c) != NULL);
}

void http2_field(void *ctx, const uint8_t *name, uint32_t nn, const uint8_t *v, uint32_t nv)
{
    struct http2_fields *f = ctx;
    if (nn + nv + 32U > HTTP2_HEADER_LIST_CAP - f->header_bytes) {
        f->limited = true;
    }
    if (f->limited) {
        return;
    }
    f->header_bytes += nn + nv + 32U;
    if (f->bad || nn == 0U || nn > HPACK_CAPTURE_CAP) {
        f->bad |= nn == 0U || nn > HPACK_CAPTURE_CAP;
        return;
    }
    for (uint32_t i = 0U; i < RTE_MIN(nv, HPACK_CAPTURE_CAP); ++i) {
        if (v[i] == '\r' || v[i] == '\n' || v[i] == 0U) {
            f->bad = true;
            return;
        }
    }
    if (name[0] == ':') {
        pseudo(f, name, nn, v, nv);
        return;
    }
    f->ordinary = true;
    for (uint32_t i = 0U; i < nn; ++i) {
        if (!token_char(name[i])) {
            f->bad = true;
            return;
        }
    }
    struct http2_stream *t = f->stream;
    if (t == NULL || f->interim || f->trailer) {
        return;
    }
    const bool request = f->dir == PKT_DIR_C2S;
    const bool cookie = http2_equal(name, nn, "cookie") || http2_equal(name, nn, "set-cookie");
    const bool auth = http2_equal(name, nn, "authorization");
    if (!cookie && !auth && !http2_equal(name, nn, "proxy-authorization")) {
        detection_header(f, name, nn, v, nv);
        json_header(f, name, nn, v, nv);
    }
    if (http2_equal(name, nn, "content-type")) {
        http2_save(f, request ? HTTP_F_REQ_CONTENT_TYPE : HTTP_F_RESP_CONTENT_TYPE, v, nv);
    } else if (http2_equal(name, nn, "content-encoding")) {
        const enum http_encoding encoding = f->encoding_seen ? HTTP_ENC_UNSUPPORTED
                                            : iequal(v, nv, "gzip") || iequal(v, nv, "x-gzip")
                                                ? HTTP_ENC_GZIP
                                            : iequal(v, nv, "deflate")  ? HTTP_ENC_DEFLATE
                                            : iequal(v, nv, "identity") ? HTTP_ENC_NONE
                                                                        : HTTP_ENC_UNSUPPORTED;
        f->encoding_seen = true;
        t->encoding[f->dir] = (uint8_t)encoding;
    } else if (http2_equal(name, nn, "content-length")) {
        uint64_t len;
        const unsigned bit = 1U << f->dir;
        if (!http2_decimal(v, nv, &len) ||
            ((t->lengths & bit) != 0U && t->content_length[f->dir] != len)) {
            f->bad = true;
        } else {
            t->lengths |= (uint8_t)bit;
            t->content_length[f->dir] = len;
        }
    } else if (!request) {
        if (http2_equal(name, nn, "location")) {
            http2_save(f, HTTP_F_LOCATION, v, nv);
        } else if (http2_equal(name, nn, "server")) {
            http2_save(f, HTTP_F_SERVER, v, nv);
        }
    } else if (auth) {
        auth_user(f, v, nv);
    } else if (http2_equal(name, nn, "host") && !t->authority) {
        http2_save(f, HTTP_F_HOST, v, nv);
    } else if (http2_equal(name, nn, "user-agent")) {
        http2_save(f, HTTP_F_USER_AGENT, v, nv);
    } else if (http2_equal(name, nn, "referer")) {
        http2_save(f, HTTP_F_REFERER, v, nv);
    } else if (http2_equal(name, nn, "x-forwarded-for")) {
        http2_save(f, HTTP_F_XFF, v, nv);
    } else if (http2_equal(name, nn, "cookie")) {
        append_cookie(f, v, nv);
    }
}

static void normalized_host(struct http2_stream *t)
{
    const struct http_str raw = string_at(t, HTTP_F_HOST);
    const uint32_t n = RTE_MIN(raw.length, HTTP_HOST_NORM_MAX);
    uint32_t len = 0U;
    bool ipv6 = n != 0U && raw.data[0] == '[';
    for (; len < n; ++len) {
        uint8_t c = raw.data[len];
        if (c == ':' && !ipv6) {
            break;
        }
        if (c == ']') {
            ipv6 = false;
        }
        if (c >= 'A' && c <= 'Z') {
            c = (uint8_t)(c + 'a' - 'A');
        }
        t->hostname[len] = c;
    }
    while (len != 0U && t->hostname[len - 1U] == '.') {
        --len;
    }
    t->hostname_len = (uint16_t)len;
}

static void buf(struct detect_buf *out, uint32_t cap, uint32_t *n, uint16_t id, struct http_str v,
                uint16_t flags)
{
    if (*n < cap && v.length != 0U &&
        detect_buf_init(&out[*n], id, v.data, v.length,
                        flags | (v.truncated ? DETECT_BUF_F_TRUNCATED : 0U))) {
        ++*n;
    }
}

uint32_t http2_buffers(struct http2_session *s, uint8_t d, struct detect_buf *out, uint32_t cap)
{
    if (s == NULL || d > PKT_DIR_S2C || out == NULL || s->latest[d] == NULL) {
        return 0U;
    }
    const struct http2_stream *t = s->latest[d];
    uint32_t n = 0U;
    if (d == PKT_DIR_C2S) {
        const struct http_str raw = string_at(t, HTTP_F_HOST);
        buf(out, cap, &n, HTTP_BUF_METHOD, string_at(t, HTTP_F_METHOD), 0U);
        buf(out, cap, &n, HTTP_BUF_URI_RAW, string_at(t, HTTP_F_URI), 0U);
        buf(out, cap, &n, HTTP_BUF_URI,
            (struct http_str){t->normalized_uri, t->normalized_len,
                              (t->uri_flags & HTTP_URI_F_TRUNCATED) != 0U},
            DETECT_BUF_F_NORMALIZED);
        buf(out, cap, &n, HTTP_BUF_URI_PATH, string_at(t, HTTP_F_URI_PATH),
            DETECT_BUF_F_NORMALIZED);
        buf(out, cap, &n, HTTP_BUF_HOST_RAW, raw, 0U);
        buf(out, cap, &n, HTTP_BUF_HOST,
            (struct http_str){t->hostname, t->hostname_len,
                              raw.truncated || raw.length > HTTP_HOST_NORM_MAX},
            DETECT_BUF_F_NORMALIZED);
        buf(out, cap, &n, HTTP_BUF_USER_AGENT, string_at(t, HTTP_F_USER_AGENT), 0U);
        buf(out, cap, &n, HTTP_BUF_COOKIE, string_at(t, HTTP_F_COOKIE), 0U);
        buf(out, cap, &n, HTTP_BUF_REFERER, string_at(t, HTTP_F_REFERER), 0U);
    } else {
        buf(out, cap, &n, HTTP_BUF_STAT_CODE,
            (struct http_str){t->status_text, t->status != 0U ? 3U : 0U, false}, 0U);
        buf(out, cap, &n, HTTP_BUF_SERVER, string_at(t, HTTP_F_SERVER), 0U);
        buf(out, cap, &n, HTTP_BUF_LOCATION, string_at(t, HTTP_F_LOCATION), 0U);
    }
    buf(out, cap, &n, HTTP_BUF_CONTENT_TYPE,
        string_at(t, d == PKT_DIR_C2S ? HTTP_F_REQ_CONTENT_TYPE : HTTP_F_RESP_CONTENT_TYPE), 0U);
    buf(out, cap, &n, HTTP_BUF_HEADER,
        (struct http_str){t->header[d], t->header_len[d], (t->header_cut & (1U << d)) != 0U}, 0U);
    return n;
}

void http2_headers(struct http2_fields *f)
{
    struct http2_stream *t = f->stream;
    struct http2_session *s = f->s;
    if (f->dir == PKT_DIR_C2S) {
        const struct http_str raw = string_at(t, HTTP_F_URI);
        struct http_uri_norm norm;
        if (http_uri_normalize(raw.data, raw.length, t->normalized_uri, sizeof(t->normalized_uri),
                               &norm)) {
            t->normalized_len = (uint16_t)norm.length;
            t->uri_flags = norm.flags | (raw.truncated ? HTTP_URI_F_TRUNCATED : 0U);
            http2_save(f, HTTP_F_URI_PATH, t->normalized_uri, norm.path_len);
            t->fields[HTTP_F_URI_PATH].truncated |= (t->uri_flags & HTTP_URI_F_TRUNCATED) != 0U;
        }
        normalized_host(t);
    }
    s->latest[f->dir] = t;
    if (s->cfg->detect != NULL) {
        struct detect_buf out[HTTP_BUF_SNAPSHOT_MAX];
        const uint32_t n = http2_buffers(s, f->dir, out, RTE_DIM(out));
        const struct http_detect_ctx e = {
            .session_id = s->session_id,
            .txn_seq = t->seq,
            .direction = f->dir,
            .kind = HTTP_DETECT_HEADERS,
            .count = (uint16_t)n,
            .uri_flags = t->uri_flags,
            .bufs = out,
        };
        s->cfg->detect(s->cfg->arg, &e);
    }
}

struct body_target {
    struct http2_session *s;
    struct http2_stream *t;
    uint8_t d;
};

static void body_chunk(void *ctx, const uint8_t *p, uint32_t n)
{
    const struct body_target *target = ctx;
    struct http2_session *s = target->s;
    struct http2_stream *t = target->t;
    const uint8_t d = target->d;
    const uint64_t off = t->decoded_len[d];
    t->decoded_len[d] = off + RTE_MIN(UINT64_MAX - off, n);
    if (d == PKT_DIR_C2S) {
        const uint32_t cap = RTE_MIN(s->cfg->request_body_max, HTTP2_BODY_CAP);
        const uint32_t save = RTE_MIN(cap - t->body_saved, n);
        if (save != 0U) {
            memcpy(t->body + t->body_saved, p, save);
            t->body_saved += (uint16_t)save;
        }
    }
    const uint32_t cap = s->cfg->body_detect_max != 0U
                             ? RTE_MIN(s->cfg->body_detect_max, DETECT_BUF_MAX_SIZE)
                             : HTTP_DEFAULT_BODY_DETECT;
    if (s->cfg->detect != NULL && off < cap && n != 0U) {
        struct detect_buf b;
        const uint32_t len = RTE_MIN(n, cap - (uint32_t)off);
        if (detect_buf_init(&b, d == PKT_DIR_C2S ? HTTP_BUF_REQUEST_BODY : HTTP_BUF_RESPONSE_BODY,
                            p, len, len != n ? DETECT_BUF_F_TRUNCATED : 0U)) {
            const struct http_detect_ctx e = {
                .session_id = s->session_id,
                .txn_seq = t->seq,
                .direction = d,
                .kind = HTTP_DETECT_BODY,
                .count = 1U,
                .offset = off,
                .bufs = &b,
            };
            s->cfg->detect(s->cfg->arg, &e);
        }
    }
}

void http2_body_end(struct http2_session *s, struct http2_stream *t, unsigned d)
{
    if (t->inflate[d] >= 0) {
        http_inflate_release(s->cfg->inflate_worker, t->inflate[d]);
        t->inflate[d] = -2;
    }
}

void http2_data(struct http2_session *s, struct http2_stream *t, uint8_t d, const uint8_t *p,
                uint32_t n)
{
    const uint64_t off = t->body_len[d];
    t->body_len[d] = off + RTE_MIN(UINT64_MAX - off, n);
    struct body_target target = {.s = s, .t = t, .d = d};
    if (t->encoding[d] == HTTP_ENC_NONE) {
        body_chunk(&target, p, n);
    } else if (t->inflate[d] != -2) {
        struct http_worker *w = s->cfg->inflate_worker;
        if (t->inflate[d] == -1) {
            const int slot = w == NULL || t->encoding[d] == HTTP_ENC_UNSUPPORTED
                                 ? -1
                                 : http_inflate_acquire(w, (enum http_encoding)t->encoding[d]);
            if (slot < 0) {
                t->inflate[d] = -2;
                ++s->stats.limited;
                return;
            }
            t->inflate[d] = (int8_t)slot;
        }
        const enum http_inflate_rc rc =
            http_inflate_feed(w, t->inflate[d], p, n, body_chunk, &target);
        if (rc != HTTP_INFLATE_OK) {
            http2_body_end(s, t, d);
            s->stats.limited += rc == HTTP_INFLATE_LIMIT;
            s->stats.malformed += rc == HTTP_INFLATE_ERROR;
        }
    }
}

static struct http_str utf8(struct http_str original, uint8_t *out)
{
    uint32_t i = 0U, o = 0U;
    for (; i < original.length;) {
        const uint8_t *p = original.data + i;
        const uint32_t len = utf8_width(*p);
        if (len > original.length - i && original.truncated) {
            break;
        }
        if (utf8_valid(p, len, original.length - i)) {
            memcpy(out + o, p, len);
            o += len;
            i += len;
        } else {
            out[o++] = '?';
            ++i;
        }
    }
    return (struct http_str){out, (uint16_t)o, original.truncated};
}

void http2_emit(struct http2_session *s, struct http2_stream *t, enum http_txn_state reason)
{
    http2_body_end(s, t, 0U);
    http2_body_end(s, t, 1U);
    if (s->cfg->emit != NULL) {
        struct http2_txn txn = {
            .http = {.session_id = s->session_id,
                     .req_tsc = t->started,
                     .txn_seq = t->seq,
                     .state = reason,
                     .has_request = (t->seen & 1U) != 0U,
                     .has_status = t->status != 0U,
                     .status = t->status,
                     .req_body_len = t->body_len[0],
                     .resp_body_len = t->body_len[1],
                     .uri_flags = t->uri_flags},
            .stream_id = t->id,
            .content_length = {t->content_length[0], t->content_length[1]},
            .has_content_length = t->lengths,
            .header_json = {{t->json[0], t->json_len[0], (t->json_cut & 1U) != 0U},
                            {t->json[1], t->json_len[1], (t->json_cut & 2U) != 0U}},
            .request_body = {t->body, t->body_saved, false},
        };
        uint8_t clean[HTTP2_FIELD_ARENA];
        uint32_t pos = 0U;
        for (unsigned i = 0U; i < HTTP_F_COUNT; ++i) {
            txn.http.field[i] = utf8(string_at(t, (enum http_field)i), clean + pos);
            pos += txn.http.field[i].length;
        }
        txn.http.field[HTTP_F_VERSION] = (struct http_str){(const uint8_t *)"2", 1U, false};
        const uint64_t hz = s->cfg->tsc_hz;
        if (hz >= 1000U && t->status != 0U && t->response >= t->started) {
            const uint64_t ms = (t->response - t->started) / (hz / 1000U);
            txn.http.has_resp_time = true;
            txn.http.resp_time_ms = (uint32_t)RTE_MIN(ms, UINT32_MAX);
        }
        s->cfg->emit(s->cfg->arg, &txn);
    }
    t->id = 0U;
}
