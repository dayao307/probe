/*
 * HTTP/1.x 流式解析状态机（RFC 9110/9112）。每方向一个状态机，逐字节可切分；
 * 行累积缓冲固定，超长行截断；请求字段存于会话内环形区，响应字段存于单份响应区
 * （HTTP/1.x 响应严格按请求顺序返回，同一时刻只有一个响应在解析）。
 */
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

#include "http_internal.h"
#include "pkt_meta.h"

enum http_state {
    ST_START = 0,
    ST_HEADERS,
    ST_BODY,
    ST_CHUNK_SIZE,
    ST_CHUNK_DATA,
    ST_CHUNK_CRLF,
    ST_TRAILERS,
    ST_CLOSE,
    ST_RESYNC,
    ST_TUNNEL,
    ST_DEAD,
};

enum { ROLE_UNKNOWN = 0, ROLE_REQ, ROLE_RESP };
enum { BODY_NONE = 0, BODY_LENGTH, BODY_CHUNKED, BODY_CLOSE };
enum { METHOD_OTHER = 0, METHOD_HEAD, METHOD_CONNECT };

#define MF_HAS_CL (1U << 0)
#define MF_CL_BAD (1U << 1)
#define MF_HAS_TE (1U << 2)
#define MF_TE_CHUNKED (1U << 3)
#define MF_DECODE_STOP (1U << 4)
#define MF_BODY_GAP (1U << 5)
#define MF_DECODE_LIMIT (1U << 6)
#define MF_DECODE_ERROR (1U << 7)

#define TXN_F_REQ (1U << 0)
#define TXN_F_REQ_DONE (1U << 1)
#define TXN_F_RESP (1U << 2)
#define TXN_F_GAP (1U << 3)
#define TXN_F_RESP_DONE (1U << 4) /* 响应已结束、等待请求体结束后输出 */

#define HTTP_MAX_CHUNK_SIZE (UINT64_C(1) << 40)
#define HTTP_MAX_CONTENT_LENGTH (UINT64_C(1) << 52)

static const uint16_t default_limits[HTTP_F_COUNT] = {
    [HTTP_F_METHOD] = 32U,     [HTTP_F_HOST] = 512U,
    [HTTP_F_URI] = 2048U,      [HTTP_F_URI_PATH] = 2048U,
    [HTTP_F_VERSION] = 16U,    [HTTP_F_USER_AGENT] = 2048U,
    [HTTP_F_REFERER] = 2048U,  [HTTP_F_XFF] = 1024U,
    [HTTP_F_COOKIE] = 2048U,   [HTTP_F_REQ_CONTENT_TYPE] = 256U,
    [HTTP_F_AUTH_USER] = 256U, [HTTP_F_RESP_CONTENT_TYPE] = 256U,
    [HTTP_F_LOCATION] = 2048U, [HTTP_F_SERVER] = 512U,
};

/* schema/fields.yaml 的 max_len；配置不得超过该值。 */
static const uint16_t schema_limits[HTTP_F_COUNT] = {
    [HTTP_F_METHOD] = 32U,     [HTTP_F_HOST] = 512U,
    [HTTP_F_URI] = 2048U,      [HTTP_F_URI_PATH] = 2048U,
    [HTTP_F_VERSION] = 16U,    [HTTP_F_USER_AGENT] = 2048U,
    [HTTP_F_REFERER] = 2048U,  [HTTP_F_XFF] = 1024U,
    [HTTP_F_COOKIE] = 4096U,   [HTTP_F_REQ_CONTENT_TYPE] = 256U,
    [HTTP_F_AUTH_USER] = 256U, [HTTP_F_RESP_CONTENT_TYPE] = 256U,
    [HTTP_F_LOCATION] = 2048U, [HTTP_F_SERVER] = 512U,
};

static const char *const known_methods[] = {
    "GET",      "HEAD",      "POST",  "PUT",  "DELETE", "CONNECT", "OPTIONS", "TRACE",  "PATCH",
    "PROPFIND", "PROPPATCH", "MKCOL", "COPY", "MOVE",   "LOCK",    "UNLOCK",  "REPORT", "SEARCH",
};

bool http_worker_init(struct http_worker *worker, const struct http_config *config)
{
    if (worker == NULL || config == NULL) {
        return false;
    }
    memset(worker, 0, sizeof(*worker));
    worker->config = *config;
    for (uint32_t i = 0; i < HTTP_F_COUNT; i++) {
        uint16_t v = config->field_max[i] == 0U ? default_limits[i] : config->field_max[i];
        const uint16_t storage = i < HTTP_F_REQ_COUNT ? HTTP_LINE_MAX : HTTP_RESP_FIELD_MAX;
        v = v > schema_limits[i] ? schema_limits[i] : v;
        worker->config.field_max[i] = v > storage ? storage : v;
    }
    if (worker->config.max_output == 0U) {
        worker->config.max_output = HTTP_DEFAULT_MAX_OUTPUT;
    }
    if (worker->config.max_output > HTTP_LIMIT_MAX_OUTPUT) {
        worker->config.max_output = HTTP_LIMIT_MAX_OUTPUT;
    }
    if (worker->config.max_ratio == 0U) {
        worker->config.max_ratio = HTTP_DEFAULT_MAX_RATIO;
    }
    if (worker->config.max_ratio > 10000U) {
        worker->config.max_ratio = 10000U;
    }
    if (worker->config.body_detect_max == 0U) {
        worker->config.body_detect_max = HTTP_DEFAULT_BODY_DETECT;
    }
    if (worker->config.body_detect_max > DETECT_BUF_MAX_SIZE) {
        worker->config.body_detect_max = DETECT_BUF_MAX_SIZE;
    }
    return http_inflate_pool_init(worker);
}

void http_worker_fini(struct http_worker *worker)
{
    if (worker != NULL) {
        http_inflate_pool_fini(worker);
    }
}

uint16_t http_field_limit(const struct http_worker *worker, enum http_field field)
{
    return (unsigned)field < HTTP_F_COUNT ? worker->config.field_max[field] : 0U;
}

/* ---------- 小工具 ---------- */

static uint8_t lower(uint8_t c) { return (c >= 'A' && c <= 'Z') ? (uint8_t)(c + 32U) : c; }

static bool ieq(const uint8_t *a, uint32_t alen, const char *lit)
{
    const uint32_t n = (uint32_t)strlen(lit);
    if (alen != n) {
        return false;
    }
    for (uint32_t i = 0; i < n; i++) {
        if (lower(a[i]) != (uint8_t)lit[i]) {
            return false;
        }
    }
    return true;
}

static bool is_ows(uint8_t c) { return c == ' ' || c == '\t'; }

static int hexval(uint8_t c)
{
    if (c >= '0' && c <= '9') {
        return c - '0';
    }
    c = lower(c);
    return c >= 'a' && c <= 'f' ? c - 'a' + 10 : -1;
}

static bool is_tchar(uint8_t c)
{
    if ((c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')) {
        return true;
    }
    return c != 0U && strchr("!#$%&'*+-.^_`|~", c) != NULL;
}

static void trim(const uint8_t **p, uint32_t *n)
{
    while (*n != 0U && is_ows((*p)[0])) {
        (*p)++;
        (*n)--;
    }
    while (*n != 0U && is_ows((*p)[*n - 1U])) {
        (*n)--;
    }
}

static bool is_digit(uint8_t c) { return c >= '0' && c <= '9'; }

static bool known_method(const uint8_t *p, uint32_t n)
{
    for (size_t i = 0; i < sizeof(known_methods) / sizeof(known_methods[0]); i++) {
        const uint32_t m = (uint32_t)strlen(known_methods[i]);
        if (n == m && memcmp(p, known_methods[i], m) == 0) {
            return true;
        }
    }
    return false;
}

static bool version_ok(const uint8_t *p, uint32_t n)
{
    return n == 8U && memcmp(p, "HTTP/", 5U) == 0 && p[5] == '1' && p[6] == '.' && is_digit(p[7]);
}

bool http_probe(const uint8_t *data, uint32_t length)
{
    if (data == NULL || length < 4U) {
        return false;
    }
    if (length >= 7U && memcmp(data, "HTTP/1.", 7U) == 0) {
        return true;
    }
    uint32_t i = 0;
    while (i < length && i < 12U && data[i] >= 'A' && data[i] <= 'Z') {
        i++;
    }
    return i < length && data[i] == ' ' && known_method(data, i);
}

/* ---------- 事务表与字段存储 ---------- */

static struct http_txn_slot *txn_at(struct http_session *s, uint32_t k)
{
    return &s->txn[(s->txn_first + k) % HTTP_TXN_MAX];
}

static struct http_txn_slot *txn_find(struct http_session *s, uint32_t ident)
{
    for (uint32_t k = 0; k < s->txn_count; k++) {
        struct http_txn_slot *t = txn_at(s, k);
        if (t->ident == ident) {
            return t;
        }
    }
    return NULL;
}

static uint8_t req_dir(const struct http_session *s)
{
    return s->dir[PKT_DIR_S2C].role == ROLE_REQ ? PKT_DIR_S2C : PKT_DIR_C2S;
}

static uint8_t resp_dir(const struct http_session *s) { return (uint8_t)(1U - req_dir(s)); }

static uint64_t tsc_to_ms(uint64_t diff, uint64_t hz)
{
    return (diff / hz) * 1000U + ((diff % hz) * 1000U) / hz;
}

static uint32_t copy_utf8(uint8_t *dst, const uint8_t *src, uint32_t n, bool cut);

/* 归一化路径以原始字节存放（供检测）；输出 xDR 时按字段上限截取并整理为合法 UTF-8。 */
static void uri_path_view(struct http_session *s, const struct http_txn_slot *t,
                          struct http_str *out)
{
    const bool stored_trunc = (t->truncated & (1U << HTTP_F_URI_PATH)) != 0U;
    if (t->length[HTTP_F_URI_PATH] == 0U && !stored_trunc) {
        return;
    }
    const uint32_t limit = s->worker->config.field_max[HTTP_F_URI_PATH];
    uint32_t n = t->uri_path_len;
    bool cut = stored_trunc;
    if (n > limit) {
        n = limit;
        cut = true;
    }
    out->data = s->worker->emit_buf;
    out->length =
        (uint16_t)copy_utf8(s->worker->emit_buf, s->arena + t->offset[HTTP_F_URI_PATH], n, cut);
    out->truncated = cut;
}

static void txn_pop(struct http_session *s, enum http_txn_state state, bool with_response)
{
    struct http_worker *w = s->worker;
    struct http_txn_slot *t = txn_at(s, 0);
    struct http_txn_view v;
    memset(&v, 0, sizeof(v));
    v.session_id = s->session_id;
    v.req_tsc = t->req_tsc;
    v.txn_seq = t->txn_seq;
    v.state = (t->flags & TXN_F_GAP) != 0U ? HTTP_TXN_GAP : state;
    v.has_request = (t->flags & TXN_F_REQ) != 0U;
    v.req_body_len = t->req_body_len;
    v.resp_body_len = t->resp_body_len;
    for (uint32_t f = 0; f < HTTP_F_REQ_COUNT; f++) {
        if (f != HTTP_F_URI_PATH && (t->length[f] != 0U || (t->truncated & (1U << f)) != 0U)) {
            v.field[f].data = s->arena + t->offset[f];
            v.field[f].length = t->length[f];
            v.field[f].truncated = (t->truncated & (1U << f)) != 0U;
        }
    }
    if (t->length[HTTP_F_URI] != 0U) {
        v.field[HTTP_F_URI].data = w->emit_uri;
        v.field[HTTP_F_URI].length =
            (uint16_t)copy_utf8(w->emit_uri, s->arena + t->offset[HTTP_F_URI],
                                t->length[HTTP_F_URI], v.field[HTTP_F_URI].truncated);
    }
    uri_path_view(s, t, &v.field[HTTP_F_URI_PATH]);
    v.uri_flags = t->uri_flags;
    for (uint32_t i = 0; i < HTTP_FILE_IDS_MAX; i++) {
        if (t->file_id[i] != 0U) {
            v.file_id[v.file_count++] = t->file_id[i];
        }
    }
    if (with_response && (t->flags & TXN_F_RESP) != 0U) {
        v.has_status = true;
        v.status = t->status;
        for (uint32_t f = HTTP_F_REQ_COUNT; f < HTTP_F_COUNT; f++) {
            const uint32_t r = f - HTTP_F_REQ_COUNT;
            if (s->resp_len[r] != 0U || (s->resp_truncated & (1U << r)) != 0U) {
                v.field[f].data = s->resp_field[r];
                v.field[f].length = s->resp_len[r];
                v.field[f].truncated = (s->resp_truncated & (1U << r)) != 0U;
            }
        }
        if (v.has_request && w->config.tsc_hz != 0U && t->resp_tsc >= t->req_tsc) {
            v.has_resp_time = true;
            v.resp_time_ms = (uint32_t)tsc_to_ms(t->resp_tsc - t->req_tsc, w->config.tsc_hz);
        }
    }
    w->stats.txns++;
    if (v.state == HTTP_TXN_GAP) {
        w->stats.txn_gap++;
    } else if (v.state == HTTP_TXN_INCOMPLETE) {
        w->stats.txn_incomplete++;
    }
    if (w->config.emit != NULL) {
        w->config.emit(w->config.arg, &v);
    }
    s->arena_tail = t->arena_end;
    s->txn_first = (uint8_t)((s->txn_first + 1U) % HTTP_TXN_MAX);
    s->txn_count--;
    if (s->txn_count == 0U) {
        s->arena_head = 0U;
        s->arena_tail = 0U;
    }
}

static void reset_resp_fields(struct http_session *s)
{
    memset(s->resp_len, 0, sizeof(s->resp_len));
    s->resp_truncated = 0U;
}

/* 最旧事务的响应已结束：输出并释放响应字段区。 */
static void flush_deferred(struct http_session *s)
{
    if (s->txn_count != 0U && (txn_at(s, 0)->flags & TXN_F_RESP_DONE) != 0U) {
        txn_pop(s, HTTP_TXN_COMPLETE, true);
        reset_resp_fields(s);
    }
}

static bool resp_bound_to_oldest(const struct http_session *s)
{
    const struct http_dir *d = &s->dir[resp_dir(s)];
    return s->txn_count != 0U && (s->txn[s->txn_first].flags & TXN_F_RESP) != 0U &&
           s->txn[s->txn_first].ident == d->ident;
}

static void txn_evict_oldest(struct http_session *s)
{
    s->worker->stats.txn_evicted++;
    const bool bound = resp_bound_to_oldest(s);
    if (!bound && s->resp_skip < UINT8_MAX) {
        s->resp_skip++;
    }
    txn_pop(s, HTTP_TXN_INCOMPLETE, bound);
    if (bound) {
        reset_resp_fields(s);
    }
}

static uint32_t next_seq(struct http_session *s)
{
    uint32_t *seq = s->flow != NULL ? &s->flow->cl2.txn_seq : &s->local_seq;
    if (*seq != UINT32_MAX) {
        (*seq)++;
    }
    return *seq;
}

static struct http_txn_slot *txn_new(struct http_session *s, uint64_t tsc, uint8_t flags)
{
    if (s->txn_count == HTTP_TXN_MAX) {
        txn_evict_oldest(s);
    }
    struct http_txn_slot *t = &s->txn[(s->txn_first + s->txn_count) % HTTP_TXN_MAX];
    memset(t, 0, sizeof(*t));
    t->req_tsc = tsc;
    t->arena_end = s->arena_head;
    t->ident = ++s->next_ident;
    t->txn_seq = next_seq(s);
    t->flags = flags;
    s->txn_count++;
    return t;
}

static bool arena_reserve(struct http_session *s, uint32_t n, uint32_t *offset)
{
    const uint32_t used = s->arena_head - s->arena_tail;
    const uint32_t phys = s->arena_head % HTTP_REQ_ARENA;
    const uint32_t pad = phys + n > HTTP_REQ_ARENA ? HTTP_REQ_ARENA - phys : 0U;
    if (n > HTTP_REQ_ARENA || used > HTTP_REQ_ARENA || pad + n > HTTP_REQ_ARENA - used) {
        return false;
    }
    s->arena_head += pad;
    *offset = s->arena_head % HTTP_REQ_ARENA;
    s->arena_head += n;
    return true;
}

/* 环形区不足时提前输出更旧的事务；循环次数受事务表上限约束。 */
static bool arena_store(struct http_session *s, const struct http_txn_slot *t, uint32_t n,
                        uint32_t *offset)
{
    for (uint32_t i = 0; i < HTTP_TXN_MAX; i++) {
        if (arena_reserve(s, n, offset)) {
            return true;
        }
        if (s->txn_count <= 1U || txn_at(s, 0) == t) {
            return false;
        }
        txn_evict_oldest(s);
    }
    return false;
}

/* 复制并保证 UTF-8 合法：非法字节替换为 '?'；cut 时丢弃末尾被截断的不完整多字节序列。 */
static uint32_t copy_utf8(uint8_t *dst, const uint8_t *src, uint32_t n, bool cut)
{
    uint32_t i = 0;
    uint32_t o = 0;
    while (i < n) {
        const uint8_t c = src[i];
        const uint32_t len = c < 0x80U                    ? 1U
                             : (c >= 0xC2U && c <= 0xDFU) ? 2U
                             : (c >= 0xE0U && c <= 0xEFU) ? 3U
                             : (c >= 0xF0U && c <= 0xF4U) ? 4U
                                                          : 0U;
        bool ok = len != 0U && i + len <= n;
        if (len != 0U && i + len > n && cut) {
            break;
        }
        for (uint32_t k = 1; ok && k < len; k++) {
            ok = (src[i + k] & 0xC0U) == 0x80U;
        }
        if (ok && len >= 3U) {
            const uint8_t b = src[i + 1U];
            ok = !((c == 0xE0U && b < 0xA0U) || (c == 0xEDU && b > 0x9FU) ||
                   (c == 0xF0U && b < 0x90U) || (c == 0xF4U && b > 0x8FU));
        }
        if (!ok) {
            dst[o++] = '?';
            i++;
            continue;
        }
        memcpy(dst + o, src + i, len);
        o += len;
        i += len;
    }
    return o;
}

static void store_req(struct http_session *s, struct http_txn_slot *t, enum http_field f,
                      const uint8_t *p, uint32_t n, bool truncated)
{
    struct http_worker *w = s->worker;
    if (t->length[f] != 0U || (t->truncated & (1U << f)) != 0U) {
        w->stats.anomalies++; /* 重复头部：保留第一个 */
        return;
    }
    const uint32_t limit = w->config.field_max[f];
    if (n > limit) {
        n = limit;
        truncated = true;
    }
    uint32_t offset = 0U;
    if (n != 0U && !arena_store(s, t, n, &offset)) {
        n = 0U;
        truncated = true;
    }
    if (n != 0U) {
        t->offset[f] = (uint16_t)offset;
        /* URI 保留原始字节供 http.uri.raw 检测，输出 xDR 时再整理 UTF-8。 */
        if (f == HTTP_F_URI) {
            memcpy(s->arena + offset, p, n);
            t->length[f] = (uint16_t)n;
        } else {
            t->length[f] = (uint16_t)copy_utf8(s->arena + offset, p, n, truncated);
        }
        t->arena_end = s->arena_head;
    }
    if (truncated) {
        t->truncated = (uint16_t)(t->truncated | (1U << f));
        w->stats.field_truncated++;
    }
}

static void store_uri_path(struct http_session *s, struct http_txn_slot *t,
                           const struct http_uri_norm *res)
{
    struct http_worker *w = s->worker;
    uint32_t offset = 0U;
    t->uri_flags = res->flags;
    w->stats.uri_normalized++;
    if ((res->flags & HTTP_URI_F_EVASION) != 0U) {
        w->stats.uri_evasion++;
    }
    if ((res->flags & HTTP_URI_F_MULTI_ENCODED) != 0U) {
        w->stats.uri_multi_decode++;
    }
    if ((res->flags & HTTP_URI_F_TRAVERSAL_ROOT) != 0U) {
        w->stats.uri_traversal++;
    }
    const bool truncated = (res->flags & HTTP_URI_F_TRUNCATED) != 0U;
    if (truncated) {
        t->truncated = (uint16_t)(t->truncated | (1U << HTTP_F_URI_PATH));
        w->stats.field_truncated++;
    }
    /* 归一化结果与原始 URI 相同（常见情况）时共用字段区，避免长 URL 占双份空间。 */
    if (!truncated && t->length[HTTP_F_URI] == res->length &&
        (t->truncated & (1U << HTTP_F_URI)) == 0U &&
        memcmp(s->arena + t->offset[HTTP_F_URI], w->norm, res->length) == 0) {
        t->offset[HTTP_F_URI_PATH] = t->offset[HTTP_F_URI];
        t->length[HTTP_F_URI_PATH] = (uint16_t)res->length;
        t->uri_path_len = (uint16_t)res->path_len;
        return;
    }
    if (!arena_store(s, t, res->length, &offset)) {
        if (!truncated) {
            t->truncated = (uint16_t)(t->truncated | (1U << HTTP_F_URI_PATH));
            w->stats.field_truncated++;
        }
        return;
    }
    memcpy(s->arena + offset, w->norm, res->length);
    t->offset[HTTP_F_URI_PATH] = (uint16_t)offset;
    t->length[HTTP_F_URI_PATH] = (uint16_t)res->length;
    t->uri_path_len = (uint16_t)res->path_len;
    t->arena_end = s->arena_head;
}

static void store_resp(struct http_session *s, enum http_field f, const uint8_t *p, uint32_t n,
                       bool truncated)
{
    const uint32_t r = f - HTTP_F_REQ_COUNT;
    if (s->resp_len[r] != 0U || (s->resp_truncated & (1U << r)) != 0U) {
        s->worker->stats.anomalies++;
        return;
    }
    const uint32_t limit = s->worker->config.field_max[f];
    if (n > limit) {
        n = limit;
        truncated = true;
    }
    s->resp_len[r] = (uint16_t)copy_utf8(s->resp_field[r], p, n, truncated);
    if (truncated) {
        s->resp_truncated = (uint16_t)(s->resp_truncated | (1U << r));
        s->worker->stats.field_truncated++;
    }
}

/* ---------- 认证用户名 ---------- */

static int b64_value(uint8_t c)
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
    return c == '+' ? 62 : (c == '/' ? 63 : -1);
}

static void auth_user(struct http_session *s, struct http_txn_slot *t, const uint8_t *p, uint32_t n,
                      bool truncated)
{
    uint32_t i = 0;
    while (i < n && !is_ows(p[i])) {
        i++;
    }
    const uint8_t *scheme = p;
    const uint32_t scheme_len = i;
    while (i < n && is_ows(p[i])) {
        i++;
    }
    if (ieq(scheme, scheme_len, "basic")) {
        uint8_t out[HTTP_LINE_MAX];
        uint32_t o = 0;
        uint32_t acc = 0;
        uint32_t bits = 0;
        for (; i < n && o < sizeof(out); i++) {
            const int v = b64_value(p[i]);
            if (v < 0) {
                break;
            }
            acc = (acc << 6U) | (uint32_t)v;
            bits += 6U;
            if (bits >= 8U) {
                bits -= 8U;
                out[o++] = (uint8_t)(acc >> bits);
                if (out[o - 1U] == ':') {
                    store_req(s, t, HTTP_F_AUTH_USER, out, o - 1U, false);
                    return;
                }
            }
            acc &= (1U << bits) - 1U;
        }
        store_req(s, t, HTTP_F_AUTH_USER, out, o, truncated);
        return;
    }
    if (!ieq(scheme, scheme_len, "digest")) {
        return;
    }
    /* auth-param 列表：name OWS "=" OWS (token / quoted-string)，quoted-pair 反转义。 */
    uint8_t value[HTTP_LINE_MAX];
    while (i < n) {
        while (i < n && (is_ows(p[i]) || p[i] == ',')) {
            i++;
        }
        const uint32_t name = i;
        while (i < n && is_tchar(p[i])) {
            i++;
        }
        const uint32_t name_len = i - name;
        while (i < n && is_ows(p[i])) {
            i++;
        }
        if (name_len == 0U || i >= n || p[i] != '=') {
            return;
        }
        i++;
        while (i < n && is_ows(p[i])) {
            i++;
        }
        uint32_t vlen = 0;
        bool closed = true;
        if (i < n && p[i] == '"') {
            closed = false;
            for (i++; i < n;) {
                if (p[i] == '"') {
                    closed = true;
                    i++;
                    break;
                }
                if (p[i] == '\\' && i + 1U < n) {
                    i++;
                }
                value[vlen++] = p[i++];
            }
        } else {
            while (i < n && p[i] != ',' && !is_ows(p[i])) {
                value[vlen++] = p[i++];
            }
        }
        if (ieq(p + name, name_len, "username")) {
            store_req(s, t, HTTP_F_AUTH_USER, value, vlen, truncated && !closed);
            return;
        }
    }
}

/* ---------- 头部 ---------- */

static bool parse_u64(const uint8_t *p, uint32_t n, uint64_t max, uint64_t *out, bool hex)
{
    uint64_t v = 0;
    if (n == 0U || n > 20U) {
        return false;
    }
    for (uint32_t i = 0; i < n; i++) {
        uint32_t d;
        const uint8_t c = lower(p[i]);
        if (is_digit(c)) {
            d = c - '0';
        } else if (hex && c >= 'a' && c <= 'f') {
            d = c - 'a' + 10U;
        } else {
            return false;
        }
        v = v * (hex ? 16U : 10U) + d;
        if (v > max) {
            return false;
        }
    }
    *out = v;
    return true;
}

static void header_te(struct http_dir *d, const uint8_t *p, uint32_t n)
{
    d->msg_flags |= MF_HAS_TE;
    bool last_chunked = false;
    for (uint32_t i = 0; i <= n;) {
        uint32_t j = i;
        while (j < n && p[j] != ',') {
            j++;
        }
        const uint8_t *tok = p + i;
        uint32_t len = j - i;
        trim(&tok, &len);
        if (len != 0U) {
            last_chunked = ieq(tok, len, "chunked");
        }
        i = j + 1U;
    }
    if (last_chunked) {
        d->msg_flags |= MF_TE_CHUNKED;
    } else {
        d->msg_flags &= (uint8_t)~MF_TE_CHUNKED;
    }
}

static void header_ce(struct http_session *s, struct http_dir *d, const uint8_t *p, uint32_t n)
{
    for (uint32_t i = 0; i <= n;) {
        uint32_t j = i;
        while (j < n && p[j] != ',') {
            j++;
        }
        const uint8_t *tok = p + i;
        uint32_t len = j - i;
        trim(&tok, &len);
        i = j + 1U;
        if (len == 0U || ieq(tok, len, "identity")) {
            continue;
        }
        uint8_t enc = HTTP_ENC_UNSUPPORTED;
        if (ieq(tok, len, "gzip") || ieq(tok, len, "x-gzip")) {
            enc = HTTP_ENC_GZIP;
        } else if (ieq(tok, len, "deflate")) {
            enc = HTTP_ENC_DEFLATE;
        }
        /* 多重编码只支持单层，叠加编码按不支持处理。 */
        d->encoding = d->encoding == HTTP_ENC_NONE ? enc : (uint8_t)HTTP_ENC_UNSUPPORTED;
    }
    (void)s;
}

static void header_cl(struct http_session *s, struct http_dir *d, const uint8_t *p, uint32_t n)
{
    /* RFC 9110 §8.6：允许逗号合并的相同值列表（"5, 5"）。 */
    uint64_t v = 0;
    bool have = false;
    for (uint32_t i = 0; i <= n;) {
        uint32_t j = i;
        while (j < n && p[j] != ',') {
            j++;
        }
        const uint8_t *tok = p + i;
        uint32_t len = j - i;
        trim(&tok, &len);
        i = j + 1U;
        uint64_t x = 0;
        if (!parse_u64(tok, len, HTTP_MAX_CONTENT_LENGTH, &x, false) || (have && x != v)) {
            d->msg_flags |= MF_CL_BAD;
            s->worker->stats.anomalies++;
            return;
        }
        v = x;
        have = true;
    }
    if ((d->msg_flags & MF_HAS_CL) != 0U && d->remaining != v) {
        d->msg_flags |= MF_CL_BAD;
        s->worker->stats.anomalies++;
        return;
    }
    d->msg_flags |= MF_HAS_CL;
    d->remaining = v;
}

/* ---------- 检测缓冲区与文件还原辅助 ---------- */

static uint8_t dir_index(const struct http_session *s, const struct http_dir *d)
{
    return (uint8_t)(d - s->dir);
}

/* http.header：按 "name: value\r\n" 追加，超出上限截断并置标志。 */
static void hdr_append(struct http_session *s, struct http_dir *d, const uint8_t *name,
                       uint32_t name_len, const uint8_t *value, uint32_t value_len, bool truncated)
{
    uint8_t *buf = s->hdr[dir_index(s, d)];
    const struct {
        const uint8_t *p;
        uint32_t n;
    } parts[] = {{name, name_len},
                 {(const uint8_t *)": ", 2U},
                 {value, value_len},
                 {(const uint8_t *)"\r\n", 2U}};
    for (uint32_t i = 0; i < sizeof(parts) / sizeof(parts[0]); i++) {
        const uint32_t room = HTTP_HDR_DETECT_MAX - d->hdr_len;
        const uint32_t c = parts[i].n < room ? parts[i].n : room;
        memcpy(buf + d->hdr_len, parts[i].p, c);
        d->hdr_len = (uint16_t)(d->hdr_len + c);
        if (c < parts[i].n) {
            d->hdr_trunc = 1U;
            return;
        }
    }
    if (truncated) {
        d->hdr_trunc = 1U;
    }
}

static bool ieq_prefix(const uint8_t *p, uint32_t n, const char *lit)
{
    const uint32_t len = (uint32_t)strlen(lit);
    return n >= len && ieq(p, len, lit);
}

/* 文件名只保留最后一个路径分量，防止 "../" 或 "C:\\" 前缀影响存储命名。 */
enum fname_mode { FNAME_QUOTED, FNAME_UTF8, FNAME_LATIN1 };

static void set_filename(struct http_session *s, struct http_dir *d, const uint8_t *p, uint32_t n,
                         enum fname_mode mode)
{
    const bool percent = mode != FNAME_QUOTED;
    uint8_t tmp[HTTP_FILENAME_MAX];
    uint32_t o = 0;
    bool trunc = false;
    for (uint32_t i = 0; i < n; i++) {
        uint8_t c = p[i];
        if (percent && c == '%' && i + 2U < n && hexval(p[i + 1U]) >= 0 && hexval(p[i + 2U]) >= 0) {
            c = (uint8_t)(hexval(p[i + 1U]) * 16 + hexval(p[i + 2U]));
            i += 2U;
        } else if (!percent && c == '\\' && i + 1U < n) {
            c = p[++i]; /* quoted-pair */
        }
        if (c == '/' || c == '\\') {
            o = 0U;
            trunc = false;
            continue;
        }
        const uint32_t need = (mode == FNAME_LATIN1 && c >= 0x80U) ? 2U : 1U;
        if (o + need > sizeof(tmp)) {
            trunc = true;
            continue;
        }
        if (need == 2U) {
            tmp[o++] = (uint8_t)(0xC0U | (c >> 6));
            tmp[o++] = (uint8_t)(0x80U | (c & 0x3FU));
            continue;
        }
        tmp[o++] = c;
    }
    const uint8_t dirn = dir_index(s, d);
    d->fname_len = (uint16_t)copy_utf8(s->fname[dirn], tmp, o, trunc);
    d->fname_trunc = trunc ? 1U : 0U;
}

/* Content-Disposition：filename*（RFC 5987/6266）优先于 filename。 */
static void header_disposition(struct http_session *s, struct http_dir *d, const uint8_t *p,
                               uint32_t n)
{
    bool have_ext = false;
    uint32_t i = 0;
    while (i < n) {
        while (i < n && (p[i] == ';' || is_ows(p[i]))) {
            i++;
        }
        const uint32_t name = i;
        while (i < n && p[i] != '=' && p[i] != ';') {
            i++;
        }
        uint32_t name_len = i - name;
        while (name_len != 0U && is_ows(p[name + name_len - 1U])) {
            name_len--;
        }
        if (i >= n || p[i] != '=') {
            continue;
        }
        i++;
        while (i < n && is_ows(p[i])) {
            i++;
        }
        uint32_t vs = i;
        uint32_t ve = i;
        if (i < n && p[i] == '"') {
            vs = ++i;
            while (i < n && p[i] != '"') {
                i += (p[i] == '\\' && i + 1U < n) ? 2U : 1U;
            }
            ve = i < n ? i : n;
            i = ve + 1U;
        } else {
            while (i < n && p[i] != ';') {
                i++;
            }
            ve = i;
            while (ve > vs && is_ows(p[ve - 1U])) {
                ve--;
            }
        }
        if (ieq(p + name, name_len, "filename*")) {
            /* charset'language'value：支持 UTF-8 与 ISO-8859-1，其他字符集退回 filename。 */
            uint32_t q = vs;
            uint32_t quotes = 0;
            uint32_t cs_end = ve;
            while (q < ve && quotes < 2U) {
                if (p[q++] == '\'') {
                    if (quotes++ == 0U) {
                        cs_end = q - 1U;
                    }
                }
            }
            const bool utf8 = ieq(p + vs, cs_end - vs, "utf-8");
            const bool latin1 = ieq(p + vs, cs_end - vs, "iso-8859-1");
            if (quotes == 2U && (utf8 || latin1)) {
                set_filename(s, d, p + q, ve - q, utf8 ? FNAME_UTF8 : FNAME_LATIN1);
                have_ext = true;
            }
        } else if (!have_ext && ieq(p + name, name_len, "filename")) {
            set_filename(s, d, p + vs, ve - vs, FNAME_QUOTED);
        }
    }
}

/* Content-Range: bytes first-last/(total|*)。 */
static void header_range(struct http_dir *d, const uint8_t *p, uint32_t n)
{
    if (!ieq_prefix(p, n, "bytes")) {
        return;
    }
    uint32_t i = 5U;
    while (i < n && is_ows(p[i])) {
        i++;
    }
    const uint8_t *dash = memchr(p + i, '-', n - i);
    const uint8_t *slash = memchr(p + i, '/', n - i);
    if (dash == NULL || slash == NULL || dash > slash) {
        return;
    }
    const uint32_t a = (uint32_t)(dash - p);
    const uint32_t b = (uint32_t)(slash - p);
    uint64_t first = 0;
    uint64_t last = 0;
    uint64_t total = UINT64_MAX;
    if (!parse_u64(p + i, a - i, HTTP_MAX_CONTENT_LENGTH, &first, false) ||
        !parse_u64(p + a + 1U, b - a - 1U, HTTP_MAX_CONTENT_LENGTH, &last, false) || last < first) {
        return;
    }
    if (!(n - b - 1U == 1U && p[b + 1U] == '*') &&
        (!parse_u64(p + b + 1U, n - b - 1U, HTTP_MAX_CONTENT_LENGTH, &total, false) ||
         total <= last)) {
        return;
    }
    d->range_start = first;
    d->range_end = last;
    d->range_total = total;
    d->has_range = 1U;
}

static void header_line(struct http_session *s, struct http_dir *d, const uint8_t *line, uint32_t n,
                        bool truncated)
{
    struct http_worker *w = s->worker;
    if (n != 0U && is_ows(line[0])) {
        w->stats.anomalies++; /* obs-fold：RFC 9112 已废弃，忽略 */
        return;
    }
    const uint8_t *colon = memchr(line, ':', n);
    if (colon == NULL) {
        w->stats.anomalies++;
        return;
    }
    const uint8_t *name = line;
    uint32_t name_len = (uint32_t)(colon - line);
    const uint8_t *value = colon + 1;
    uint32_t value_len = n - name_len - 1U;
    if (name_len != 0U && is_ows(name[name_len - 1U])) {
        w->stats.anomalies++;
    }
    trim(&name, &name_len);
    trim(&value, &value_len);
    if (ieq(name, name_len, "content-length")) {
        header_cl(s, d, value, value_len);
    } else if (ieq(name, name_len, "transfer-encoding")) {
        header_te(d, value, value_len);
    } else if (ieq(name, name_len, "content-encoding")) {
        header_ce(s, d, value, value_len);
    } else if (ieq(name, name_len, "content-disposition")) {
        header_disposition(s, d, value, value_len);
    } else if (ieq(name, name_len, "content-range")) {
        header_range(d, value, value_len);
    }
    if (!ieq(name, name_len, "cookie")) {
        hdr_append(s, d, name, name_len, value, value_len, truncated);
    }
    /* 头部行数上限只限制字段提取，消息边界相关头部始终处理。 */
    if (++d->header_count > HTTP_MAX_HEADERS) {
        w->stats.header_limit++;
        return;
    }
    if (d->role == ROLE_REQ) {
        struct http_txn_slot *t = txn_find(s, d->ident);
        if (t == NULL) {
            return;
        }
        static const struct {
            const char *name;
            enum http_field field;
        } map[] = {
            {"host", HTTP_F_HOST},       {"user-agent", HTTP_F_USER_AGENT},
            {"referer", HTTP_F_REFERER}, {"x-forwarded-for", HTTP_F_XFF},
            {"cookie", HTTP_F_COOKIE},   {"content-type", HTTP_F_REQ_CONTENT_TYPE},
        };
        for (size_t i = 0; i < sizeof(map) / sizeof(map[0]); i++) {
            if (ieq(name, name_len, map[i].name)) {
                store_req(s, t, map[i].field, value, value_len, truncated);
                return;
            }
        }
        if (ieq(name, name_len, "authorization")) {
            auth_user(s, t, value, value_len, truncated);
        }
        return;
    }
    if (!resp_bound_to_oldest(s)) {
        return;
    }
    if (ieq(name, name_len, "content-type")) {
        store_resp(s, HTTP_F_RESP_CONTENT_TYPE, value, value_len, truncated);
    } else if (ieq(name, name_len, "location")) {
        store_resp(s, HTTP_F_LOCATION, value, value_len, truncated);
    } else if (ieq(name, name_len, "server")) {
        store_resp(s, HTTP_F_SERVER, value, value_len, truncated);
    }
}

/* ---------- 消息体 ---------- */

struct body_sink_ctx {
    struct http_session *s;
    struct http_dir *d;
    uint8_t dirn;
    uint32_t txn_seq;
};

static void detect_body(struct http_session *s, struct http_dir *d, uint8_t dirn, uint32_t txn_seq,
                        const uint8_t *p, uint32_t n)
{
    const struct http_config *cfg = &s->worker->config;
    if (cfg->detect == NULL || n == 0U || d->detect_trunc != 0U ||
        d->encoding == HTTP_ENC_UNSUPPORTED) {
        return;
    }
    /* 预算耗尽后只上报一次截断（长度可为 0），与分片边界无关。 */
    const uint32_t room =
        d->detect_body < cfg->body_detect_max ? cfg->body_detect_max - d->detect_body : 0U;
    const uint32_t m = n < room ? n : room;
    if (m < n) {
        d->detect_trunc = 1U;
    }
    struct detect_buf buf;
    if (!detect_buf_init(&buf, d->role == ROLE_REQ ? HTTP_BUF_REQUEST_BODY : HTTP_BUF_RESPONSE_BODY,
                         p, m, m < n ? DETECT_BUF_F_TRUNCATED : 0U)) {
        return;
    }
    const struct http_detect_ctx ctx = {
        .session_id = s->session_id,
        .txn_seq = txn_seq,
        .direction = dirn,
        .kind = HTTP_DETECT_BODY,
        .count = 1U,
        .offset = d->decoded_offset,
        .bufs = &buf,
    };
    s->worker->stats.detect_body++;
    cfg->detect(cfg->arg, &ctx);
    d->detect_body += m;
}

static void file_data(struct http_session *s, struct http_dir *d, uint8_t dirn, const uint8_t *p,
                      uint32_t n, uint8_t flags)
{
    const struct http_config *cfg = &s->worker->config;
    if (d->file_id == 0U || cfg->file == NULL || n == 0U || d->encoding == HTTP_ENC_UNSUPPORTED) {
        return;
    }
    struct http_file_event ev;
    memset(&ev, 0, sizeof(ev));
    ev.session_id = s->session_id;
    ev.file_id = d->file_id;
    ev.txn_seq = d->file_seq;
    ev.direction = dirn;
    ev.type = HTTP_FILE_DATA;
    ev.flags = (uint16_t)(((flags & HTTP_BODY_F_DECODED) != 0U ? HTTP_FILE_F_DECODED : 0U) |
                          ((flags & HTTP_BODY_F_GAP) != 0U ? HTTP_FILE_F_GAP : 0U));
    ev.data = p;
    ev.length = n;
    ev.offset = d->decoded_offset;
    (void)cfg->file(cfg->arg, &ev);
}

static void deliver(struct http_session *s, struct http_dir *d, uint8_t dirn, uint32_t txn_seq,
                    const uint8_t *p, uint32_t n, uint8_t flags)
{
    const struct http_config *cfg = &s->worker->config;
    detect_body(s, d, dirn, txn_seq, p, n);
    file_data(s, d, dirn, p, n, flags);
    if (cfg->body == NULL) {
        d->decoded_offset += n;
        return;
    }
    const struct http_body_chunk chunk = {
        .session_id = s->session_id,
        .txn_seq = txn_seq,
        .direction = dirn,
        .flags = flags,
        .data = p,
        .length = n,
        .offset = d->decoded_offset,
    };
    cfg->body(cfg->arg, &chunk);
    d->decoded_offset += n;
}

static void inflate_sink(void *ctx, const uint8_t *data, uint32_t length)
{
    struct body_sink_ctx *c = ctx;
    deliver(c->s, c->d, c->dirn, c->txn_seq, data, length, HTTP_BODY_F_DECODED);
}

static void stop_decode(struct http_session *s, struct http_dir *d, uint8_t flag)
{
    if (d->slot >= 0) {
        http_inflate_release(s->worker, d->slot);
        d->slot = -1;
    }
    d->msg_flags |= MF_DECODE_STOP | flag;
}

static struct http_txn_slot *dir_txn(struct http_session *s, const struct http_dir *d)
{
    if (d->role == ROLE_REQ) {
        return txn_find(s, d->ident);
    }
    return resp_bound_to_oldest(s) ? txn_at(s, 0) : NULL;
}

static void body_bytes(struct http_session *s, uint8_t dirn, const uint8_t *p, uint32_t n)
{
    struct http_dir *d = &s->dir[dirn];
    struct http_txn_slot *t = dir_txn(s, d);
    const uint32_t seq = t != NULL ? t->txn_seq : 0U;
    if (t != NULL) {
        uint64_t *len = d->role == ROLE_REQ ? &t->req_body_len : &t->resp_body_len;
        *len += n;
    }
    d->body_offset += n;
    if ((d->msg_flags & MF_DECODE_STOP) != 0U) {
        return;
    }
    if (d->slot >= 0) {
        struct body_sink_ctx ctx = {s, d, dirn, seq};
        const enum http_inflate_rc rc =
            http_inflate_feed(s->worker, d->slot, p, n, inflate_sink, &ctx);
        if (rc == HTTP_INFLATE_LIMIT) {
            stop_decode(s, d, MF_DECODE_LIMIT);
        } else if (rc == HTTP_INFLATE_ERROR) {
            stop_decode(s, d, MF_DECODE_ERROR);
        } else if (rc == HTTP_INFLATE_END) {
            d->decode_done = 1U;
        }
        return;
    }
    if (d->encoding == HTTP_ENC_GZIP || d->encoding == HTTP_ENC_DEFLATE) {
        return; /* 无解压槽位：不交付未解码的压缩数据 */
    }
    deliver(s, d, dirn, seq, p, n, (d->msg_flags & MF_BODY_GAP) != 0U ? HTTP_BODY_F_GAP : 0U);
}

static void reset_message(struct http_dir *d)
{
    d->body_mode = BODY_NONE;
    d->encoding = HTTP_ENC_NONE;
    d->msg_flags = 0U;
    d->decode_done = 0U;
    d->detect_trunc = 0U;
    d->header_count = 0U;
    d->header_bytes = 0U;
    d->remaining = 0U;
    d->body_offset = 0U;
    d->decoded_offset = 0U;
    d->blank_lines = 0U;
    d->file_id = 0U;
    d->detect_body = 0U;
    d->fname_len = 0U;
    d->fname_trunc = 0U;
    d->hdr_len = 0U;
    d->hdr_trunc = 0U;
    d->has_range = 0U;
}

/* 文件结束：正常结束或放弃（truncated）。返回后 file_id 清零。 */
static void file_end(struct http_session *s, struct http_dir *d, bool truncated)
{
    const struct http_config *cfg = &s->worker->config;
    if (d->file_id == 0U || cfg->file == NULL) {
        d->file_id = 0U;
        return;
    }
    struct http_file_event ev;
    memset(&ev, 0, sizeof(ev));
    ev.session_id = s->session_id;
    ev.file_id = d->file_id;
    ev.txn_seq = d->file_seq;
    ev.direction = dir_index(s, d);
    ev.type = HTTP_FILE_END;
    uint16_t flags = 0U;
    flags |= (d->msg_flags & MF_BODY_GAP) != 0U ? HTTP_FILE_F_GAP : 0U;
    flags |= (d->msg_flags & MF_DECODE_LIMIT) != 0U ? HTTP_FILE_F_LIMIT : 0U;
    flags |= (d->msg_flags & MF_DECODE_ERROR) != 0U ? HTTP_FILE_F_ERROR : 0U;
    flags |= (d->encoding == HTTP_ENC_GZIP || d->encoding == HTTP_ENC_DEFLATE) ? HTTP_FILE_F_DECODED
                                                                               : 0U;
    /* HTTP 帧结束但压缩流未到结尾：文件不完整。 */
    if (d->slot >= 0 && d->decode_done == 0U &&
        (d->msg_flags & (MF_DECODE_LIMIT | MF_DECODE_ERROR)) == 0U) {
        truncated = true;
    }
    flags |= truncated ? HTTP_FILE_F_TRUNCATED : 0U;
    ev.flags = flags;
    ev.size = d->decoded_offset;
    s->worker->stats.file_end++;
    if (truncated) {
        s->worker->stats.file_truncated++;
    }
    d->file_id = 0U;
    (void)cfg->file(cfg->arg, &ev);
}

static void tunnel(struct http_session *s)
{
    s->worker->stats.tunnels++;
    s->dir[0].state = ST_TUNNEL;
    s->dir[1].state = ST_TUNNEL;
}

/* 消息结束：请求方向标记请求完成；响应方向输出事务（1xx 临时响应除外）。 */
static void message_end(struct http_session *s, uint8_t dirn)
{
    struct http_dir *d = &s->dir[dirn];
    struct http_txn_slot *t = dir_txn(s, d);
    if (d->body_mode != BODY_NONE) {
        uint8_t flags = HTTP_BODY_F_END;
        flags |= (d->msg_flags & MF_BODY_GAP) != 0U ? HTTP_BODY_F_GAP : 0U;
        flags |= (d->msg_flags & MF_DECODE_LIMIT) != 0U ? HTTP_BODY_F_LIMIT : 0U;
        flags |= (d->msg_flags & MF_DECODE_ERROR) != 0U ? HTTP_BODY_F_ERROR : 0U;
        flags |= d->slot >= 0 ? HTTP_BODY_F_DECODED : 0U;
        deliver(s, d, dirn, t != NULL ? t->txn_seq : 0U, NULL, 0U, flags);
        file_end(s, d, false);
    }
    if (d->slot >= 0) {
        http_inflate_release(s->worker, d->slot);
        d->slot = -1;
    }
    d->state = ST_START;
    if (d->role == ROLE_REQ) {
        if (t != NULL) {
            t->flags |= TXN_F_REQ_DONE;
        }
        flush_deferred(s);
        reset_message(d);
        return;
    }
    const uint16_t status = d->status;
    const bool interim = status >= 100U && status < 200U && status != 101U;
    if (t == NULL) {
        if (d->ident == 0U && !interim && s->resp_skip != 0U) {
            s->resp_skip--;
        }
        if (status == 101U) {
            tunnel(s);
        }
    } else if (interim) {
        /* 临时响应：清空响应字段，等待最终响应。 */
        t->flags &= (uint8_t)~TXN_F_RESP;
    } else {
        const bool upgrade =
            status == 101U || (t->method_kind == METHOD_CONNECT && status >= 200U && status < 300U);
        if (!upgrade && (t->flags & (TXN_F_REQ | TXN_F_REQ_DONE)) == TXN_F_REQ) {
            /* 响应先于请求体结束：延后输出，请求结束（或下一响应到达）时再输出。 */
            t->flags |= TXN_F_RESP_DONE;
            reset_message(d);
            return;
        }
        txn_pop(s, HTTP_TXN_COMPLETE, true);
        if (upgrade) {
            tunnel(s);
        }
    }
    reset_resp_fields(s);
    reset_message(d);
}

static void enter_resync(struct http_session *s, struct http_dir *d)
{
    file_end(s, d, true);
    if (d->slot >= 0) {
        http_inflate_release(s->worker, d->slot);
        d->slot = -1;
    }
    reset_message(d);
    d->state = ST_RESYNC;
    d->resync_budget = HTTP_RESYNC_MAX;
    d->line_len = 0U;
    d->line_trunc = 0U;
}

/* 正在解析的响应属于已淘汰事务（被跳过）时，放弃该响应也要把它从 resp_skip 中扣除。 */
static bool retire_skipped(struct http_session *s, const struct http_dir *d)
{
    if (d->role != ROLE_RESP || d->ident != 0U || d->state == ST_START || d->state == ST_RESYNC ||
        s->resp_skip == 0U) {
        return false;
    }
    s->resp_skip--;
    return true;
}

static void parse_error(struct http_session *s, struct http_dir *d)
{
    s->worker->stats.parse_errors++;
    (void)retire_skipped(s, d);
    struct http_txn_slot *t = dir_txn(s, d);
    if (t != NULL) {
        t->flags |= TXN_F_REQ_DONE;
    }
    if (d->role == ROLE_RESP && t != NULL) {
        txn_pop(s, HTTP_TXN_INCOMPLETE, true);
        reset_resp_fields(s);
    } else if (d->role == ROLE_REQ) {
        flush_deferred(s);
    }
    enter_resync(s, d);
}

/* http.host：小写，去端口（IPv6 字面量保留方括号）与末尾 '.'。 */
static uint32_t host_normalize(uint8_t *out, const uint8_t *p, uint32_t n)
{
    uint32_t end = n;
    if (n != 0U && p[0] == '[') {
        const uint8_t *rb = memchr(p, ']', n);
        end = rb != NULL ? (uint32_t)(rb - p) + 1U : n;
    } else {
        const uint8_t *colon = memchr(p, ':', n);
        end = colon != NULL ? (uint32_t)(colon - p) : n;
    }
    while (end != 0U && p[end - 1U] == '.') {
        end--;
    }
    if (end > HTTP_HOST_NORM_MAX) {
        end = HTTP_HOST_NORM_MAX;
    }
    for (uint32_t i = 0; i < end; i++) {
        out[i] = lower(p[i]);
    }
    return end;
}

static void buf_add(struct detect_buf *b, uint32_t *k, uint16_t id, const uint8_t *p, uint32_t n,
                    uint16_t flags)
{
    if ((n != 0U || (flags & DETECT_BUF_F_TRUNCATED) != 0U) && *k < HTTP_BUF_SNAPSHOT_MAX &&
        detect_buf_init(&b[*k], id, n != 0U ? p : NULL, n, flags)) {
        (*k)++;
    }
}

static void req_buf(struct http_session *s, const struct http_txn_slot *t, struct detect_buf *b,
                    uint32_t *k, uint16_t id, enum http_field f)
{
    const uint16_t trunc = (t->truncated & (1U << f)) != 0U ? DETECT_BUF_F_TRUNCATED : 0U;
    buf_add(b, k, id, s->arena + t->offset[f], t->length[f], trunc);
}

static void resp_buf(struct http_session *s, struct detect_buf *b, uint32_t *k, uint16_t id,
                     enum http_field f)
{
    const uint32_t r = f - HTTP_F_REQ_COUNT;
    const uint16_t trunc = (s->resp_truncated & (1U << r)) != 0U ? DETECT_BUF_F_TRUNCATED : 0U;
    buf_add(b, k, id, s->resp_field[r], s->resp_len[r], trunc);
}

/* 头部结束：生成本方向检测缓冲区快照并推送给检测回调。 */
static void detect_headers(struct http_session *s, uint8_t dirn, const struct http_txn_slot *t)
{
    struct http_dir *d = &s->dir[dirn];
    struct detect_buf *b = s->ready[dirn];
    uint32_t k = 0;
    if (d->role == ROLE_REQ && t != NULL) {
        const uint16_t norm_trunc =
            (t->truncated & (1U << HTTP_F_URI_PATH)) != 0U ? DETECT_BUF_F_TRUNCATED : 0U;
        const uint8_t *norm = s->arena + t->offset[HTTP_F_URI_PATH];
        req_buf(s, t, b, &k, HTTP_BUF_METHOD, HTTP_F_METHOD);
        buf_add(b, &k, HTTP_BUF_URI, norm, t->length[HTTP_F_URI_PATH],
                DETECT_BUF_F_NORMALIZED | norm_trunc);
        req_buf(s, t, b, &k, HTTP_BUF_URI_RAW, HTTP_F_URI);
        buf_add(b, &k, HTTP_BUF_URI_PATH, norm, t->uri_path_len,
                DETECT_BUF_F_NORMALIZED | norm_trunc);
        const uint32_t host_len =
            host_normalize(s->host_norm, s->arena + t->offset[HTTP_F_HOST], t->length[HTTP_F_HOST]);
        buf_add(b, &k, HTTP_BUF_HOST, s->host_norm, host_len, DETECT_BUF_F_NORMALIZED);
        req_buf(s, t, b, &k, HTTP_BUF_HOST_RAW, HTTP_F_HOST);
        req_buf(s, t, b, &k, HTTP_BUF_USER_AGENT, HTTP_F_USER_AGENT);
        req_buf(s, t, b, &k, HTTP_BUF_COOKIE, HTTP_F_COOKIE);
        req_buf(s, t, b, &k, HTTP_BUF_REFERER, HTTP_F_REFERER);
        req_buf(s, t, b, &k, HTTP_BUF_CONTENT_TYPE, HTTP_F_REQ_CONTENT_TYPE);
    } else if (d->role == ROLE_RESP) {
        s->stat_code[0] = (uint8_t)('0' + d->status / 100U % 10U);
        s->stat_code[1] = (uint8_t)('0' + d->status / 10U % 10U);
        s->stat_code[2] = (uint8_t)('0' + d->status % 10U);
        buf_add(b, &k, HTTP_BUF_STAT_CODE, s->stat_code, 3U, 0U);
        if (resp_bound_to_oldest(s)) {
            resp_buf(s, b, &k, HTTP_BUF_CONTENT_TYPE, HTTP_F_RESP_CONTENT_TYPE);
            resp_buf(s, b, &k, HTTP_BUF_SERVER, HTTP_F_SERVER);
            resp_buf(s, b, &k, HTTP_BUF_LOCATION, HTTP_F_LOCATION);
        }
    }
    buf_add(b, &k, HTTP_BUF_HEADER, s->hdr[dirn], d->hdr_len,
            d->hdr_trunc != 0U ? DETECT_BUF_F_TRUNCATED : 0U);
    d->ready_count = (uint8_t)k;
    const struct http_config *cfg = &s->worker->config;
    if (cfg->detect != NULL && k != 0U) {
        const struct http_detect_ctx ctx = {
            .session_id = s->session_id,
            .txn_seq = t != NULL ? t->txn_seq : 0U,
            .direction = dirn,
            .kind = HTTP_DETECT_HEADERS,
            .count = (uint16_t)k,
            .uri_flags = d->role == ROLE_REQ && t != NULL ? t->uri_flags : 0U,
            .bufs = b,
        };
        s->worker->stats.detect_headers++;
        cfg->detect(cfg->arg, &ctx);
    }
}

static struct http_str arena_str(struct http_session *s, const struct http_txn_slot *t,
                                 enum http_field f, uint32_t n)
{
    return (struct http_str){s->arena + t->offset[f], (uint16_t)n,
                             (t->truncated & (1U << f)) != 0U};
}

/* 文件开始：存在消息体时询问文件还原钩子是否接收。 */
static void file_begin(struct http_session *s, uint8_t dirn, struct http_txn_slot *t)
{
    struct http_dir *d = &s->dir[dirn];
    const struct http_config *cfg = &s->worker->config;
    d->file_id = 0U;
    if (cfg->file == NULL) {
        return;
    }
    struct http_file_event ev;
    memset(&ev, 0, sizeof(ev));
    ev.session_id = s->session_id;
    ev.txn_seq = t != NULL ? t->txn_seq : 0U;
    ev.direction = dirn;
    ev.type = HTTP_FILE_BEGIN;
    const bool undecoded =
        d->encoding == HTTP_ENC_UNSUPPORTED ||
        ((d->encoding == HTTP_ENC_GZIP || d->encoding == HTTP_ENC_DEFLATE) && d->slot < 0);
    if (undecoded) {
        return; /* 无法得到明文的消息体不建文件，避免空文件 ID 混入话单 */
    }
    uint16_t flags = d->slot >= 0 ? HTTP_FILE_F_DECODED : 0U;
    if (d->body_mode == BODY_LENGTH) {
        flags |= HTTP_FILE_F_HAS_LENGTH;
        ev.content_length = d->remaining;
    }
    if (d->role == ROLE_RESP) {
        ev.status = d->status;
        if (d->has_range != 0U && d->status == 206U) {
            flags |= HTTP_FILE_F_RANGE;
            ev.range_start = d->range_start;
            ev.range_end = d->range_end;
            ev.range_total = d->range_total;
        }
        if (resp_bound_to_oldest(s)) {
            const uint32_t r = HTTP_F_RESP_CONTENT_TYPE - HTTP_F_REQ_COUNT;
            ev.content_type = (struct http_str){s->resp_field[r], s->resp_len[r],
                                                (s->resp_truncated & (1U << r)) != 0U};
        }
    } else if (t != NULL) {
        ev.content_type =
            arena_str(s, t, HTTP_F_REQ_CONTENT_TYPE, t->length[HTTP_F_REQ_CONTENT_TYPE]);
    }
    if (t != NULL && (t->flags & TXN_F_REQ) != 0U) {
        ev.uri_path = arena_str(s, t, HTTP_F_URI_PATH, t->uri_path_len);
        ev.host = arena_str(s, t, HTTP_F_HOST, t->length[HTTP_F_HOST]);
    }
    ev.filename = (struct http_str){s->fname[dirn], d->fname_len, d->fname_trunc != 0U};
    ev.flags = flags;
    const uint64_t id = cfg->file(cfg->arg, &ev);
    if (id == 0U) {
        return;
    }
    s->worker->stats.file_begin++;
    d->file_id = id;
    d->file_seq = ev.txn_seq;
    if (t != NULL) {
        t->file_id[d->role == ROLE_REQ ? 0U : 1U] = id;
    }
}

static void headers_done(struct http_session *s, uint8_t dirn)
{
    struct http_dir *d = &s->dir[dirn];
    struct http_txn_slot *t = dir_txn(s, d);
    const bool has_te = (d->msg_flags & MF_HAS_TE) != 0U;
    const bool chunked = (d->msg_flags & MF_TE_CHUNKED) != 0U;
    if (has_te && (d->msg_flags & MF_HAS_CL) != 0U) {
        s->worker->stats.anomalies++; /* CL+TE 并存：按 RFC 9112 6.3 以 TE 为准 */
    }
    if (d->role == ROLE_REQ) {
        if (has_te) {
            if (!chunked) {
                parse_error(s, d);
                return;
            }
            d->body_mode = BODY_CHUNKED;
        } else if ((d->msg_flags & MF_CL_BAD) != 0U) {
            parse_error(s, d);
            return;
        } else if ((d->msg_flags & MF_HAS_CL) != 0U && d->remaining != 0U) {
            d->body_mode = BODY_LENGTH;
        }
    } else {
        const uint16_t status = d->status;
        const bool no_body =
            (t != NULL && t->method_kind == METHOD_HEAD) || (status >= 100U && status < 200U) ||
            status == 204U || status == 304U ||
            (t != NULL && t->method_kind == METHOD_CONNECT && status >= 200U && status < 300U);
        if (no_body) {
            d->body_mode = BODY_NONE;
        } else if (has_te) {
            d->body_mode = chunked ? BODY_CHUNKED : BODY_CLOSE;
        } else if ((d->msg_flags & MF_CL_BAD) != 0U) {
            d->body_mode = BODY_CLOSE;
        } else if ((d->msg_flags & MF_HAS_CL) != 0U) {
            d->body_mode = d->remaining != 0U ? BODY_LENGTH : BODY_NONE;
        } else {
            d->body_mode = BODY_CLOSE;
        }
    }
    detect_headers(s, dirn, t);
    if (d->body_mode == BODY_NONE) {
        message_end(s, dirn);
        return;
    }
    if (d->encoding == HTTP_ENC_GZIP || d->encoding == HTTP_ENC_DEFLATE) {
        d->slot = (int8_t)http_inflate_acquire(s->worker, (enum http_encoding)d->encoding);
    } else if (d->encoding == HTTP_ENC_UNSUPPORTED) {
        s->worker->stats.unsupported_encoding++;
    }
    file_begin(s, dirn, t);
    d->state = d->body_mode == BODY_LENGTH    ? ST_BODY
               : d->body_mode == BODY_CHUNKED ? ST_CHUNK_SIZE
                                              : ST_CLOSE;
}

/* ---------- 起始行 ---------- */

static void set_role(struct http_session *s, uint8_t dirn, uint8_t role)
{
    s->dir[dirn].role = role;
    s->dir[1U - dirn].role = role == ROLE_REQ ? ROLE_RESP : ROLE_REQ;
}

static bool request_line(struct http_session *s, uint8_t dirn, const uint8_t *line, uint32_t n,
                         bool truncated, uint64_t tsc, bool strict)
{
    uint32_t m = 0;
    while (m < n && is_tchar(line[m])) {
        m++;
    }
    if (m == 0U || m > 32U || m >= n || line[m] != ' ' || (strict && !known_method(line, m))) {
        return false;
    }
    /* 版本在行尾：从右侧找最后一个空格，截断行无法看到版本时仍接受。 */
    uint32_t last = n;
    while (last > m + 1U && line[last - 1U] != ' ') {
        last--;
    }
    const bool has_version = last > m + 1U && version_ok(line + last, n - last);
    if (!has_version && !truncated) {
        return false;
    }
    struct http_dir *d = &s->dir[dirn];
    struct http_txn_slot *t = txn_new(s, tsc, TXN_F_REQ);
    d->ident = t->ident;
    t->method_kind = (m == 4U && memcmp(line, "HEAD", 4U) == 0)      ? METHOD_HEAD
                     : (m == 7U && memcmp(line, "CONNECT", 7U) == 0) ? METHOD_CONNECT
                                                                     : METHOD_OTHER;
    store_req(s, t, HTTP_F_METHOD, line, m, false);
    const uint32_t uri_end = has_version ? last - 1U : n;
    const bool uri_trunc = !has_version && truncated;
    store_req(s, t, HTTP_F_URI, line + m + 1U, uri_end - (m + 1U), uri_trunc);
    if (has_version) {
        store_req(s, t, HTTP_F_VERSION, line + last, n - last, false);
    }
    struct http_uri_norm res;
    if (http_uri_normalize(line + m + 1U, uri_end - (m + 1U), s->worker->norm, HTTP_LINE_MAX,
                           &res)) {
        if (uri_trunc) {
            res.flags |= HTTP_URI_F_TRUNCATED;
        }
        store_uri_path(s, t, &res);
    }
    return true;
}

static bool status_line(struct http_session *s, uint8_t dirn, const uint8_t *line, uint32_t n,
                        uint64_t tsc)
{
    if (n < 12U || !version_ok(line, 8U) || line[8] != ' ' || !is_digit(line[9]) ||
        !is_digit(line[10]) || !is_digit(line[11]) || (n > 12U && line[12] != ' ') ||
        line[9] < '1' || line[9] > '5') {
        return false;
    }
    struct http_dir *d = &s->dir[dirn];
    d->status = (uint16_t)((line[9] - '0') * 100U + (line[10] - '0') * 10U + (line[11] - '0'));
    flush_deferred(s);
    if (s->resp_skip != 0U) {
        d->ident = 0U; /* 该响应属于已提前输出的事务，不与后续请求配对 */
        reset_resp_fields(s);
        return true;
    }
    struct http_txn_slot *t = NULL;
    if (s->txn_count != 0U) {
        t = txn_at(s, 0);
    } else {
        s->worker->stats.orphan_responses++;
        t = txn_new(s, tsc, 0U);
        store_req(s, t, HTTP_F_VERSION, line, 8U, false);
    }
    if ((t->flags & TXN_F_RESP) == 0U) {
        t->resp_tsc = tsc;
    }
    t->flags |= TXN_F_RESP;
    t->status = d->status;
    d->ident = t->ident;
    reset_resp_fields(s);
    return true;
}

static bool start_line(struct http_session *s, uint8_t dirn, const uint8_t *line, uint32_t n,
                       bool truncated, uint64_t tsc, bool strict)
{
    struct http_dir *d = &s->dir[dirn];
    d->ready_count = 0U; /* 新消息可能淘汰事务、覆盖字段区：作废本方向快照 */
    const bool looks_resp = n >= 7U && memcmp(line, "HTTP/1.", 7U) == 0;
    if (d->role == ROLE_UNKNOWN) {
        set_role(s, dirn, looks_resp ? ROLE_RESP : ROLE_REQ);
    }
    const bool ok = d->role == ROLE_RESP ? status_line(s, dirn, line, n, tsc)
                                         : request_line(s, dirn, line, n, truncated, tsc, strict);
    if (ok) {
        reset_message(d);
        d->state = ST_HEADERS;
    }
    return ok;
}

/* ---------- 行处理 ---------- */

static void line_done(struct http_session *s, uint8_t dirn, uint64_t tsc)
{
    struct http_dir *d = &s->dir[dirn];
    struct http_worker *w = s->worker;
    uint32_t n = d->line_len;
    const bool truncated = d->line_trunc != 0U;
    if (!truncated && n != 0U && d->line[n - 1U] == '\r') {
        n--;
    }
    if (truncated) {
        w->stats.line_truncated++;
    }
    const uint8_t *line = d->line;
    d->line_len = 0U;
    d->line_trunc = 0U;
    switch (d->state) {
    case ST_START:
        if (n == 0U) {
            if (++d->blank_lines > HTTP_MAX_BLANK_LINES) {
                parse_error(s, d);
            }
            return;
        }
        if (!start_line(s, dirn, line, n, truncated, tsc, false)) {
            parse_error(s, d);
        }
        return;
    case ST_RESYNC:
        if (n != 0U && start_line(s, dirn, line, n, truncated, tsc, true)) {
            w->stats.resync_ok++;
        }
        return;
    case ST_HEADERS:
        if (n == 0U) {
            headers_done(s, dirn);
        } else {
            header_line(s, d, line, n, truncated);
        }
        return;
    case ST_CHUNK_SIZE: {
        uint32_t len = 0;
        while (len < n && line[len] != ';' && !is_ows(line[len])) {
            len++;
        }
        uint64_t size = 0;
        if (!parse_u64(line, len, HTTP_MAX_CHUNK_SIZE, &size, true)) {
            parse_error(s, d);
            return;
        }
        if (size == 0U) {
            d->state = ST_TRAILERS;
        } else {
            d->remaining = size;
            d->state = ST_CHUNK_DATA;
        }
        return;
    }
    case ST_CHUNK_CRLF:
        if (n != 0U) {
            parse_error(s, d);
            return;
        }
        d->state = ST_CHUNK_SIZE;
        return;
    case ST_TRAILERS:
        if (n == 0U) {
            message_end(s, dirn);
        }
        return;
    default:
        return;
    }
}

/* 累积一行；返回消耗字节数，完整行时置 *complete。 */
static uint32_t take_line(struct http_dir *d, const uint8_t *p, uint32_t avail, bool *complete)
{
    const uint8_t *lf = memchr(p, '\n', avail);
    const uint32_t seg = lf != NULL ? (uint32_t)(lf - p) : avail;
    const uint32_t room = HTTP_LINE_MAX - d->line_len;
    const uint32_t copy = seg < room ? seg : room;
    memcpy(d->line + d->line_len, p, copy);
    d->line_len = (uint16_t)(d->line_len + copy);
    if (copy < seg) {
        d->line_trunc = 1U;
    }
    *complete = lf != NULL;
    return lf != NULL ? seg + 1U : seg;
}

static bool header_state(uint8_t state)
{
    return state == ST_START || state == ST_HEADERS || state == ST_TRAILERS;
}

static void process(struct http_session *s, uint8_t dirn, const uint8_t *data, uint32_t length,
                    uint64_t tsc)
{
    struct http_dir *d = &s->dir[dirn];
    struct http_worker *w = s->worker;
    uint32_t pos = 0;
    /* 每轮至少消耗 1 字节或推进状态，轮数上限为长度的两倍加常数。 */
    const uint64_t max_rounds = (uint64_t)length * 2U + 8U;
    for (uint64_t round = 0; pos < length && round < max_rounds; round++) {
        const uint8_t *p = data + pos;
        const uint32_t avail = length - pos;
        switch (d->state) {
        case ST_BODY:
        case ST_CHUNK_DATA: {
            const uint32_t n = d->remaining < avail ? (uint32_t)d->remaining : avail;
            body_bytes(s, dirn, p, n);
            d->remaining -= n;
            pos += n;
            if (d->remaining == 0U) {
                if (d->state == ST_BODY) {
                    message_end(s, dirn);
                } else {
                    d->state = ST_CHUNK_CRLF;
                }
            }
            break;
        }
        case ST_CLOSE:
            body_bytes(s, dirn, p, avail);
            pos = length;
            break;
        case ST_TUNNEL:
        case ST_DEAD:
            pos = length;
            break;
        default: {
            bool complete = false;
            const uint32_t used = take_line(d, p, avail, &complete);
            pos += used;
            if (header_state(d->state)) {
                d->header_bytes += used;
                if (d->header_bytes > HTTP_MAX_HEADER_BYTES) {
                    w->stats.header_limit++;
                    parse_error(s, d);
                    break;
                }
            } else if (d->state == ST_RESYNC) {
                if (used >= d->resync_budget) {
                    w->stats.resync_fail++;
                    d->state = ST_DEAD;
                    break;
                }
                d->resync_budget -= used;
            }
            if (complete) {
                line_done(s, dirn, tsc);
            }
            break;
        }
        }
    }
}

/* ---------- 会话接口 ---------- */

void http_session_init(struct http_session *session, struct http_worker *worker,
                       struct dp_flow *flow, uint64_t session_id)
{
    /* 字段存储区（resp_field、arena）按长度读取，无需清零。 */
    memset(session, 0, offsetof(struct http_session, resp_field));
    session->dir[0].slot = -1;
    session->dir[1].slot = -1;
    session->worker = worker;
    session->flow = flow;
    session->session_id = flow != NULL && session_id == 0U ? flow->cl0.session_id : session_id;
    worker->stats.sessions++;
}

enum proto_parse_status http_session_parse(struct http_session *session, const uint8_t *data,
                                           uint32_t length, uint8_t direction, uint64_t tsc)
{
    if (session == NULL || session->worker == NULL || direction > PKT_DIR_S2C ||
        (data == NULL && length != 0U) || length > PROTO_PARSER_MAX_INPUT) {
        return PROTO_PARSE_REJECT;
    }
    if (session->ended != 0U) {
        return PROTO_PARSE_REJECT;
    }
    session->dir[0].ready_count = 0U;
    session->dir[1].ready_count = 0U;
    if (length != 0U) {
        process(session, direction, data, length, tsc);
    }
    const struct http_dir *d = &session->dir[direction];
    if (d->state == ST_DEAD) {
        return PROTO_PARSE_REJECT;
    }
    return d->state == ST_START && d->line_len == 0U ? PROTO_PARSE_OK : PROTO_PARSE_NEED_MORE;
}

/* 体内缺口：压缩体无法跨缺口解码则停止；明文体跳过缺口继续交付（偏移前移并带 GAP 标志）。 */
static void gap_body(struct http_session *s, struct http_dir *d, uint32_t length)
{
    if (d->slot >= 0 || d->encoding == HTTP_ENC_GZIP || d->encoding == HTTP_ENC_DEFLATE) {
        stop_decode(s, d, MF_BODY_GAP);
    } else {
        d->msg_flags |= MF_BODY_GAP;
        d->decoded_offset += length;
    }
}

void http_session_gap(struct http_session *session, uint8_t direction, uint32_t length)
{
    if (session == NULL || direction > PKT_DIR_S2C || session->ended != 0U) {
        return;
    }
    struct http_dir *d = &session->dir[direction];
    session->dir[0].ready_count = 0U;
    session->dir[1].ready_count = 0U;
    session->worker->stats.gaps++;
    switch (d->state) {
    case ST_BODY:
    case ST_CHUNK_DATA:
        if (length <= d->remaining) {
            struct http_txn_slot *t = dir_txn(session, d);
            if (t != NULL) {
                t->flags |= TXN_F_GAP;
                uint64_t *len = d->role == ROLE_REQ ? &t->req_body_len : &t->resp_body_len;
                *len += length;
            }
            d->body_offset += length;
            d->remaining -= length;
            gap_body(session, d, length);
            if (d->remaining == 0U) {
                if (d->state == ST_BODY) {
                    message_end(session, direction);
                } else {
                    d->state = ST_CHUNK_CRLF;
                }
            }
            return;
        }
        break;
    case ST_CLOSE: {
        struct http_txn_slot *t = dir_txn(session, d);
        if (t != NULL) {
            t->flags |= TXN_F_GAP;
            t->resp_body_len += length;
        }
        gap_body(session, d, length);
        return;
    }
    case ST_TUNNEL:
    case ST_DEAD:
        return;
    default:
        break;
    }
    /* 无法跨越缺口：放弃当前消息，标记事务并重新同步。 */
    struct http_txn_slot *t = dir_txn(session, d);
    if (retire_skipped(session, d)) {
        /* 放弃的是已淘汰事务的响应，其余事务不受影响。 */
    } else if (t != NULL && d->state != ST_START) {
        t->flags |= TXN_F_GAP | TXN_F_REQ_DONE;
        if (d->role == ROLE_RESP) {
            txn_pop(session, HTTP_TXN_GAP, true);
            reset_resp_fields(session);
        } else {
            flush_deferred(session);
        }
    } else if (d->role != ROLE_REQ && session->txn_count != 0U) {
        txn_at(session, 0)->flags |= TXN_F_GAP; /* 缺口吞掉的响应归属最旧事务 */
    }
    enter_resync(session, d);
}

void http_session_end(struct http_session *session)
{
    if (session == NULL || session->worker == NULL || session->ended != 0U) {
        return;
    }
    session->dir[0].ready_count = 0U;
    session->dir[1].ready_count = 0U;
    const uint8_t rd = resp_dir(session);
    if (session->dir[rd].state == ST_CLOSE) {
        message_end(session, rd);
    }
    for (uint32_t i = 0; i < 2U; i++) {
        file_end(session, &session->dir[i], true);
        if (session->dir[i].slot >= 0) {
            http_inflate_release(session->worker, session->dir[i].slot);
            session->dir[i].slot = -1;
        }
    }
    for (uint32_t i = 0; i < HTTP_TXN_MAX && session->txn_count != 0U; i++) {
        /* 已收到完整响应、仅请求体未传完的事务按 complete 输出。 */
        const bool answered = (txn_at(session, 0)->flags & TXN_F_RESP_DONE) != 0U;
        txn_pop(session, answered ? HTTP_TXN_COMPLETE : HTTP_TXN_INCOMPLETE,
                resp_bound_to_oldest(session));
    }
    session->ended = 1U;
}

uint32_t http_session_buffers(const struct http_session *session, uint8_t direction,
                              struct detect_buf *out, uint32_t capacity)
{
    if (session == NULL || out == NULL || direction > PKT_DIR_S2C) {
        return 0U;
    }
    const uint32_t n = session->dir[direction].ready_count;
    const uint32_t c = n < capacity ? n : capacity;
    memcpy(out, session->ready[direction], c * sizeof(out[0]));
    return c;
}
