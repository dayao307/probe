/* T31 第 1 部分单元测试：起始行/头部、跨包切分、chunked、gzip/deflate、限额与缺口。 */
#include <setjmp.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <cmocka.h>

#include "event.h"
#include "http.h"
#include "pkt_meta.h"
#include "zcompat_test.h"

#define MAX_TXN 32U
#define BODY_CAP (1U << 20)

struct captured {
    struct http_txn_view view;
    char field[HTTP_F_COUNT][2100];
};

static struct captured txns[MAX_TXN];
static uint32_t txn_count;
static uint8_t body[BODY_CAP];
static uint32_t body_len;
static uint32_t body_ends;
static uint8_t last_flags;

static void on_emit(void *arg, const struct http_txn_view *v)
{
    (void)arg;
    assert_true(txn_count < MAX_TXN);
    struct captured *c = &txns[txn_count++];
    c->view = *v;
    for (uint32_t f = 0; f < HTTP_F_COUNT; f++) {
        memcpy(c->field[f], v->field[f].data != NULL ? (const char *)v->field[f].data : "",
               v->field[f].length);
        c->field[f][v->field[f].length] = '\0';
    }
}

static void on_body(void *arg, const struct http_body_chunk *chunk)
{
    (void)arg;
    if (chunk->direction == PKT_DIR_S2C && chunk->length != 0U &&
        body_len + chunk->length <= BODY_CAP) {
        if ((chunk->flags & HTTP_BODY_F_GAP) == 0U) {
            assert_int_equal(chunk->offset, body_len);
        }
        memcpy(body + body_len, chunk->data, chunk->length);
        body_len += chunk->length;
    }
    if ((chunk->flags & HTTP_BODY_F_END) != 0U) {
        body_ends++;
        last_flags = chunk->flags;
    }
}

struct fixture {
    struct http_worker worker;
    struct http_session session;
};

static struct fixture *setup_with(const struct http_config *extra)
{
    struct fixture *f = calloc(1, sizeof(*f));
    assert_non_null(f);
    struct http_config cfg = {.tsc_hz = 1000000000U, .emit = on_emit, .body = on_body};
    if (extra != NULL) {
        cfg = *extra;
        cfg.emit = on_emit;
        cfg.body = on_body;
    }
    assert_true(http_worker_init(&f->worker, &cfg));
    http_session_init(&f->session, &f->worker, NULL, 42U);
    txn_count = 0U;
    body_len = 0U;
    body_ends = 0U;
    last_flags = 0U;
    return f;
}

static void teardown_fixture(struct fixture *f)
{
    http_session_end(&f->session);
    http_worker_fini(&f->worker);
    free(f);
}

static void feed(struct fixture *f, uint8_t dir, const void *data, size_t len, uint64_t tsc)
{
    (void)http_session_parse(&f->session, data, (uint32_t)len, dir, tsc);
}

static void feed_str(struct fixture *f, uint8_t dir, const char *s, uint64_t tsc)
{
    feed(f, dir, s, strlen(s), tsc);
}

static const char basic_req[] =
    "GET /index.html?a=1 HTTP/1.1\r\nHost: www.example.test\r\nUser-Agent: probe-test/1.0\r\n"
    "Referer: http://ref.example.test/\r\nX-Forwarded-For: 203.0.113.9\r\nCookie: sid=abc\r\n"
    "Authorization: Basic YWxpY2U6c2VjcmV0\r\n\r\n";
static const char basic_resp[] = "HTTP/1.1 200 OK\r\nServer: unit/1\r\nContent-Type: text/html\r\n"
                                 "Content-Length: 5\r\n\r\nhello";

static void check_basic(const struct captured *c)
{
    assert_int_equal(c->view.state, HTTP_TXN_COMPLETE);
    assert_string_equal(c->field[HTTP_F_METHOD], "GET");
    assert_string_equal(c->field[HTTP_F_URI], "/index.html?a=1");
    assert_string_equal(c->field[HTTP_F_VERSION], "HTTP/1.1");
    assert_string_equal(c->field[HTTP_F_HOST], "www.example.test");
    assert_string_equal(c->field[HTTP_F_USER_AGENT], "probe-test/1.0");
    assert_string_equal(c->field[HTTP_F_REFERER], "http://ref.example.test/");
    assert_string_equal(c->field[HTTP_F_XFF], "203.0.113.9");
    assert_string_equal(c->field[HTTP_F_COOKIE], "sid=abc");
    assert_string_equal(c->field[HTTP_F_AUTH_USER], "alice");
    assert_string_equal(c->field[HTTP_F_SERVER], "unit/1");
    assert_string_equal(c->field[HTTP_F_RESP_CONTENT_TYPE], "text/html");
    assert_int_equal(c->view.status, 200U);
    assert_int_equal(c->view.resp_body_len, 5U);
}

static void test_basic_keepalive(void **state)
{
    (void)state;
    struct fixture *f = setup_with(NULL);
    feed_str(f, PKT_DIR_C2S, basic_req, 1000000000U);
    feed_str(f, PKT_DIR_S2C, basic_resp, 1025000000U);
    feed_str(f, PKT_DIR_C2S,
             "POST /up HTTP/1.0\r\nContent-Type: text/plain\r\n"
             "Content-Length: 3\r\n\r\nabc",
             2000000000U);
    feed_str(f, PKT_DIR_S2C, "HTTP/1.0 302 Found\r\nLocation: /next\r\nContent-Length: 0\r\n\r\n",
             2000000000U);
    assert_int_equal(txn_count, 2U);
    check_basic(&txns[0]);
    assert_true(txns[0].view.has_resp_time);
    assert_int_equal(txns[0].view.resp_time_ms, 25U);
    assert_int_equal(txns[0].view.txn_seq, 1U);
    assert_int_equal(txns[1].view.txn_seq, 2U);
    assert_string_equal(txns[1].field[HTTP_F_LOCATION], "/next");
    assert_string_equal(txns[1].field[HTTP_F_REQ_CONTENT_TYPE], "text/plain");
    assert_int_equal(txns[1].view.req_body_len, 3U);
    assert_int_equal(txns[1].view.status, 302U);
    assert_memory_equal(body, "hello", 5U);
    teardown_fixture(f);
}

static void test_split_every_byte(void **state)
{
    (void)state;
    struct fixture *f = setup_with(NULL);
    for (size_t i = 0; i < sizeof(basic_req) - 1U; i++) {
        feed(f, PKT_DIR_C2S, basic_req + i, 1U, 5U);
    }
    for (size_t i = 0; i < sizeof(basic_resp) - 1U; i++) {
        feed(f, PKT_DIR_S2C, basic_resp + i, 1U, 6U);
    }
    assert_int_equal(txn_count, 1U);
    check_basic(&txns[0]);
    teardown_fixture(f);
}

static uint8_t plain[200000];
static uint8_t packed[200000];
static char message[262144];

static void compressed_response(int bits, const char *encoding, bool chunked, uint32_t step)
{
    struct fixture *f = setup_with(NULL);
    uint32_t lcg = 12345U;
    for (uint32_t i = 0; i < sizeof(plain); i++) {
        lcg = lcg * 1103515245U + 12345U;
        plain[i] = (uint8_t)('a' + (lcg >> 16U) % 16U);
    }
    const uint32_t clen = test_compress(bits, plain, sizeof(plain), packed, sizeof(packed));
    assert_true(clen > 0U);
    int n = 0;
    if (chunked) {
        n = snprintf(
            message, sizeof(message),
            "HTTP/1.1 200 OK\r\nContent-Encoding: %s\r\nTransfer-Encoding: chunked\r\n\r\n",
            encoding);
        for (uint32_t off = 0; off < clen; off += 777U) {
            const uint32_t part = clen - off < 777U ? clen - off : 777U;
            n += snprintf(message + n, sizeof(message) - (size_t)n, "%x;ext=1\r\n", part);
            memcpy(message + n, packed + off, part);
            n += (int)part;
            n += snprintf(message + n, sizeof(message) - (size_t)n, "\r\n");
        }
        n += snprintf(message + n, sizeof(message) - (size_t)n, "0\r\nX-Trailer: 1\r\n\r\n");
    } else {
        n = snprintf(message, sizeof(message),
                     "HTTP/1.1 200 OK\r\nContent-Encoding: %s\r\nContent-Length: %u\r\n\r\n",
                     encoding, clen);
        memcpy(message + n, packed, clen);
        n += (int)clen;
    }
    feed_str(f, PKT_DIR_C2S, "GET /z HTTP/1.1\r\nHost: z\r\n\r\n", 1U);
    for (int off = 0; off < n; off += (int)step) {
        const int part = n - off < (int)step ? n - off : (int)step;
        feed(f, PKT_DIR_S2C, message + off, (size_t)part, 2U);
    }
    assert_int_equal(txn_count, 1U);
    assert_int_equal(txns[0].view.state, HTTP_TXN_COMPLETE);
    assert_int_equal(txns[0].view.resp_body_len, clen);
    assert_int_equal(body_len, sizeof(plain));
    assert_memory_equal(body, plain, sizeof(plain));
    assert_int_equal(body_ends, 1U);
    assert_true((last_flags & HTTP_BODY_F_DECODED) != 0U);
    assert_int_equal(f->worker.free_count, HTTP_INFLATE_SLOTS);
    teardown_fixture(f);
}

static void test_gzip_chunked(void **state)
{
    (void)state;
    compressed_response(31, "gzip", true, 1U);
    compressed_response(31, "x-gzip", false, 1460U);
}

static void test_deflate_variants(void **state)
{
    (void)state;
    compressed_response(15, "deflate", false, 333U);
    compressed_response(-15, "Deflate", true, 1500U);
}

static void test_decompression_bomb(void **state)
{
    (void)state;
    const struct http_config cfg = {.max_output = 1U << 20, .max_ratio = 50U};
    struct fixture *f = setup_with(&cfg);
    static uint8_t zeros[16U << 20];
    memset(zeros, 0, sizeof(zeros));
    const uint32_t clen = test_compress(31, zeros, sizeof(zeros), packed, sizeof(packed));
    assert_true(clen > 0U && clen < 100000U);
    int n =
        snprintf(message, sizeof(message),
                 "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: %u\r\n\r\n", clen);
    memcpy(message + n, packed, clen);
    feed_str(f, PKT_DIR_C2S, "GET /bomb HTTP/1.1\r\n\r\n", 1U);
    feed(f, PKT_DIR_S2C, message, (size_t)n + clen, 2U);
    assert_int_equal(txn_count, 1U);
    assert_true(body_len <= (uint64_t)clen * 50U + HTTP_INFLATE_SLACK);
    assert_true(body_len <= (1U << 20));
    assert_int_equal(f->worker.stats.decomp_limit, 1U);
    assert_true((last_flags & HTTP_BODY_F_LIMIT) != 0U);
    assert_int_equal(txns[0].view.resp_body_len, clen);
    teardown_fixture(f);
}

static void test_pipeline_eviction_and_end(void **state)
{
    (void)state;
    struct fixture *f = setup_with(NULL);
    for (uint32_t i = 0; i < HTTP_TXN_MAX + 2U; i++) {
        char req[64];
        (void)snprintf(req, sizeof(req), "GET /p%u HTTP/1.1\r\nHost: h\r\n\r\n", i);
        feed_str(f, PKT_DIR_C2S, req, i);
    }
    assert_int_equal(f->worker.stats.txn_evicted, 2U);
    assert_int_equal(txn_count, 2U);
    assert_string_equal(txns[0].field[HTTP_F_URI], "/p0");
    assert_int_equal(txns[0].view.state, HTTP_TXN_INCOMPLETE);
    /* 前两个响应属于已淘汰的 /p0、/p1，不得与 /p2 配对。 */
    feed_str(f, PKT_DIR_S2C, "HTTP/1.1 500 A\r\nContent-Length: 0\r\n\r\n", 18U);
    feed_str(f, PKT_DIR_S2C, "HTTP/1.1 501 B\r\nContent-Length: 0\r\n\r\n", 19U);
    assert_int_equal(txn_count, 2U);
    feed_str(f, PKT_DIR_S2C, "HTTP/1.1 204 No Content\r\n\r\n", 20U);
    assert_int_equal(txn_count, 3U);
    assert_int_equal(txns[2].view.status, 204U);
    assert_string_equal(txns[2].field[HTTP_F_URI], "/p2");
    assert_int_equal(txns[2].view.state, HTTP_TXN_COMPLETE);
    http_session_end(&f->session);
    assert_int_equal(txn_count, HTTP_TXN_MAX + 2U);
    assert_int_equal(txns[HTTP_TXN_MAX + 1U].view.txn_seq, HTTP_TXN_MAX + 2U);
    teardown_fixture(f);
}

static void test_special_responses(void **state)
{
    (void)state;
    struct fixture *f = setup_with(NULL);
    feed_str(f, PKT_DIR_C2S, "HEAD / HTTP/1.1\r\n\r\n", 1U);
    feed_str(f, PKT_DIR_S2C, "HTTP/1.1 200 OK\r\nContent-Length: 999\r\n\r\n", 2U);
    feed_str(f, PKT_DIR_C2S,
             "POST /c HTTP/1.1\r\nExpect: 100-continue\r\nContent-Length: 2\r\n\r\n", 3U);
    feed_str(f, PKT_DIR_S2C, "HTTP/1.1 100 Continue\r\n\r\n", 4U);
    feed_str(f, PKT_DIR_C2S, "ok", 5U);
    feed_str(f, PKT_DIR_S2C, "HTTP/1.1 304 Not Modified\r\nServer: s\r\n\r\n", 6U);
    feed_str(f, PKT_DIR_C2S, "CONNECT a:443 HTTP/1.1\r\n\r\n", 7U);
    feed_str(f, PKT_DIR_S2C, "HTTP/1.1 200 Established\r\n\r\n\x16\x03\x01garbage", 8U);
    feed_str(f, PKT_DIR_C2S, "\x16\x03\x01 not http", 9U);
    assert_int_equal(txn_count, 3U);
    assert_int_equal(txns[0].view.status, 200U);
    assert_int_equal(txns[0].view.resp_body_len, 0U);
    assert_int_equal(txns[1].view.status, 304U);
    assert_int_equal(txns[1].view.req_body_len, 2U);
    assert_string_equal(txns[1].field[HTTP_F_SERVER], "s");
    assert_string_equal(txns[2].field[HTTP_F_METHOD], "CONNECT");
    assert_int_equal(f->worker.stats.tunnels, 1U);
    assert_int_equal(f->worker.stats.parse_errors, 0U);
    teardown_fixture(f);
}

static void test_gap_resync(void **state)
{
    (void)state;
    struct fixture *f = setup_with(NULL);
    feed_str(f, PKT_DIR_C2S, "GET /a HTTP/1.1\r\n\r\n", 1U);
    feed_str(f, PKT_DIR_S2C, "HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nabc", 2U);
    http_session_gap(&f->session, PKT_DIR_S2C, 4U);
    feed_str(f, PKT_DIR_S2C, "xyz", 3U);
    assert_int_equal(txn_count, 1U);
    assert_int_equal(txns[0].view.state, HTTP_TXN_GAP);
    assert_int_equal(txns[0].view.resp_body_len, 10U);
    /* 头部中缺口：放弃并在下一条起始行重新同步。 */
    feed_str(f, PKT_DIR_C2S, "GET /b HTTP/1.1\r\nHo", 4U);
    http_session_gap(&f->session, PKT_DIR_C2S, 100U);
    feed_str(f, PKT_DIR_C2S, "junk\r\nmore junk\r\nGET /c HTTP/1.1\r\nHost: c\r\n\r\n", 5U);
    feed_str(f, PKT_DIR_S2C, "HTTP/1.1 404 NF\r\nContent-Length: 0\r\n\r\n", 6U);
    feed_str(f, PKT_DIR_S2C, "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n", 7U);
    assert_int_equal(txn_count, 3U);
    assert_int_equal(txns[1].view.state, HTTP_TXN_GAP);
    assert_string_equal(txns[2].field[HTTP_F_URI], "/c");
    assert_string_equal(txns[2].field[HTTP_F_HOST], "c");
    assert_int_equal(f->worker.stats.resync_ok, 1U);
    teardown_fixture(f);
}

static void test_truncation_and_auth(void **state)
{
    (void)state;
    struct http_config cfg = {0};
    cfg.field_max[HTTP_F_USER_AGENT] = 4U;
    cfg.field_max[HTTP_F_URI] = 60000U;
    struct fixture *f = setup_with(&cfg);
    assert_int_equal(http_field_limit(&f->worker, HTTP_F_URI), 2048U);
    static char big[5000];
    memset(big, 'u', sizeof(big) - 1U);
    char *req = message;
    (void)snprintf(req, sizeof(message),
                   "GET /%s HTTP/1.1\r\nUser-Agent: abcdefgh\r\n"
                   "Authorization: Digest realm=\"r\", username=\"bob\", nonce=\"n\"\r\n\r\n",
                   big);
    feed_str(f, PKT_DIR_C2S, req, 1U);
    http_session_end(&f->session);
    assert_int_equal(txn_count, 1U);
    assert_string_equal(txns[0].field[HTTP_F_USER_AGENT], "abcd");
    assert_true(txns[0].view.field[HTTP_F_USER_AGENT].truncated);
    assert_true(txns[0].view.field[HTTP_F_URI].truncated);
    assert_int_equal(txns[0].view.field[HTTP_F_URI].length, 2048U);
    assert_string_equal(txns[0].field[HTTP_F_METHOD], "GET");
    assert_string_equal(txns[0].field[HTTP_F_AUTH_USER], "bob");
    assert_int_equal(txns[0].view.state, HTTP_TXN_INCOMPLETE);
    teardown_fixture(f);
}

static void test_smuggling_and_errors(void **state)
{
    (void)state;
    struct fixture *f = setup_with(NULL);
    feed_str(f, PKT_DIR_C2S,
             "POST /s HTTP/1.1\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n"
             "3\r\nabc\r\n0\r\n\r\n",
             1U);
    feed_str(f, PKT_DIR_C2S, "POST /t HTTP/1.1\r\nTransfer-Encoding: gzip\r\n\r\n", 2U);
    feed_str(f, PKT_DIR_C2S, "GET /u HTTP/1.1\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\n",
             3U);
    feed_str(f, PKT_DIR_C2S, "GET /v HTTP/1.1\r\nNoColon\r\n Folded\r\n\r\n", 4U);
    http_session_end(&f->session);
    assert_int_equal(txn_count, 4U);
    assert_int_equal(txns[0].view.req_body_len, 3U);
    assert_true(f->worker.stats.anomalies >= 4U);
    assert_true(f->worker.stats.parse_errors >= 1U);
    assert_string_equal(txns[3].field[HTTP_F_URI], "/v");
    teardown_fixture(f);
}

static void test_adapter_and_encode(void **state)
{
    (void)state;
    struct fixture *f = setup_with(NULL);
    struct pkt_meta meta;
    memset(&meta, 0, sizeof(meta));
    meta.timestamp_tsc = 7U;
    struct proto_parse_ctx ctx = {.flow = NULL, .meta = &meta, .session_state = &f->session};
    assert_true(proto_parser_valid(&http_proto_parser));
    assert_true(http_parser_ops.probe((const uint8_t *)"GET / HTTP/1.1", 14U));
    assert_true(http_probe((const uint8_t *)"HTTP/1.1 200", 12U));
    assert_false(http_probe((const uint8_t *)"\x16\x03\x01\x00", 4U));
    assert_int_equal(proto_parser_run(&http_proto_parser, &ctx, (const uint8_t *)basic_req,
                                      sizeof(basic_req) - 1U, PKT_DIR_C2S),
                     PROTO_PARSE_OK);
    assert_int_equal(proto_parser_run(&http_proto_parser, &ctx, (const uint8_t *)basic_resp,
                                      sizeof(basic_resp) - 1U, PKT_DIR_S2C),
                     PROTO_PARSE_OK);
    http_parser_ops.gap(&ctx, PKT_DIR_S2C, 0U, 10U);
    http_proto_parser.reset(&ctx);
    http_parser_ops.session_free(&ctx);
    assert_int_equal(txn_count, 1U);
    assert_true(http_parser_ops.session_size == sizeof(struct http_session));
    uint8_t ev[DP_EVENT_MAX_BYTES];
    uint32_t len = 0;
    assert_true(http_txn_encode(&txns[0].view, 123U, ev, sizeof(ev), &len));
    struct dp_event_header h;
    assert_int_equal(dp_event_header_decode(ev, len, &h), DP_EVENT_OK);
    assert_int_equal(h.type, DP_EVENT_XDR);
    assert_int_equal(h.session_id, 42U);
    struct dp_event_tlv tlvs[DP_EVENT_MAX_TLVS];
    size_t count = 0;
    assert_int_equal(dp_event_tlvs_decode(ev + DP_EVENT_HEADER_SIZE, len - DP_EVENT_HEADER_SIZE,
                                          tlvs, DP_EVENT_MAX_TLVS, &count),
                     DP_EVENT_OK);
    assert_true(count > 10U);
    assert_false(http_txn_encode(&txns[0].view, 0U, ev, 40U, &len));
    teardown_fixture(f);
}

static void test_review_fixes(void **state)
{
    (void)state;
    struct http_config cfg = {0};
    cfg.field_max[HTTP_F_USER_AGENT] = 4U;
    struct fixture *f = setup_with(&cfg);
    /* 响应先于上传结束：事务在请求体结束后输出，体长度完整。 */
    feed_str(f, PKT_DIR_C2S,
             "POST /up HTTP/1.1\r\nContent-Length: 10, 10\r\n"
             "User-Agent: ab\xE4\xBD\xA0\r\n"
             "Authorization: Digest realm=\"r\", username = \"a\\\"b\"\r\n\r\n12345",
             1U);
    feed_str(f, PKT_DIR_S2C,
             "HTTP/1.1 413 Too Large\r\nServer: x\xFFy\r\nContent-Length: 0\r\n\r\n", 2U);
    assert_int_equal(txn_count, 0U);
    feed_str(f, PKT_DIR_C2S, "67890", 3U);
    assert_int_equal(txn_count, 1U);
    assert_int_equal(txns[0].view.req_body_len, 10U);
    assert_int_equal(txns[0].view.status, 413U);
    assert_string_equal(txns[0].field[HTTP_F_USER_AGENT], "ab");
    assert_string_equal(txns[0].field[HTTP_F_SERVER], "x?y");
    assert_string_equal(txns[0].field[HTTP_F_AUTH_USER], "a\"b");
    /* 超过头部行数上限后仍处理 Content-Length。 */
    int n = snprintf(message, sizeof(message), "POST /many HTTP/1.1\r\n");
    for (uint32_t i = 0; i < HTTP_MAX_HEADERS + 2U; i++) {
        n += snprintf(message + n, sizeof(message) - (size_t)n, "X-%u: v\r\n", i);
    }
    n += snprintf(message + n, sizeof(message) - (size_t)n,
                  "Content-Length: 3\r\n\r\nabcGET /next HTTP/1.1\r\n\r\n");
    feed(f, PKT_DIR_C2S, message, (size_t)n, 4U);
    http_session_end(&f->session);
    assert_int_equal(txn_count, 3U);
    assert_int_equal(txns[1].view.req_body_len, 3U);
    assert_string_equal(txns[2].field[HTTP_F_URI], "/next");
    teardown_fixture(f);

    /* 裸 deflate 存储块（填充位非零）：首字节像 zlib 头，前两字节校验也可能碰巧通过。 */
    for (uint32_t len = 2U; len <= 29U; len += 27U) {
        f = setup_with(NULL);
        uint8_t raw[64] = {0x08, (uint8_t)len, 0x00, (uint8_t)~len, 0xFF};
        memset(raw + 5, 'r', len);
        const uint8_t tail[] = {0x01, 0x00, 0x00, 0xFF, 0xFF};
        memcpy(raw + 5 + len, tail, sizeof(tail));
        const uint32_t total = 10U + len;
        n = snprintf(message, sizeof(message),
                     "HTTP/1.1 200 OK\r\nContent-Encoding: deflate\r\nContent-Length: %u\r\n\r\n",
                     total);
        memcpy(message + n, raw, total);
        feed_str(f, PKT_DIR_C2S, "GET / HTTP/1.1\r\n\r\n", 1U);
        feed(f, PKT_DIR_S2C, message, (size_t)n + total, 2U);
        assert_int_equal(body_len, len);
        assert_int_equal(f->worker.stats.decomp_error, 0U);
        teardown_fixture(f);
    }
}

static void test_review_fixes2(void **state)
{
    (void)state;
    struct fixture *f = setup_with(NULL);
    for (uint32_t i = 0; i < HTTP_TXN_MAX + 1U; i++) {
        char req[64];
        (void)snprintf(req, sizeof(req), "GET /q%u HTTP/1.1\r\n\r\n", i);
        feed_str(f, PKT_DIR_C2S, req, i);
    }
    assert_int_equal(txn_count, 1U);
    /* /q0 已淘汰；其响应头部中出现缺口，放弃后下一响应应归属 /q1。 */
    feed_str(f, PKT_DIR_S2C, "HTTP/1.1 200 OK\r\nContent-Le", 20U);
    http_session_gap(&f->session, PKT_DIR_S2C, 50U);
    feed_str(f, PKT_DIR_S2C, "HTTP/1.1 201 Created\r\nContent-Length: 0\r\n\r\n", 21U);
    assert_int_equal(txn_count, 2U);
    assert_string_equal(txns[1].field[HTTP_F_URI], "/q1");
    assert_int_equal(txns[1].view.status, 201U);
    teardown_fixture(f);

    /* 上传未完成即被拒绝、随后关闭：响应已完整，事务为 complete。 */
    f = setup_with(NULL);
    feed_str(f, PKT_DIR_C2S, "POST /big HTTP/1.1\r\nContent-Length: 100\r\n\r\nabc", 1U);
    feed_str(f, PKT_DIR_S2C, "HTTP/1.1 413 Too Large\r\nContent-Length: 0\r\n\r\n", 2U);
    http_session_end(&f->session);
    assert_int_equal(txn_count, 1U);
    assert_int_equal(txns[0].view.state, HTTP_TXN_COMPLETE);
    assert_int_equal(txns[0].view.status, 413U);
    assert_int_equal(txns[0].view.req_body_len, 3U);
    teardown_fixture(f);
}

static void test_orphan_and_close(void **state)
{
    (void)state;
    struct fixture *f = setup_with(NULL);
    /* 方向反转：首个 C2S 数据是响应，角色按内容判定。 */
    feed_str(f, PKT_DIR_C2S, "HTTP/1.0 200 OK\r\nContent-Type: a/b\r\n\r\nbody until close", 1U);
    feed_str(f, PKT_DIR_S2C, "GET /x HTTP/1.0\r\n\r\n", 2U);
    feed_str(f, PKT_DIR_C2S, "...", 3U);
    http_session_end(&f->session);
    assert_int_equal(txn_count, 2U);
    assert_int_equal(txns[0].view.resp_body_len, 19U);
    assert_false(txns[0].view.has_request);
    assert_string_equal(txns[0].field[HTTP_F_RESP_CONTENT_TYPE], "a/b");
    assert_int_equal(f->worker.stats.orphan_responses, 1U);
    assert_string_equal(txns[1].field[HTTP_F_URI], "/x");
    assert_int_equal(txns[1].view.state, HTTP_TXN_INCOMPLETE);
    assert_int_equal(http_session_parse(&f->session, (const uint8_t *)"x", 1U, 0U, 0U),
                     PROTO_PARSE_REJECT);
    teardown_fixture(f);
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_basic_keepalive),
        cmocka_unit_test(test_split_every_byte),
        cmocka_unit_test(test_gzip_chunked),
        cmocka_unit_test(test_deflate_variants),
        cmocka_unit_test(test_decompression_bomb),
        cmocka_unit_test(test_pipeline_eviction_and_end),
        cmocka_unit_test(test_special_responses),
        cmocka_unit_test(test_gap_resync),
        cmocka_unit_test(test_truncation_and_auth),
        cmocka_unit_test(test_smuggling_and_errors),
        cmocka_unit_test(test_adapter_and_encode),
        cmocka_unit_test(test_orphan_and_close),
        cmocka_unit_test(test_review_fixes),
        cmocka_unit_test(test_review_fixes2),
    };
    return cmocka_run_group_tests(tests, NULL, NULL);
}
