/* author : devin_ai */
#include <setjmp.h>
#include <stdarg.h>
#include <stddef.h>
#include <string.h>

#include <cmocka.h>

#include "http2_internal.h"

struct observed {
    uint32_t n, headers, body;
    struct {
        uint32_t stream, seq;
        uint16_t status;
        enum http_txn_state state;
    } records[16];
};

static void emit(void *arg, const struct http2_txn *t)
{
    struct observed *o = arg;
    assert_true(o->n < RTE_DIM(o->records));
    o->records[o->n].stream = t->stream_id;
    o->records[o->n].seq = t->http.txn_seq;
    o->records[o->n].state = t->http.state;
    o->records[o->n++].status = t->http.status;
    assert_int_equal(t->http.field[HTTP_F_VERSION].length, 1U);
    assert_memory_equal(t->http.field[HTTP_F_VERSION].data, "2", 1U);
}

static void observe(void *arg, const struct http_detect_ctx *e)
{
    struct observed *o = arg;
    for (unsigned i = 0U; i < e->count; ++i) {
        assert_true(detect_buf_valid(&e->bufs[i]));
    }
    if (e->kind == HTTP_DETECT_HEADERS) {
        o->headers++;
    } else {
        o->body += e->bufs[0].length;
    }
}

static void feed(struct http2_session *s, uint8_t d, const uint8_t *p, uint32_t n, bool split)
{
    const uint32_t step = split ? 1U : n;
    for (uint32_t i = 0U; i < n; i += step) {
        const enum proto_parse_status rc = http2_parse(s, p + i, step, d, 10U + d);
        assert_true(rc == PROTO_PARSE_NEED_MORE || rc == PROTO_PARSE_OK);
    }
}

static const uint8_t settings[9] = {0U, 0U, 0U, 4U};

static void start(struct http2_session *s, bool split)
{
    feed(s, 0U, http2_preface, sizeof(http2_preface), split);
    feed(s, 0U, settings, sizeof(settings), split);
    feed(s, 1U, settings, sizeof(settings), split);
}

static void frame(struct http2_session *s, uint8_t d, uint8_t type, uint8_t flags, uint8_t stream,
                  const uint8_t *p, uint8_t n, bool split)
{
    uint8_t h[9] = {0U, 0U, n, type, flags, 0U, 0U, 0U, stream};
    feed(s, d, h, sizeof(h), split);
    feed(s, d, p, n, split);
}

static void test_multiplex(void **state)
{
    (void)state;
    struct http2_session s;
    struct observed o = {0};
    const struct http2_config c = {.emit = emit, .detect = observe, .arg = &o};
    http2_init(&s, &c, 1U);
    assert_true(http2_parser_ops.probe(http2_preface, sizeof(http2_preface)));
    start(&s, true);
    const uint8_t post[] = {0x83U, 0x86U, 0x44U, 5U, '/', 'a', '/', '.', '.'};
    frame(&s, 0U, 1U, 0U, 1U, post, 4U, true);
    frame(&s, 0U, 9U, 4U, 1U, post + 4U, sizeof(post) - 4U, true);
    struct detect_buf view[HTTP_BUF_SNAPSHOT_MAX];
    struct proto_parse_ctx ctx = {.session_state = &s};
    const uint32_t count = http2_parser_ops.buffers(&ctx, 0U, view, RTE_DIM(view));
    assert_true(count >= 3U);
    assert_int_equal(view[2].buffer_id, HTTP_BUF_URI);
    assert_memory_equal(view[2].data, "/", view[2].length);

    const uint8_t get[] = {0x82U, 0x86U, 0x84U};
    const uint8_t ok[] = {0x88U}, no_content[] = {0x89U}, early[] = {8U, 3U, '1', '0', '3'};
    frame(&s, 0U, 1U, 5U, 3U, get, sizeof(get), true);
    frame(&s, 1U, 1U, 4U, 1U, early, sizeof(early), true);
    frame(&s, 1U, 1U, 5U, 3U, no_content, sizeof(no_content), true);
    const uint8_t pad[] = {2U, 'a', 'b', 'c', 0U, 0U};
    frame(&s, 0U, 0U, 9U, 1U, pad, sizeof(pad), true);
    frame(&s, 1U, 1U, 4U, 1U, ok, sizeof(ok), true);
    frame(&s, 1U, 0U, 0U, 1U, (const uint8_t *)"xy", 2U, true);
    frame(&s, 1U, 1U, 5U, 1U, NULL, 0U, true);
    assert_int_equal(o.headers, 4U);
    assert_int_equal(o.body, 5U);
    assert_int_equal(o.n, 2U);
    assert_int_equal(o.records[0].seq, 2U);
    assert_int_equal(o.records[0].status, 204U);
    assert_int_equal(o.records[1].seq, 1U);
    assert_int_equal(o.records[1].status, 200U);
    assert_int_equal(o.records[1].state, HTTP_TXN_COMPLETE);
}

static void test_split_cookie(void **state)
{
    (void)state;
    struct http2_session s;
    const struct http2_config c = {.field_max = {[HTTP_F_COOKIE] = 1900U}};
    http2_init(&s, &c, 1U);
    start(&s, false);
    const uint8_t get[] = {0x82U, 0x86U, 0x84U};
    const uint8_t agent[] = {0x0fU, 0x2bU, 1U, 'u'};
    const uint8_t referer[] = {0x0fU, 0x24U, 1U, 'r'};
    uint8_t cookie[67] = {0x0fU, 0x11U, 64U};
    uint8_t expected[30U * 66U - 2U];
    uint32_t len = 0U;
    frame(&s, 0U, 1U, 1U, 1U, get, sizeof(get), false);
    for (unsigned i = 0U; i < 30U; ++i) {
        const int ch = 'a' + (int)(i % 26U);
        memset(cookie + 3U, ch, 64U);
        frame(&s, 0U, 9U, 0U, 1U, cookie, sizeof(cookie), false);
        if (i == 0U) {
            frame(&s, 0U, 9U, 0U, 1U, agent, sizeof(agent), false);
        } else {
            memcpy(expected + len, "; ", 2U);
            len += 2U;
        }
        memset(expected + len, ch, 64U);
        len += 64U;
    }
    frame(&s, 0U, 9U, 4U, 1U, referer, sizeof(referer), false);
    const struct http2_stream *t = &s.streams[0];
    const struct http2_field field = t->fields[HTTP_F_COOKIE];
    assert_int_equal(field.len, 1900U);
    assert_true(field.truncated);
    assert_memory_equal(t->arena + field.off, expected, field.len);
    assert_int_equal(t->fields[HTTP_F_USER_AGENT].len, 1U);
    assert_int_equal(t->arena[t->fields[HTTP_F_USER_AGENT].off], 'u');
    assert_int_equal(t->fields[HTTP_F_REFERER].len, 1U);
    assert_int_equal(t->arena[t->fields[HTTP_F_REFERER].off], 'r');
}

static void emit_utf8(void *arg, const struct http2_txn *t)
{
    static const char expected[] = "{\"user-agent\":\"caf\xc3\xa9\""
                                   ",\"x-note\":\"\xe2\x82\xac\xf0\x9f\x99\x82\\u00c3(\"}";
    const struct http_str json = t->header_json[0];
    assert_int_equal(json.length, sizeof(expected) - 1U);
    assert_false(json.truncated);
    assert_memory_equal(json.data, expected, json.length);
    emit(arg, t);
}

static void test_header_json_utf8(void **state)
{
    (void)state;
    struct http2_session s;
    struct observed o = {0};
    const struct http2_config c = {.emit = emit_utf8, .arg = &o, .header_max = 128U};
    http2_init(&s, &c, 1U);
    start(&s, false);
    const uint8_t get[] = {0x82U, 0x86U, 0x84U, 0x0fU, 0x2bU, 5U,    'c',   'a',   'f', 0xc3U,
                           0xa9U, 0U,    6U,    'x',   '-',   'n',   'o',   't',   'e', 9U,
                           0xe2U, 0x82U, 0xacU, 0xf0U, 0x9fU, 0x99U, 0x82U, 0xc3U, '('};
    frame(&s, 0U, 1U, 5U, 1U, get, sizeof(get), false);
    const uint8_t ok[] = {0x88U};
    frame(&s, 1U, 1U, 5U, 1U, ok, sizeof(ok), false);
    assert_int_equal(o.n, 1U);
}

struct decoded {
    unsigned count;
    char name[32];
    char value[32];
};

static void field(void *arg, const uint8_t *name, uint32_t nn, const uint8_t *v, uint32_t nv)
{
    struct decoded *a = arg;
    assert_true(nn < sizeof(a->name) && nv < sizeof(a->value));
    memcpy(a->name, name, nn);
    a->name[nn] = '\0';
    memcpy(a->value, v, nv);
    a->value[nv] = '\0';
    ++a->count;
}

static void test_hpack(void **state)
{
    (void)state;
    struct hpack h;
    struct decoded a = {0};
    hpack_init(&h);
    const uint8_t request[] = {0x82U, 0x86U, 0x84U, 0x41U, 0x8cU, 0xf1U, 0xe3U, 0xc2U, 0xe5U,
                               0xf2U, 0x3aU, 0x6bU, 0xa0U, 0xabU, 0x90U, 0xf4U, 0xffU};
    const uint8_t index[] = {0xbeU}, insert[] = {0x7eU, 1U, 'Z'}, old[] = {0xbfU};
    assert_true(hpack_decode(&h, request, sizeof(request), field, &a));
    assert_int_equal(a.count, 4U);
    assert_string_equal(a.name, ":authority");
    assert_string_equal(a.value, "www.example.com");
    assert_true(hpack_decode(&h, index, sizeof(index), field, &a));
    assert_string_equal(a.value, "www.example.com");
    assert_true(hpack_decode(&h, insert, sizeof(insert), field, &a));
    assert_true(hpack_decode(&h, index, sizeof(index), field, &a));
    assert_string_equal(a.value, "Z");
    assert_true(hpack_decode(&h, old, sizeof(old), field, &a));
    assert_string_equal(a.value, "www.example.com");
    hpack_allow(&h, 0U);
    hpack_allow(&h, 4096U);
    assert_false(hpack_decode(&h, index, sizeof(index), field, &a));
    const uint8_t resize[] = {0x20U, 0x3fU, 0xe1U, 0x1fU, 0x82U};
    assert_true(hpack_decode(&h, resize, sizeof(resize), field, &a));
    assert_false(hpack_decode(&h, index, sizeof(index), field, &a));
    const uint8_t bad[][7] = {{0x80U},
                              {0xffU, 0xffU, 0xffU, 0xffU, 0xffU, 0xffU, 0xffU},
                              {1U, 0x81U, 0xffU},
                              {1U, 0x84U, 0xffU, 0xffU, 0xffU, 0xffU},
                              {0x82U, 0x20U}};
    const uint8_t length[] = {1U, 7U, 3U, 6U, 2U};
    for (unsigned i = 0U; i < RTE_DIM(bad); ++i) {
        assert_false(hpack_decode(&h, bad[i], length[i], field, &a));
    }
}

static void test_upgrade(void **state)
{
    (void)state;
    static const uint8_t req[] = "POST /upgrade HTTP/1.1\r\nHost: example.org\r\n"
                                 "Connection: HTTP2-Settings, Upgrade\r\nUpgrade: h2c\r\n"
                                 "HTTP2-Settings: AAEAAAAA\r\nContent-Length: 2\r\n\r\nok";
    static const uint8_t switched[] = "HTTP/1.1 101 Switching Protocols\r\n"
                                      "Connection: UpGrAdE\r\nUpgrade: H2C\r\n\r\n";
    struct http2_session s;
    struct observed o = {0};
    const struct http2_config c = {.emit = emit, .detect = observe, .arg = &o};
    http2_init(&s, &c, 1U);
    assert_true(http2_probe(req, sizeof(req) - 1U));
    assert_false(http2_probe(req, 15U));
    feed(&s, 0U, req, sizeof(req) - 1U, true);
    feed(&s, 1U, switched, sizeof(switched) - 1U, true);
    feed(&s, 1U, settings, sizeof(settings), true);
    feed(&s, 0U, http2_preface, sizeof(http2_preface), true);
    feed(&s, 0U, settings, sizeof(settings), true);
    const uint8_t resized[] = {0x20U, 0x88U};
    frame(&s, 1U, 1U, 5U, 1U, resized, sizeof(resized), true);
    assert_int_equal(o.n, 1U);
    assert_int_equal(o.records[0].stream, 1U);
    assert_int_equal(o.records[0].state, HTTP_TXN_COMPLETE);
    assert_int_equal(o.body, 2U);
}

static void test_upgrade_interim(void **state)
{
    (void)state;
    static const uint8_t req[] = "POST / HTTP/1.1\r\nHost: example.org\r\n"
                                 "Connection: HTTP2-Settings, Upgrade\r\nUpgrade: h2c\r\n"
                                 "HTTP2-Settings: AAEAAAAA\r\nExpect: 100-continue\r\n"
                                 "Content-Length: 2\r\n\r\n";
    static const uint8_t interim[] = "HTTP/1.1 100 Continue\r\n\r\n";
    static const uint8_t switched[] = "HTTP/1.1 103 Early Hints\r\nLink: </asset>\r\n\r\n"
                                      "HTTP/1.1 101 Switching Protocols\r\n"
                                      "Connection: Upgrade\r\nUpgrade: h2c\r\n\r\n"
                                      "\0\0\0\4\0\0\0\0\0";
    struct http2_session s;
    struct observed o = {0};
    const struct http2_config c = {.emit = emit, .detect = observe, .arg = &o};
    http2_init(&s, &c, 1U);
    feed(&s, 0U, req, sizeof(req) - 1U, true);
    feed(&s, 1U, interim, sizeof(interim) - 1U, true);
    assert_false(s.upgrade_response);
    assert_int_equal(o.n, 0U);
    feed(&s, 0U, (const uint8_t *)"ok", 2U, false);
    feed(&s, 1U, switched, sizeof(switched) - 1U, false);
    feed(&s, 0U, http2_preface, sizeof(http2_preface), true);
    feed(&s, 0U, settings, sizeof(settings), true);
    const uint8_t ok[] = {0x20U, 0x88U};
    frame(&s, 1U, 1U, 5U, 1U, ok, sizeof(ok), true);
    assert_int_equal(o.n, 1U);
    assert_int_equal(o.records[0].state, HTTP_TXN_COMPLETE);
    assert_int_equal(o.records[0].status, 200U);
    assert_int_equal(o.body, 2U);
}

static void test_gap_eviction(void **state)
{
    (void)state;
    struct http2_session s;
    struct observed o = {0};
    const struct http2_config c = {.emit = emit, .arg = &o};
    http2_init(&s, &c, 1U);
    start(&s, false);
    const uint8_t get[] = {0x82U, 0x86U, 0x84U};
    for (uint8_t i = 0U; i <= HTTP2_STREAM_MAX; ++i) {
        frame(&s, 0U, 1U, 5U, 2U * i + 1U, get, sizeof(get), false);
    }
    assert_int_equal(s.stats.evicted, 1U);
    assert_int_equal(o.n, 1U);
    assert_int_equal(o.records[0].seq, 1U);
    assert_int_equal(o.records[0].state, HTTP_TXN_INCOMPLETE);
    const uint8_t ok[] = {0x88U};
    frame(&s, 1U, 1U, 5U, 1U, ok, sizeof(ok), false);
    struct proto_parse_ctx ctx = {.session_state = &s};
    http2_parser_ops.gap(&ctx, 1U, 123U, 20U);
    assert_int_equal(o.n, HTTP2_STREAM_MAX + 1U);
    assert_int_equal(s.stats.gaps, 1U);
    for (uint32_t i = 1U; i < o.n; ++i) {
        assert_int_equal(o.records[i].seq, i + 1U);
        assert_int_equal(o.records[i].state, HTTP_TXN_GAP);
    }
    assert_int_equal(proto_parser_run(http2_parser_ops.base, &ctx, settings, sizeof(settings), 0U),
                     PROTO_PARSE_REJECT);
    http2_parser_ops.session_free(&ctx);
    assert_int_equal(o.n, HTTP2_STREAM_MAX + 1U);
}

static void test_push_rst_and_bad(void **state)
{
    (void)state;
    struct http2_session s;
    struct observed o = {0};
    const struct http2_config c = {.emit = emit, .arg = &o};
    http2_init(&s, &c, 1U);
    start(&s, false);
    const uint8_t get[] = {0x82U, 0x86U, 0x84U};
    frame(&s, 0U, 1U, 5U, 1U, get, sizeof(get), false);
    const uint8_t push[] = {1U, 0U, 0U, 0U, 2U, 0x82U, 0x86U, 0x84U, 0U};
    frame(&s, 1U, 5U, 12U, 1U, push, sizeof(push), true);
    const uint8_t ok[] = {0x88U};
    frame(&s, 1U, 1U, 5U, 2U, ok, sizeof(ok), false);
    assert_int_equal(o.n, 1U);
    assert_int_equal(o.records[0].stream, 2U);
    assert_int_equal(o.records[0].state, HTTP_TXN_COMPLETE);
    const uint8_t reset[] = {0U, 0U, 0U, 8U};
    frame(&s, 1U, 3U, 0U, 1U, reset, sizeof(reset), false);
    assert_int_equal(o.records[1].state, HTTP_TXN_INCOMPLETE);
    frame(&s, 0U, 1U, 0U, 3U, get, sizeof(get), false);
    assert_int_equal(http2_parse(&s, settings, sizeof(settings), 0U, 0U), PROTO_PARSE_REJECT);
    assert_int_equal(s.stats.malformed, 1U);
}

static void test_deflate(void **state)
{
    (void)state;
    struct http2_session s;
    struct http_worker worker;
    struct observed o = {0};
    const struct http_config inflate_cfg = {0};
    assert_true(http_worker_init(&worker, &inflate_cfg));
    const struct http2_config c = {.emit = emit,
                                   .detect = observe,
                                   .arg = &o,
                                   .inflate_worker = &worker,
                                   .request_body_max = 8U};
    http2_init(&s, &c, 1U);
    start(&s, false);
    const uint8_t post[] = {0x83U, 0x86U, 0x84U, 0x0fU, 0x0bU, 7U, 'd',
                            'e',   'f',   'l',   'a',   't',   'e'};
    frame(&s, 0U, 1U, 4U, 1U, post, sizeof(post), true);
    const uint8_t z[] = {0x78U, 0x9cU, 0x4bU, 0x4cU, 0x4aU, 0x06U, 0U, 0x02U, 0x4dU, 0x01U, 0x27U};
    frame(&s, 0U, 0U, 1U, 1U, z, sizeof(z), true);
    assert_int_equal(o.body, 3U);
    assert_int_equal(s.streams[0].body_len[0], sizeof(z));
    assert_memory_equal(s.streams[0].body, "abc", 3U);
    assert_int_equal(worker.free_count, HTTP_INFLATE_SLOTS);
    http2_end(&s, HTTP_TXN_INCOMPLETE);
    http_worker_fini(&worker);
}

static void test_split_content_encoding(void **state)
{
    (void)state;
    struct http2_session s;
    struct http_worker worker;
    struct observed o = {0};
    const struct http_config inflate_cfg = {0};
    assert_true(http_worker_init(&worker, &inflate_cfg));
    const struct http2_config c = {
        .detect = observe, .arg = &o, .inflate_worker = &worker, .request_body_max = 32U};
    http2_init(&s, &c, 1U);
    start(&s, false);
    const uint8_t post[] = {0x83U, 0x86U, 0x84U};
    const uint8_t br[] = {0x0fU, 0x0bU, 2U, 'b', 'r'};
    const uint8_t deflate[] = {0x0fU, 0x0bU, 7U, 'd', 'e', 'f', 'l', 'a', 't', 'e'};
    const uint8_t identity[] = {0x0fU, 0x0bU, 8U, 'i', 'd', 'e', 'n', 't', 'i', 't', 'y'};
    const uint8_t z[] = {0x78U, 0x9cU, 0x4bU, 0x4cU, 0x4aU, 0x06U, 0U, 0x02U, 0x4dU, 0x01U, 0x27U};
    frame(&s, 0U, 1U, 0U, 1U, post, sizeof(post), false);
    frame(&s, 0U, 9U, 0U, 1U, br, sizeof(br), false);
    frame(&s, 0U, 9U, 4U, 1U, deflate, sizeof(deflate), false);
    frame(&s, 0U, 0U, 1U, 1U, z, sizeof(z), false);
    frame(&s, 0U, 1U, 0U, 3U, post, sizeof(post), false);
    frame(&s, 0U, 9U, 0U, 3U, deflate, sizeof(deflate), false);
    frame(&s, 0U, 9U, 4U, 3U, identity, sizeof(identity), false);
    frame(&s, 0U, 0U, 1U, 3U, z, sizeof(z), false);
    assert_int_equal(o.body, 0U);
    for (unsigned i = 0U; i < 2U; ++i) {
        assert_int_equal(s.streams[i].body_len[0], sizeof(z));
        assert_int_equal(s.streams[i].decoded_len[0], 0U);
        assert_int_equal(s.streams[i].body_saved, 0U);
    }
    assert_int_equal(s.stats.limited, 2U);
    assert_int_equal(worker.free_count, HTTP_INFLATE_SLOTS);
    http2_end(&s, HTTP_TXN_INCOMPLETE);
    http_worker_fini(&worker);
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_multiplex),        cmocka_unit_test(test_hpack),
        cmocka_unit_test(test_upgrade),          cmocka_unit_test(test_upgrade_interim),
        cmocka_unit_test(test_gap_eviction),     cmocka_unit_test(test_push_rst_and_bad),
        cmocka_unit_test(test_deflate),          cmocka_unit_test(test_split_cookie),
        cmocka_unit_test(test_header_json_utf8), cmocka_unit_test(test_split_content_encoding)};
    return cmocka_run_group_tests(tests, NULL, NULL);
}
