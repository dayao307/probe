/* T31 第 2 部分单元测试：URI 多重解码与路径归一化、http.* 检测缓冲区、文件还原钩子。 */
#include <setjmp.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include <cmocka.h>
#include "gen/xdr_fields.h"
#include "event.h"
#include "http.h"

/* ---------- URI 归一化 ---------- */

struct norm_case {
    const char *in;
    const char *out;
    uint32_t path_len;
    uint32_t must;
};

static void test_uri_cases(void **state)
{
    (void)state;
    static const struct norm_case cases[] = {
        {"/a/b/c", "/a/b/c", 6, 0},
        {"/a/./b/../c", "/a/c", 4, HTTP_URI_F_DOT_SEGMENT},
        {"/a//b///c/", "/a/b/c/", 7, HTTP_URI_F_SLASHES},
        {"/a/b/..", "/a/", 3, HTTP_URI_F_DOT_SEGMENT},
        {"/a/b/.", "/a/b/", 5, HTTP_URI_F_DOT_SEGMENT},
        {"/../../etc/passwd", "/etc/passwd", 11, HTTP_URI_F_TRAVERSAL_ROOT},
        {"/%2e%2e/%2E%2E/x", "/x", 2, HTTP_URI_F_TRAVERSAL_ROOT},
        {"/%252e%252e/etc", "/etc", 4, HTTP_URI_F_MULTI_ENCODED | HTTP_URI_F_TRAVERSAL_ROOT},
        {"/a%2fb", "/a/b", 4, HTTP_URI_F_ENCODED_SLASH},
        {"/a%5c..%5cb", "/b", 2, HTTP_URI_F_ENCODED_SLASH | HTTP_URI_F_BACKSLASH},
        {"/a/..%c0%af../b", "/b", 2, HTTP_URI_F_OVERLONG | HTTP_URI_F_TRAVERSAL_ROOT},
        {"/%e0%80%ae%e0%80%ae/x", "/x", 2, HTTP_URI_F_OVERLONG},
        {"/%u002e%u002e/%uFF0Fy", "/y", 2, HTTP_URI_F_UNICODE},
        {"/\xef\xbc\x8e\xef\xbc\x8e/z", "/z", 2, HTTP_URI_F_UNICODE},
        {"/x%00.php", "/x\0.php", 7, HTTP_URI_F_NUL},
        {"/bad%zz%4", "/bad%zz%4", 9, HTTP_URI_F_BAD_ESCAPE},
        {"/q?a=%2541&b=%zz", "/q?a=A&b=%zz", 2, HTTP_URI_F_MULTI_ENCODED},
        {"/p#frag", "/p", 2, 0},
        {"http://H:80/a/../b?c=1", "/b?c=1", 2, HTTP_URI_F_ABSOLUTE},
        {"HTTPS://h", "/", 1, HTTP_URI_F_ABSOLUTE},
        {"*", "*", 1, 0},
        {"/%2525252e", "/%2e", 4, HTTP_URI_F_ROUND_LIMIT},
        {"/\xe4\xb8\xad%E6%96%87", "/\xe4\xb8\xad\xe6\x96\x87", 7, 0},
        {"/%ff%fe", "/\xff\xfe", 3, 0},
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        const struct norm_case *c = &cases[i];
        uint8_t out[256];
        struct http_uri_norm res;
        /* 期望输出可能含 NUL：路径部分按 path_len，其后查询按 strlen。 */
        const uint32_t out_len = c->path_len + (uint32_t)strlen(c->out + c->path_len);
        assert_true(http_uri_normalize((const uint8_t *)c->in, (uint32_t)strlen(c->in), out,
                                       sizeof(out), &res));
        if (res.path_len != c->path_len || res.length != out_len ||
            memcmp(out, c->out, out_len) != 0 || (res.flags & c->must) != c->must) {
            print_error("case %zu %s -> %.*s path=%u len=%u flags=%04x\n", i, c->in,
                        (int)res.length, out, res.path_len, res.length, res.flags);
            fail();
        }
    }
}

static void test_uri_limits(void **state)
{
    (void)state;
    uint8_t out[16];
    struct http_uri_norm res;
    assert_false(http_uri_normalize((const uint8_t *)"host:443", 8U, out, sizeof(out), &res));
    assert_false(http_uri_normalize((const uint8_t *)"", 0U, out, sizeof(out), &res));
    assert_false(http_uri_normalize((const uint8_t *)"/a", 2U, out, 1U, &res));
    /* 输出容量不足：路径截断、查询丢弃。 */
    const char *in = "/aaaaaaaaaaaaaaaaaaaaaaaa?q=1";
    assert_true(http_uri_normalize((const uint8_t *)in, (uint32_t)strlen(in), out, 8U, &res));
    assert_true(res.length <= 8U);
    assert_true((res.flags & HTTP_URI_F_TRUNCATED) != 0U);
    assert_int_equal(res.path_len, res.length);
    /* 查询被截断。 */
    const char *q = "/a?bbbbbbbbbbbbbbbbbbbbbb";
    assert_true(
        http_uri_normalize((const uint8_t *)q, (uint32_t)strlen(q), out, sizeof(out), &res));
    assert_int_equal(res.length, sizeof(out));
    assert_true((res.flags & HTTP_URI_F_TRUNCATED) != 0U);
    /* 路径恰好占满输出时丢弃查询（fuzz 回归：crash-01f29afe）。 */
    assert_true(http_uri_normalize((const uint8_t *)"/a?q", 4U, out, 2U, &res));
    assert_int_equal(res.length, 2U);
    assert_int_equal(res.path_len, 2U);
    assert_true((res.flags & HTTP_URI_F_TRUNCATED) != 0U);
    /* 长路径、大量 ".." 段：线性完成。 */
    static uint8_t big[HTTP_LINE_MAX];
    static uint8_t bout[HTTP_LINE_MAX];
    for (uint32_t i = 0; i < sizeof(big); i += 3U) {
        memcpy(big + i, "/..", sizeof(big) - i < 3U ? sizeof(big) - i : 3U);
    }
    assert_true(http_uri_normalize(big, sizeof(big), bout, sizeof(bout), &res));
    assert_int_equal(res.path_len, 1U);
    assert_true((res.flags & HTTP_URI_F_TRAVERSAL_ROOT) != 0U);
}

/* ---------- 解析器集成 ---------- */

#define MAX_BUFS 64U
#define MAX_FILES 16U

struct cap {
    uint32_t txns;
    char uri_path[8][512];
    bool uri_path_trunc[8];
    uint32_t uri_flags[8];
    uint32_t file_count[8];
    uint64_t file_id[8][2];
    uint32_t detect_calls;
    uint32_t body_bytes[2];
    uint32_t body_trunc;
    uint32_t nbuf;
    struct {
        uint16_t id;
        uint16_t flags;
        uint8_t dir;
        char data[512];
        uint32_t len;
    } buf[MAX_BUFS];
    uint32_t nfile;
    struct {
        uint8_t type;
        uint16_t flags;
        uint16_t status;
        uint64_t id;
        uint64_t size;
        uint64_t content_length;
        uint64_t range[3];
        char filename[256];
        char content_type[128];
        char uri_path[128];
        char host[128];
        uint64_t data_bytes;
        uint64_t next;
    } file[MAX_FILES];
    uint64_t accept_mask;
    uint64_t begin_count;
};

static struct cap cap;
static struct http_worker worker;
static struct http_session session;

static void on_emit(void *arg, const struct http_txn_view *t)
{
    (void)arg;
    const uint32_t i = cap.txns++;
    if (i >= 8U) {
        return;
    }
    const struct http_str *p = &t->field[HTTP_F_URI_PATH];
    const uint32_t un = p->length < 511U ? p->length : 511U;
    if (un != 0U) {
        memcpy(cap.uri_path[i], p->data, un);
    }
    cap.uri_path[i][un] = '\0';
    cap.uri_path_trunc[i] = p->truncated;
    cap.uri_flags[i] = t->uri_flags;
    cap.file_count[i] = t->file_count;
    memcpy(cap.file_id[i], t->file_id, sizeof(cap.file_id[i]));
    uint8_t ev[8192];
    uint32_t len = 0;
    assert_true(http_txn_encode(t, 1U, ev, sizeof(ev), &len));
}

static void on_detect(void *arg, const struct http_detect_ctx *ctx)
{
    (void)arg;
    cap.detect_calls++;
    for (uint32_t i = 0; i < ctx->count; i++) {
        const struct detect_buf *b = &ctx->bufs[i];
        assert_true(detect_buf_valid(b));
        if (ctx->kind == HTTP_DETECT_BODY) {
            cap.body_bytes[ctx->direction] += b->length;
            cap.body_trunc += (b->flags & DETECT_BUF_F_TRUNCATED) != 0U;
            continue;
        }
        if (cap.nbuf < MAX_BUFS) {
            const uint32_t n = b->length < 511U ? b->length : 511U;
            cap.buf[cap.nbuf].id = b->buffer_id;
            cap.buf[cap.nbuf].flags = b->flags;
            cap.buf[cap.nbuf].dir = ctx->direction;
            memcpy(cap.buf[cap.nbuf].data, b->data, n);
            cap.buf[cap.nbuf].data[n] = '\0';
            cap.buf[cap.nbuf].len = b->length;
            cap.nbuf++;
        }
    }
}

static void copy_str(char *dst, size_t cap_len, const struct http_str *s)
{
    const size_t n = s->length < cap_len - 1U ? s->length : cap_len - 1U;
    if (n != 0U) {
        memcpy(dst, s->data, n);
    }
    dst[n] = '\0';
}

static uint64_t on_file(void *arg, const struct http_file_event *ev)
{
    (void)arg;
    if (ev->type == HTTP_FILE_BEGIN) {
        const uint64_t k = cap.begin_count++;
        if ((cap.accept_mask & (1ULL << k)) == 0U || cap.nfile >= MAX_FILES) {
            return 0U;
        }
        const uint32_t i = cap.nfile++;
        memset(&cap.file[i], 0, sizeof(cap.file[i]));
        cap.file[i].id = 0x1000U + i;
        cap.file[i].flags = ev->flags;
        cap.file[i].status = ev->status;
        cap.file[i].content_length = ev->content_length;
        cap.file[i].range[0] = ev->range_start;
        cap.file[i].range[1] = ev->range_end;
        cap.file[i].range[2] = ev->range_total;
        copy_str(cap.file[i].filename, sizeof(cap.file[i].filename), &ev->filename);
        copy_str(cap.file[i].content_type, sizeof(cap.file[i].content_type), &ev->content_type);
        copy_str(cap.file[i].uri_path, sizeof(cap.file[i].uri_path), &ev->uri_path);
        copy_str(cap.file[i].host, sizeof(cap.file[i].host), &ev->host);
        return cap.file[i].id;
    }
    const uint32_t i = (uint32_t)(ev->file_id - 0x1000U);
    assert_true(i < cap.nfile);
    if (ev->type == HTTP_FILE_DATA) {
        assert_true(ev->offset >= cap.file[i].next);
        cap.file[i].data_bytes += ev->length;
        cap.file[i].next = ev->offset + ev->length;
    } else {
        assert_int_equal(cap.file[i].type, 0);
        cap.file[i].type = HTTP_FILE_END;
        cap.file[i].flags = ev->flags;
        cap.file[i].size = ev->size;
    }
    return 0U;
}

static void setup_parser(uint32_t body_detect_max, uint16_t uri_path_max)
{
    memset(&cap, 0, sizeof(cap));
    cap.accept_mask = ~0ULL;
    struct http_config cfg = {
        .emit = on_emit, .detect = on_detect, .file = on_file, .body_detect_max = body_detect_max};
    cfg.field_max[HTTP_F_URI_PATH] = uri_path_max;
    assert_true(http_worker_init(&worker, &cfg));
    http_session_init(&session, &worker, NULL, 7U);
}

static void feed(uint8_t dir, const char *s)
{
    (void)http_session_parse(&session, (const uint8_t *)s, (uint32_t)strlen(s), dir, 1U);
}

static int find_buf(uint16_t id, uint8_t dir)
{
    for (uint32_t i = 0; i < cap.nbuf; i++) {
        if (cap.buf[i].id == id && cap.buf[i].dir == dir) {
            return (int)i;
        }
    }
    return -1;
}

static void test_parser_uri_path(void **state)
{
    (void)state;
    setup_parser(0U, 8U);
    feed(PKT_DIR_C2S, "GET /a/%2e%2e/b//c.php?x=%2541 HTTP/1.1\r\nHost: h\r\n\r\n");
    feed(PKT_DIR_S2C, "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
    feed(PKT_DIR_C2S, "GET /very/long/path/name HTTP/1.1\r\n\r\n");
    feed(PKT_DIR_S2C, "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
    feed(PKT_DIR_C2S, "CONNECT h:443 HTTP/1.1\r\n\r\n");
    http_session_end(&session);
    assert_int_equal(cap.txns, 3);
    assert_string_equal(cap.uri_path[0], "/b/c.php");
    assert_false(cap.uri_path_trunc[0]);
    assert_true((cap.uri_flags[0] & HTTP_URI_F_SLASHES) != 0U);
    assert_string_equal(cap.uri_path[1], "/very/lo"); /* 字段上限 8 */
    assert_true(cap.uri_path_trunc[1]);
    assert_string_equal(cap.uri_path[2], "");
    assert_int_equal(worker.stats.uri_normalized, 2);
    assert_int_equal(worker.stats.uri_evasion, 1);
    http_worker_fini(&worker);
}

static void test_detect_buffers(void **state)
{
    (void)state;
    setup_parser(0U, 0U);
    feed(PKT_DIR_C2S, "POST /x/../%2561dmin?u=%31 HTTP/1.1\r\nHost: WWW.Ex.Test.:8080\r\n"
                      "User-Agent: ua/1\r\nCookie: sid=1\r\nReferer: r\r\nContent-Type: t/x\r\n"
                      "Content-Length: 5\r\n\r\nhello");
    struct detect_buf snap[HTTP_BUF_SNAPSHOT_MAX];
    /* 头部阶段快照：parse 返回后可拉取。 */
    const uint32_t n = http_session_buffers(&session, PKT_DIR_C2S, snap, HTTP_BUF_SNAPSHOT_MAX);
    assert_int_equal(n, 11);
    assert_int_equal(http_parser_ops.buffers(&(struct proto_parse_ctx){.session_state = &session},
                                             PKT_DIR_C2S, snap, 2U),
                     2);
    assert_int_equal(http_session_buffers(&session, PKT_DIR_S2C, snap, HTTP_BUF_SNAPSHOT_MAX), 0);
    int i = find_buf(HTTP_BUF_URI, PKT_DIR_C2S);
    assert_true(i >= 0);
    assert_string_equal(cap.buf[i].data, "/admin?u=1");
    assert_true((cap.buf[i].flags & DETECT_BUF_F_NORMALIZED) != 0U);
    assert_string_equal(cap.buf[find_buf(HTTP_BUF_URI_PATH, PKT_DIR_C2S)].data, "/admin");
    assert_string_equal(cap.buf[find_buf(HTTP_BUF_URI_RAW, PKT_DIR_C2S)].data,
                        "/x/../%2561dmin?u=%31");
    assert_string_equal(cap.buf[find_buf(HTTP_BUF_HOST, PKT_DIR_C2S)].data, "www.ex.test");
    assert_string_equal(cap.buf[find_buf(HTTP_BUF_HOST_RAW, PKT_DIR_C2S)].data,
                        "WWW.Ex.Test.:8080");
    assert_string_equal(cap.buf[find_buf(HTTP_BUF_METHOD, PKT_DIR_C2S)].data, "POST");
    assert_string_equal(cap.buf[find_buf(HTTP_BUF_COOKIE, PKT_DIR_C2S)].data, "sid=1");
    assert_string_equal(cap.buf[find_buf(HTTP_BUF_CONTENT_TYPE, PKT_DIR_C2S)].data, "t/x");
    const char *hdr = cap.buf[find_buf(HTTP_BUF_HEADER, PKT_DIR_C2S)].data;
    assert_non_null(strstr(hdr, "User-Agent: ua/1\r\n"));
    assert_null(strstr(hdr, "Cookie")); /* Cookie 单独成缓冲区 */
    assert_int_equal(cap.body_bytes[PKT_DIR_C2S], 5);
    /* 下一次 parse 作废快照。 */
    feed(PKT_DIR_S2C, "HTTP/1.1 302 Found\r\nServer: s\r\nLocation: /l\r\nContent-Type: c/t\r\n"
                      "Content-Length: 0\r\n\r\n");
    assert_int_equal(http_session_buffers(&session, PKT_DIR_C2S, snap, HTTP_BUF_SNAPSHOT_MAX), 0);
    assert_int_equal(http_session_buffers(&session, PKT_DIR_S2C, snap, HTTP_BUF_SNAPSHOT_MAX), 5);
    assert_string_equal(cap.buf[find_buf(HTTP_BUF_STAT_CODE, PKT_DIR_S2C)].data, "302");
    assert_string_equal(cap.buf[find_buf(HTTP_BUF_SERVER, PKT_DIR_S2C)].data, "s");
    assert_string_equal(cap.buf[find_buf(HTTP_BUF_LOCATION, PKT_DIR_S2C)].data, "/l");
    assert_string_equal(cap.buf[find_buf(HTTP_BUF_CONTENT_TYPE, PKT_DIR_S2C)].data, "c/t");
    http_session_end(&session);
    assert_int_equal(http_session_buffers(&session, PKT_DIR_S2C, snap, HTTP_BUF_SNAPSHOT_MAX), 0);
    /* 描述表与枚举一致。 */
    assert_int_equal(http_buffer_desc_count, HTTP_BUF_COUNT);
    assert_int_equal(http_parser_ops.buffer_desc_count, HTTP_BUF_COUNT);
    for (uint32_t k = 0; k < http_buffer_desc_count; k++) {
        assert_int_equal(http_buffer_descs[k].id, HTTP_BUF_METHOD + k);
        assert_true(strncmp(http_buffer_descs[k].name, "http.", 5U) == 0);
    }
    http_worker_fini(&worker);
}

static void test_detect_limits(void **state)
{
    (void)state;
    setup_parser(100U, 0U);
    static char req[HTTP_HDR_DETECT_MAX * 2U];
    int o = snprintf(req, sizeof(req), "GET / HTTP/1.1\r\n");
    for (int i = 0; i < 80; i++) {
        o += snprintf(req + o, sizeof(req) - (size_t)o, "X-H%02d: %060d\r\n", i, i);
    }
    snprintf(req + o, sizeof(req) - (size_t)o, "\r\n");
    feed(PKT_DIR_C2S, req);
    const int h = find_buf(HTTP_BUF_HEADER, PKT_DIR_C2S);
    assert_true(h >= 0);
    assert_int_equal(cap.buf[h].len, HTTP_HDR_DETECT_MAX);
    assert_true((cap.buf[h].flags & DETECT_BUF_F_TRUNCATED) != 0U);
    static char resp[512];
    char body[300];
    memset(body, 'b', sizeof(body) - 1U);
    body[sizeof(body) - 1U] = '\0';
    snprintf(resp, sizeof(resp), "HTTP/1.1 200 OK\r\nContent-Length: %zu\r\n\r\n%s", strlen(body),
             body);
    feed(PKT_DIR_S2C, resp);
    assert_int_equal(cap.body_bytes[PKT_DIR_S2C], 100); /* body_detect_max */
    assert_int_equal(cap.body_trunc, 1);
    http_session_end(&session);
    http_worker_fini(&worker);
}

static void test_file_hook(void **state)
{
    (void)state;
    setup_parser(0U, 0U);
    cap.accept_mask = ~(1ULL << 1); /* 第 2 个消息体放弃 */
    feed(PKT_DIR_C2S, "GET /d/./f.pdf HTTP/1.1\r\nHost: files\r\n\r\n");
    feed(PKT_DIR_S2C, "HTTP/1.1 200 OK\r\nContent-Type: application/pdf\r\n"
                      "Content-Disposition: attachment; filename=\"C:\\\\tmp\\\\a.pdf\"\r\n"
                      "Content-Length: 4\r\n\r\n%PDF");
    feed(PKT_DIR_C2S, "GET /skip HTTP/1.1\r\n\r\n");
    feed(PKT_DIR_S2C, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nno");
    feed(PKT_DIR_C2S, "GET /r HTTP/1.1\r\n\r\n");
    feed(PKT_DIR_S2C, "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 10-12/*\r\n"
                      "Content-Disposition: inline; filename*=UTF-8''%E6%96%87.txt; filename=x\r\n"
                      "Transfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n");
    feed(PKT_DIR_C2S, "PUT /up HTTP/1.1\r\nContent-Type: a/b\r\nContent-Length: 10\r\n\r\n01234");
    http_session_gap(&session, PKT_DIR_C2S, 2U);
    feed(PKT_DIR_C2S, "789");
    feed(PKT_DIR_S2C, "HTTP/1.1 201 Created\r\nContent-Length: 0\r\n\r\n");
    feed(PKT_DIR_C2S, "GET /cut HTTP/1.1\r\n\r\n");
    feed(PKT_DIR_S2C, "HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\npartial");
    http_session_end(&session);

    assert_int_equal(cap.nfile, 4);
    assert_string_equal(cap.file[0].filename, "a.pdf");
    assert_string_equal(cap.file[0].content_type, "application/pdf");
    assert_string_equal(cap.file[0].uri_path, "/d/f.pdf");
    assert_string_equal(cap.file[0].host, "files");
    assert_int_equal(cap.file[0].status, 200);
    assert_int_equal(cap.file[0].size, 4);
    assert_int_equal(cap.file[0].data_bytes, 4);
    assert_int_equal(cap.file[0].flags, 0);

    assert_string_equal(cap.file[1].filename, "\xe6\x96\x87.txt");
    assert_int_equal(cap.file[1].range[0], 10);
    assert_int_equal(cap.file[1].range[1], 12);
    assert_true(cap.file[1].range[2] == UINT64_MAX);
    assert_int_equal(cap.file[1].status, 206);
    assert_int_equal(cap.file[1].data_bytes, 3);

    assert_string_equal(cap.file[2].content_type, "a/b");
    assert_int_equal(cap.file[2].status, 0);
    assert_int_equal(cap.file[2].data_bytes, 8);
    assert_int_equal(cap.file[2].size, 10);
    assert_true((cap.file[2].flags & HTTP_FILE_F_GAP) != 0U);

    assert_int_equal(cap.file[3].type, HTTP_FILE_END);
    assert_true((cap.file[3].flags & HTTP_FILE_F_TRUNCATED) != 0U);
    assert_int_equal(cap.file[3].size, 7);

    assert_int_equal(cap.txns, 5);
    assert_int_equal(cap.file_count[0], 1);
    assert_true(cap.file_id[0][0] == 0x1000U);
    assert_int_equal(cap.file_count[1], 0); /* 放弃的消息体不记文件 ID */
    assert_int_equal(cap.file_count[3], 1);
    assert_int_equal(worker.stats.file_begin, 4);
    assert_int_equal(worker.stats.file_end, 4);
    assert_int_equal(worker.stats.file_truncated, 1);
    http_worker_fini(&worker);
}

/* zlib.compress(bytes((i * 7) & 0xFF for i in range(4000)), 9) */
static const uint8_t z[] = {
    0x78, 0xda, 0x63, 0x60, 0xe7, 0x13, 0x95, 0x51, 0xd6, 0x32, 0xb4, 0xb0, 0x77, 0xf3, 0x0d, 0x89,
    0x4e, 0xca, 0x2c, 0x28, 0xaf, 0x6b, 0xed, 0x99, 0x3c, 0x6b, 0xe1, 0x8a, 0xf5, 0xdb, 0xf6, 0x1e,
    0x39, 0x7d, 0xe9, 0xe6, 0x83, 0xe7, 0xef, 0xbe, 0xfe, 0x61, 0xe6, 0x12, 0x94, 0x90, 0x57, 0xd3,
    0x35, 0xb1, 0x76, 0xf2, 0x0c, 0x08, 0x8f, 0x4b, 0xcd, 0x29, 0xae, 0x6a, 0xec, 0xe8, 0x9f, 0x36,
    0x77, 0xc9, 0xea, 0x4d, 0x3b, 0x0f, 0x1c, 0x3f, 0x77, 0xf5, 0xce, 0xe3, 0x57, 0x1f, 0x7f, 0xfc,
    0x67, 0xe3, 0x15, 0x91, 0x56, 0xd2, 0x34, 0x30, 0xb7, 0x73, 0xf5, 0x09, 0x8e, 0x4a, 0xcc, 0xc8,
    0x2f, 0xab, 0x6d, 0xe9, 0x9e, 0x34, 0x73, 0xc1, 0xf2, 0x75, 0x5b, 0xf7, 0x1c, 0x3e, 0x75, 0xf1,
    0xc6, 0xfd, 0x67, 0x6f, 0xbf, 0xfc, 0x66, 0xe2, 0x14, 0x10, 0x97, 0x53, 0xd5, 0x31, 0xb6, 0x72,
    0xf4, 0xf0, 0x0f, 0x8b, 0x4d, 0xc9, 0x2e, 0xaa, 0x6c, 0x68, 0xef, 0x9b, 0x3a, 0x67, 0xf1, 0xaa,
    0x8d, 0x3b, 0xf6, 0x1f, 0x3b, 0x7b, 0xe5, 0xf6, 0xa3, 0x97, 0x1f, 0xbe, 0xff, 0x63, 0xe5, 0x11,
    0x96, 0x52, 0xd4, 0xd0, 0x37, 0xb3, 0x75, 0xf1, 0x0e, 0x8a, 0x4c, 0x48, 0xcf, 0x2b, 0xad, 0x69,
    0xee, 0x9a, 0x38, 0x63, 0xfe, 0xb2, 0xb5, 0x5b, 0x76, 0x1f, 0x3a, 0x79, 0xe1, 0xfa, 0xbd, 0xa7,
    0x6f, 0x3e, 0xff, 0x62, 0xe4, 0xe0, 0x17, 0x93, 0x55, 0xd1, 0x36, 0xb2, 0x74, 0x70, 0xf7, 0x0b,
    0x8d, 0x49, 0xce, 0x2a, 0xac, 0xa8, 0x6f, 0xeb, 0x9d, 0x32, 0x7b, 0xd1, 0xca, 0x0d, 0xdb, 0xf7,
    0x1d, 0x3d, 0x73, 0xf9, 0xd6, 0xc3, 0x17, 0xef, 0xbf, 0xfd, 0x65, 0xe1, 0x16, 0x92, 0x54, 0x50,
    0xd7, 0x33, 0xb5, 0x71, 0xf6, 0x0a, 0x8c, 0x88, 0x4f, 0xcb, 0x2d, 0xa9, 0x6e, 0xea, 0x9c, 0x30,
    0x7d, 0xde, 0xd2, 0x35, 0x9b, 0x77, 0x1d, 0x3c, 0x71, 0xfe, 0xda, 0xdd, 0x27, 0xaf, 0x3f, 0xfd,
    0x64, 0x18, 0xf5, 0xff, 0xa8, 0xff, 0x47, 0xfd, 0x3f, 0xea, 0xff, 0x51, 0xff, 0x8f, 0xfa, 0x7f,
    0xd4, 0xff, 0xa3, 0xfe, 0x1f, 0xf5, 0xff, 0xa8, 0xff, 0x47, 0xfd, 0x3f, 0xea, 0xff, 0x51, 0xff,
    0x8f, 0xfa, 0x7f, 0x10, 0xf8, 0x1f, 0x00, 0xec, 0xac, 0xc4, 0xba,
};

static void test_file_gzip_and_resync(void **state)
{
    (void)state;
    setup_parser(0U, 0U);
    const uint32_t plain_len = 4000U;
    const uint32_t zlen = (uint32_t)sizeof(z);
    char head[128];
    snprintf(head, sizeof(head),
             "HTTP/1.1 200 OK\r\nContent-Encoding: deflate\r\nContent-Length: %lu\r\n\r\n",
             (unsigned long)zlen);
    feed(PKT_DIR_C2S, "GET /z HTTP/1.1\r\n\r\n");
    feed(PKT_DIR_S2C, head);
    (void)http_session_parse(&session, z, zlen, PKT_DIR_S2C, 1U);
    /* 头部中途缺口：文件以 TRUNCATED 结束。 */
    feed(PKT_DIR_C2S, "POST /p HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nab");
    http_session_gap(&session, PKT_DIR_C2S, 3000U);
    http_session_end(&session);
    assert_int_equal(cap.nfile, 2);
    assert_int_equal(cap.file[0].data_bytes, plain_len);
    assert_true((cap.file[0].flags & HTTP_FILE_F_DECODED) != 0U);
    assert_int_equal(cap.file[0].size, plain_len);
    assert_true((cap.file[1].flags & HTTP_FILE_F_TRUNCATED) != 0U);
    assert_int_equal(worker.free_count, HTTP_INFLATE_SLOTS);
    http_worker_fini(&worker);
}

static void test_file_ids_encode(void **state)
{
    (void)state;
    struct http_txn_view v;
    memset(&v, 0, sizeof(v));
    v.has_request = true;
    v.file_count = 2;
    v.file_id[0] = 0x0123456789abcdefULL;
    v.file_id[1] = 1U;
    uint8_t ev[1024];
    uint32_t len = 0;
    assert_true(http_txn_encode(&v, 1U, ev, sizeof(ev), &len));
    struct dp_event_tlv tlvs[64];
    size_t n = 0;
    assert_int_equal(
        dp_event_tlvs_decode(ev + DP_EVENT_HEADER_SIZE, len - DP_EVENT_HEADER_SIZE, tlvs, 64U, &n),
        DP_EVENT_OK);
    bool found = false;
    for (size_t i = 0; i < n; i++) {
        if (tlvs[i].field_id == DP_XDR_HTTP_FIELD_HTTP_FILE_IDS) {
            found = true;
            assert_int_equal(tlvs[i].length, 36);
            assert_memory_equal(tlvs[i].value,
                                "\x10\x00"
                                "0123456789abcdef"
                                "\x10\x00"
                                "0000000000000001",
                                36);
        }
    }
    assert_true(found);
}

static void test_review_regressions(void **state)
{
    (void)state;
    setup_parser(4U, 0U);
    feed(PKT_DIR_C2S, "GET /a\xff HTTP/1.1\r\n\r\n");
    const int r = find_buf(HTTP_BUF_URI_RAW, PKT_DIR_C2S);
    assert_true(r >= 0);
    assert_int_equal(cap.buf[r].len, 3);
    assert_memory_equal(cap.buf[r].data, "/a\xff", 3); /* 原始字节，不替换为 '?' */
    feed(PKT_DIR_S2C, "HTTP/1.1 200 OK\r\nContent-Disposition: attachment; "
                      "filename*=ISO-8859-1''caf%E9.txt\r\nContent-Length: 6\r\n\r\nabcd");
    feed(PKT_DIR_S2C, "ef"); /* 首片恰好用完 4 字节预算 */
    assert_int_equal(cap.body_bytes[PKT_DIR_S2C], 4);
    assert_int_equal(cap.body_trunc, 1);
    feed(PKT_DIR_C2S, "GET /b HTTP/1.1\r\n\r\n");
    feed(PKT_DIR_S2C, "HTTP/1.1 200 OK\r\nContent-Disposition: attachment; "
                      "filename*=koi8-r''%C1; filename=fb.txt\r\nContent-Length: 1\r\n\r\nx");
    feed(PKT_DIR_C2S, "GET /br HTTP/1.1\r\n\r\n");
    feed(PKT_DIR_S2C, "HTTP/1.1 200 OK\r\nContent-Encoding: br\r\nContent-Length: 2\r\n\r\nzz");
    char head[128];
    snprintf(head, sizeof(head),
             "HTTP/1.1 200 OK\r\nContent-Encoding: deflate\r\nContent-Length: 12\r\n\r\n");
    feed(PKT_DIR_C2S, "GET /z HTTP/1.1\r\n\r\n");
    feed(PKT_DIR_S2C, head);
    (void)http_session_parse(&session, z, 12U, PKT_DIR_S2C, 1U); /* 压缩流被 HTTP 帧截断 */
    http_session_end(&session);
    assert_int_equal(cap.begin_count, 3); /* br 消息体不建文件 */
    assert_int_equal(cap.nfile, 3);
    assert_string_equal(cap.file[0].filename, "caf\xc3\xa9.txt");
    assert_int_equal(cap.file[0].flags, 0);
    assert_string_equal(cap.file[1].filename, "fb.txt");
    assert_true((cap.file[2].flags & HTTP_FILE_F_TRUNCATED) != 0U);
    assert_true((cap.file[2].flags & HTTP_FILE_F_DECODED) != 0U);
    assert_int_equal(cap.txns, 4);
    assert_int_equal(cap.file_count[2], 0);
    http_worker_fini(&worker);
}

static void test_long_uri_pipeline(void **state)
{
    (void)state;
    setup_parser(0U, 0U);
    static char req[2200];
    memset(req, 0, sizeof(req));
    memcpy(req, "GET /", 5U);
    memset(req + 5, 'a', 1900U);
    strcat(req, " HTTP/1.1\r\n\r\n");
    for (int i = 0; i < 4; i++) {
        feed(PKT_DIR_C2S, req); /* 4 × 1.9 KiB：路径与原始 URI 共用字段区，不提前淘汰 */
    }
    assert_int_equal(worker.stats.txn_evicted, 0);
    for (int i = 0; i < 4; i++) {
        feed(PKT_DIR_S2C, "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
    }
    http_session_end(&session);
    assert_int_equal(cap.txns, 4);
    assert_int_equal(strlen(cap.uri_path[3]), 511U); /* 捕获区上限 */
    http_worker_fini(&worker);
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_uri_cases),
        cmocka_unit_test(test_uri_limits),
        cmocka_unit_test(test_parser_uri_path),
        cmocka_unit_test(test_detect_buffers),
        cmocka_unit_test(test_detect_limits),
        cmocka_unit_test(test_file_hook),
        cmocka_unit_test(test_file_gzip_and_resync),
        cmocka_unit_test(test_file_ids_encode),
        cmocka_unit_test(test_review_regressions),
        cmocka_unit_test(test_long_uri_pipeline),
    };
    return cmocka_run_group_tests(tests, NULL, NULL);
}
