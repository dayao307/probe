/* SMB2/3 cmocka 单测。author : devin_ai */

#include "smb_test.h"

#include <setjmp.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>

#include <cmocka.h>

#include "smb_int.h"

struct fixture {
    struct smb_worker *w;
    struct smb_session *s;
    struct dp_flow flow;
    struct smb_record last[8];
    unsigned events, buffers;
    unsigned begins, ends, results;
    struct smb_file_chunk end, result;
    uint8_t restored[SMB_MSG_MAX + 512U], staged[SMB_MSG_MAX + 512U];
    uint64_t staged_base, staged_mid;
};

static struct fixture fx;

static bool save(void *arg, const struct smb_record *r)
{
    struct fixture *f = arg;
    uint8_t event[8192];
    assert_true(smb_record_event(r, r->tsc, 0U, event, sizeof(event)) > 0U);
    f->last[f->events++ % 8U] = *r;
    return true;
}

static void inspect(void *arg, struct dp_flow *flow, uint8_t dir, const struct detect_buf *b)
{
    struct fixture *f = arg;
    (void)flow;
    if (b->buffer_id != SMB_BUF_DATA) {
        assert_int_equal(dir, 0U);
    }
    assert_true(detect_buf_valid(b));
    ++f->buffers;
}

static void restore(void *arg, const struct smb_file_chunk *c)
{
    struct fixture *f = arg;
    switch (c->phase) {
    case SMB_FILE_BEGIN:
        assert_true(c->has_key);
        ++f->begins;
        break;
    case SMB_FILE_DATA:
        assert_non_null(c->data);
        assert_true(c->offset <= sizeof(f->restored) && c->len <= sizeof(f->restored) - c->offset);
        if (c->write) {
            if (f->staged_mid != c->message_id) {
                f->staged_mid = c->message_id;
                f->staged_base = c->offset;
            }
            memcpy(f->staged + c->offset, c->data, c->len);
        } else {
            assert_true(c->has_key);
            memcpy(f->restored + c->offset, c->data, c->len);
        }
        break;
    case SMB_FILE_WRITE_RESULT:
        assert_int_equal(c->message_id, f->staged_mid);
        if (c->state == SMB_COMPLETE) {
            assert_true(c->has_key);
            assert_int_equal(c->offset, f->staged_base);
            memcpy(f->restored + c->offset, f->staged + c->offset, c->len);
        }
        f->result = *c;
        ++f->results;
        break;
    case SMB_FILE_END:
        f->end = *c;
        ++f->ends;
        break;
    }
}

static int setup(void **state)
{
    (void)state;
    memset(&fx, 0, sizeof(fx));
    struct smb_config cfg;
    smb_config_default(&cfg, 1000U);
    cfg.sessions = 2U;
    cfg.user_limit = 4U;
    cfg.file_name_limit = 8U;
    cfg.emit = save;
    cfg.inspect = inspect;
    cfg.file = restore;
    cfg.arg = &fx;
    fx.w = smb_worker_create(&cfg);
    assert_non_null(fx.w);
    struct pkt_meta m;
    dp_flow_init(&fx.flow, 0U, 1U);
    smb_test_key(&m, 0U, 40000U, 445U);
    m.flow = &fx.flow;
    fx.s = smb_attach_packet(fx.w, &m);
    assert_non_null(fx.s);
    return 0;
}

static int teardown(void **state)
{
    (void)state;
    if (fx.s != NULL) {
        smb_session_free(fx.s, SMB_COMPLETE, 100U);
    }
    smb_worker_destroy(fx.w);
    return 0;
}

static size_t put16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8U);
    return 2U;
}

static size_t put32(uint8_t *p, uint32_t v)
{
    put16(p, (uint16_t)v);
    put16(p + 2U, (uint16_t)(v >> 16U));
    return 4U;
}

/* 构造 NetBIOS + SMB2 头，body 由调用方填入 p + 68。 */
static size_t msg(uint8_t *p, uint16_t cmd, bool rsp, uint32_t status, uint64_t mid, uint32_t body)
{
    const uint32_t n = 64U + body;
    memset(p, 0, 68U);
    p[1] = (uint8_t)(n >> 16U);
    p[2] = (uint8_t)(n >> 8U);
    p[3] = (uint8_t)n;
    memcpy(p + 4U, "\xfeSMB", 4U);
    put16(p + 8U, 64U);
    put32(p + 12U, status);
    put16(p + 16U, cmd);
    put32(p + 20U, rsp ? 1U : 0U);
    put32(p + 28U, (uint32_t)mid);
    put32(p + 44U, 7U);
    return 4U + n;
}

static size_t utf16(uint8_t *p, const char *s)
{
    size_t n = 0U;
    for (; *s != '\0'; ++s) {
        p[n++] = (uint8_t)*s;
        p[n++] = 0U;
    }
    return n;
}

static size_t auth_req(uint8_t *p, uint64_t mid, const char *user)
{
    uint8_t token[256] = {'N', 'T', 'L', 'M', 'S', 'S', 'P', 0};
    put32(token + 8U, 3U);
    size_t off = 72U;
    const char *v[] = {"DOM", user, "HOST"};
    for (unsigned i = 0U; i < 3U; ++i) {
        const size_t n = utf16(token + off, v[i]);
        put16(token + 28U + 8U * i, (uint16_t)n);
        put32(token + 32U + 8U * i, (uint32_t)off);
        off += n;
    }
    put32(token + 60U, 1U);
    const size_t len = msg(p, 1U, false, 0U, mid, 24U + off);
    put16(p + 68U, 25U);
    put16(p + 80U, 88U);
    put16(p + 82U, (uint16_t)off);
    memcpy(p + 92U, token, off);
    return len;
}

static size_t tree_req(uint8_t *p, uint64_t mid, const char *path)
{
    uint8_t text[128];
    const size_t n = utf16(text, path);
    const size_t len = msg(p, 3U, false, 0U, mid, 8U + n);
    put16(p + 68U, 9U);
    put16(p + 72U, 72U);
    put16(p + 74U, (uint16_t)n);
    memcpy(p + 76U, text, n);
    return len;
}

static size_t simple_rsp(uint8_t *p, uint16_t cmd, uint32_t status, uint64_t mid)
{
    const size_t len = msg(p, cmd, true, status, mid, 16U);
    put16(p + 68U, cmd == 1U ? 9U : 16U);
    return len;
}

static void negotiate(uint16_t dialect)
{
    uint8_t p[256];
    const size_t len = msg(p, 0U, true, 0U, 0U, 65U);
    put16(p + 72U, dialect);
    assert_int_equal(smb_process(fx.s, p, (uint32_t)len, 1U, 1U), PROTO_PARSE_OK);
}

static void test_login_split(void **state)
{
    (void)state;
    uint8_t p[512];
    negotiate(0x0311U);
    const size_t len = auth_req(p, 2U, "alice");
    for (size_t i = 0U; i < len; ++i) {
        assert_int_equal(smb_process(fx.s, p + i, 1U, 0U, 10U), PROTO_PARSE_OK);
    }
    const size_t rlen = simple_rsp(p, 1U, 0U, 2U);
    assert_int_equal(smb_process(fx.s, p, (uint32_t)rlen, 1U, 15U), PROTO_PARSE_OK);
    assert_int_equal(fx.events, 1U);
    const struct smb_record *r = &fx.last[0];
    assert_int_equal(r->event, SMB_LOGIN);
    assert_int_equal(r->dialect, 0x0311U);
    assert_int_equal(r->resp_ms, 5U);
    assert_int_equal(r->user.len, 4U);
    assert_true(r->user.truncated);
    assert_memory_equal(r->user_b, "alic", 4U);
    assert_memory_equal(r->domain_b, "DOM", 3U);
    assert_memory_equal(r->host_b, "HOST", 4U);
    assert_int_equal(fx.buffers, 3U);
    /* Tree Connect 继承同一 SessionId 的身份。 */
    const size_t tlen = tree_req(p, 3U, "\\\\s\\share");
    (void)smb_process(fx.s, p, (uint32_t)tlen, 0U, 16U);
    const size_t trsp = simple_rsp(p, 3U, 0xC0000022U, 3U);
    (void)smb_process(fx.s, p, (uint32_t)trsp, 1U, 17U);
    assert_int_equal(fx.events, 2U);
    assert_int_equal(fx.last[1].event, SMB_TREE_CONNECT);
    assert_int_equal(fx.last[1].status, 0xC0000022U);
    assert_memory_equal(fx.last[1].share_b, "\\\\s\\share", 9U);
    assert_memory_equal(fx.last[1].user_b, "alic", 4U);
    assert_int_equal(fx.last[1].txn_seq, 2U);
}

static void test_multileg_and_pending(void **state)
{
    (void)state;
    uint8_t p[512];
    size_t len = auth_req(p, 1U, "x");
    (void)smb_process(fx.s, p, (uint32_t)len, 0U, 1U);
    len = simple_rsp(p, 1U, NT_STATUS_MORE_PROCESSING, 1U);
    (void)smb_process(fx.s, p, (uint32_t)len, 1U, 2U);
    len = msg(p, 1U, true, NT_STATUS_PENDING, 9U, 9U);
    put32(p + 20U, 3U);
    (void)smb_process(fx.s, p, (uint32_t)len, 1U, 2U);
    assert_int_equal(fx.events, 0U);
    len = auth_req(p, 2U, "bob");
    (void)smb_process(fx.s, p, (uint32_t)len, 0U, 3U);
    len = simple_rsp(p, 1U, 0xC000006DU, 2U);
    (void)smb_process(fx.s, p, (uint32_t)len, 1U, 4U);
    assert_int_equal(fx.events, 1U);
    assert_int_equal(fx.last[0].status, 0xC000006DU);
    assert_memory_equal(fx.last[0].user_b, "bob", 3U);
}

static void test_restart_login(void **state)
{
    (void)state;
    uint8_t p[512];
    size_t len = auth_req(p, 1U, "x");
    p[44] = 0U;
    (void)smb_process(fx.s, p, (uint32_t)len, 0U, 1U);
    len = simple_rsp(p, 1U, NT_STATUS_MORE_PROCESSING, 1U);
    (void)smb_process(fx.s, p, (uint32_t)len, 1U, 2U);
    len = auth_req(p, 2U, "y");
    p[44] = 0U;
    (void)smb_process(fx.s, p, (uint32_t)len, 0U, 3U);
    smb_session_free(fx.s, SMB_COMPLETE, 4U);
    fx.s = NULL;
    assert_int_equal(fx.events, 2U);
    assert_int_equal(fx.last[0].state, SMB_INCOMPLETE);
    assert_memory_equal(fx.last[0].user_b, "x", 1U);
    assert_memory_equal(fx.last[1].user_b, "y", 1U);
}

static void test_table_full_and_flush(void **state)
{
    (void)state;
    uint8_t p[512];
    for (unsigned i = 0U; i < SMB_TXN_MAX + 2U; ++i) {
        const size_t len = tree_req(p, 10U + i, "\\\\a\\b");
        (void)smb_process(fx.s, p, (uint32_t)len, 0U, i);
    }
    assert_int_equal(fx.events, 2U);
    assert_int_equal(fx.last[0].state, SMB_INCOMPLETE);
    assert_int_equal(smb_worker_stats(fx.w)->txn_full, 2U);
    smb_session_free(fx.s, SMB_TIMEOUT, 50U);
    fx.s = NULL;
    assert_int_equal(fx.events, 2U + SMB_TXN_MAX);
    assert_int_equal(fx.last[(fx.events - 1U) % 8U].state, SMB_TIMEOUT);
}

static void test_gap_resync(void **state)
{
    (void)state;
    uint8_t p[512], junk[40];
    const size_t len = tree_req(p, 1U, "\\\\a\\b");
    (void)smb_process(fx.s, p, 30U, 0U, 1U);
    smb_gap(fx.s, 2U);
    assert_int_equal(fx.events, 0U);
    memset(junk, 0x41, sizeof(junk));
    (void)smb_process(fx.s, junk, sizeof(junk), 0U, 3U);
    (void)smb_process(fx.s, p, (uint32_t)len, 0U, 4U);
    const size_t rlen = simple_rsp(p, 3U, 0U, 1U);
    smb_gap(fx.s, 5U);
    (void)smb_process(fx.s, p, (uint32_t)rlen, 1U, 6U);
    assert_int_equal(fx.events, 1U);
    assert_int_equal(fx.last[0].state, SMB_GAP);
    assert_int_equal(smb_worker_stats(fx.w)->gaps, 2U);
    assert_true(smb_worker_stats(fx.w)->resync >= 1U);
    /* 非法 NetBIOS 类型进入重同步。 */
    static const uint8_t bad[] = {0x42, 0, 0, 1, 0};
    (void)smb_process(fx.s, bad, sizeof(bad), 1U, 7U);
    assert_true(smb_worker_stats(fx.w)->bad_frame >= 1U);
}

static void test_encrypted_metadata(void **state)
{
    (void)state;
    uint8_t p[256] = {0, 0, 0, 132, 0xfd, 'S', 'M', 'B'};
    p[48] = 0x77U;
    (void)smb_process(fx.s, p, 136U, 0U, 1U);
    static const uint8_t smb1[] = {0, 0, 0, 4, 0xff, 'S', 'M', 'B',
                                   0, 0, 0, 4, 0xfc, 'S', 'M', 'B'};
    (void)smb_process(fx.s, smb1, sizeof(smb1), 0U, 1U);
    assert_int_equal(smb_worker_stats(fx.w)->encrypted_msgs, 1U);
    assert_int_equal(smb_worker_stats(fx.w)->smb1_msgs, 1U);
    assert_int_equal(smb_worker_stats(fx.w)->compressed_msgs, 1U);
    smb_session_free(fx.s, SMB_COMPLETE, 2U);
    fx.s = NULL;
    assert_int_equal(fx.events, 1U);
    assert_true(fx.last[0].encrypted);
    assert_int_equal(fx.last[0].smb_session_id, 0x77U);
    assert_int_equal(fx.last[0].state, SMB_INCOMPLETE);
}

static void test_oversize_and_chain(void **state)
{
    (void)state;
    static uint8_t p[SMB_MSG_MAX + 512U];
    const size_t len = msg(p, 8U, true, 0U, 1U, SMB_MSG_MAX + 200U);
    (void)smb_process(fx.s, p, (uint32_t)len, 1U, 1U);
    assert_int_equal(smb_worker_stats(fx.w)->msg_oversize, 1U);
    /* NextCommand 指向自身的链必须有界终止。 */
    const size_t clen = tree_req(p, 1U, "\\\\a\\b");
    put32(p + 24U, 8U);
    (void)smb_process(fx.s, p, (uint32_t)clen, 0U, 2U);
    assert_true(smb_worker_stats(fx.w)->bad_message >= 1U);
    assert_int_equal(smb_process(fx.s, NULL, 1U, 0U, 3U), PROTO_PARSE_REJECT);
    assert_int_equal(smb_process(fx.s, p, PROTO_PARSER_MAX_INPUT + 1U, 0U, 3U), PROTO_PARSE_LIMIT);
}

static void test_utf16_and_probe(void **state)
{
    (void)state;
    uint8_t out[8];
    static const uint8_t in[] = {0x22, 0x8d, 0x3d, 0xd8, 0x00, 0xde, 0x00, 0xdc, 'a', 0};
    struct smb_text t = smb_utf16(out, sizeof(out), in, sizeof(in));
    assert_int_equal(t.len, 7U);
    assert_true(t.truncated);
    assert_memory_equal(out, "\xe8\xb4\xa2\xf0\x9f\x98\x80", 7U);
    t = smb_utf16(out, sizeof(out), in + 6U, 4U);
    assert_int_equal(t.len, 4U);
    assert_memory_equal(out,
                        "\xef\xbf\xbd"
                        "a",
                        4U);
    static const uint8_t oem[] = {'A', 0xE9, 0xFF};
    t = smb_bytes(out, 4U, oem, sizeof(oem));
    assert_int_equal(t.len, 3U);
    assert_true(t.truncated);
    assert_memory_equal(out, "A\xc3\xa9", 3U);
    static const uint8_t good[] = {0, 0, 0, 64, 0xfe, 'S', 'M', 'B'};
    assert_true(smb_probe(good, sizeof(good), 0U));
    assert_false(smb_probe(good + 1U, sizeof(good) - 1U, 0U));
    assert_int_equal(smb_parser_registry[0].buffer_count, 6U);
    assert_true(proto_parser_valid(smb_parser_registry[0].parser));
    struct smb_record r = {.event = SMB_LOGIN, .state = 9};
    uint8_t buf[256];
    assert_int_equal(smb_record_event(&r, 0U, 0U, buf, sizeof(buf)), 0U);
}

static uint8_t *file_message(uint8_t *p, uint16_t cmd, bool rsp, uint32_t status, uint64_t mid,
                             uint32_t body, uint16_t structure)
{
    (void)msg(p, cmd, rsp, status, mid, body);
    put32(p + 40U, 5U);
    memset(p + 68U, 0, body);
    put16(p + 68U, structure);
    return p + 68U;
}

static void send_file(const uint8_t *p, unsigned dir, size_t split)
{
    const size_t n = 4U + ((uint32_t)p[1] << 16U | (uint32_t)p[2] << 8U | p[3]);
    for (size_t i = 0U; i < n; i += split) {
        assert_int_equal(smb_process(fx.s, p + i, RTE_MIN(split, n - i), dir, 10U), PROTO_PARSE_OK);
    }
}

static void open_file(uint8_t *p, uint64_t mid, uint8_t fid)
{
    uint8_t *b = file_message(p, SMB2_CREATE, false, 0U, mid, 74U, 57U);
    static const uint8_t name[] = {'m', 0,   'a', 0,   'i', 0,   'n', 0,   '.',
                                   0,   'b', 0,   'i', 0,   'n', 0,   'x', 0};
    put16(b + 44U, SMB2_HDR + 56U);
    put16(b + 46U, sizeof(name));
    memcpy(b + 56U, name, sizeof(name));
    send_file(p, 0U, 1U);
    b = file_message(p, SMB2_CREATE, true, 0U, mid, 88U, 89U);
    b[64] = fid;
    b[79] = 0xa5U;
    send_file(p, 1U, 3U);
}

static void append_related(uint8_t *p, uint32_t first, const uint8_t *cmd, uint32_t second)
{
    const uint32_t total = first + second;
    put32(p + 24U, first);
    memcpy(p + 4U + first, cmd + 4U, second);
    p[4U + first + 16U] |= SMB2_FLAG_RELATED;
    p[1] = (uint8_t)(total >> 16U);
    p[2] = (uint8_t)(total >> 8U);
    p[3] = (uint8_t)total;
}

static void test_tree_create_compound(void **state)
{
    (void)state;
    uint8_t p[512], cmd[256];
    uint8_t *b = file_message(p, SMB2_TREE_CONNECT, false, 0U, 1U, 16U, 9U);
    put32(p + 40U, 0U);
    put16(b + 4U, 72U);
    put16(b + 6U, 8U);
    memcpy(b + 8U, "\\\0s\0\\\0x\0", 8U);
    b = file_message(cmd, SMB2_CREATE, false, 0U, 2U, 58U, 57U);
    memset(cmd + 40U, 0xff, 12U);
    put16(b + 44U, SMB2_HDR + 56U);
    put16(b + 46U, 2U);
    b[56] = 'x';
    append_related(p, SMB2_HDR + 16U, cmd, SMB2_HDR + 58U);
    send_file(p, 0U, 29U);

    (void)file_message(p, SMB2_TREE_CONNECT, true, 0U, 1U, 16U, 16U);
    b = file_message(cmd, SMB2_CREATE, true, 0U, 2U, 88U, 89U);
    memset(cmd + 40U, 0xff, 12U);
    b[64] = 0x55U;
    append_related(p, SMB2_HDR + 16U, cmd, SMB2_HDR + 88U);
    send_file(p, 1U, 37U);
    assert_int_equal(fx.begins, 1U);

    b = file_message(p, SMB2_CLOSE, false, 0U, 3U, 24U, 24U);
    b[8] = 0x55U;
    send_file(p, 0U, sizeof(p));
    (void)file_message(p, SMB2_CLOSE, true, 0U, 3U, 60U, 60U);
    send_file(p, 1U, sizeof(p));
    assert_int_equal(fx.ends, 1U);
    assert_int_equal(fx.end.key.tree_id, 5U);
    assert_int_equal(fx.end.state, SMB_COMPLETE);
    assert_int_equal(fx.last[1].actions, SMB_ACT_CREATE | SMB_ACT_CLOSE);
    assert_memory_equal(fx.last[1].file_name_b, "x", 1U);
}

static void test_read_disjoint_fragments(void **state)
{
    (void)state;
    static uint8_t p[SMB_MSG_MAX + 512U];
    uint8_t tail[97];
    const uint32_t first = SMB_MSG_MAX - SMB2_HDR - 16U;
    const uint32_t n = first + sizeof(tail);
    const uint32_t offset = 11U;
    open_file(p, 1U, 0x55U);
    uint8_t *b = file_message(p, SMB2_READ, false, 0U, 2U, 48U, 49U);
    put32(b + 4U, n);
    put32(b + 8U, offset);
    b[16] = 0x55U;
    b[31] = 0xa5U;
    send_file(p, 0U, sizeof(p));
    b = file_message(p, SMB2_READ, true, 0U, 2U, 16U + n, 17U);
    b[2] = SMB2_HDR + 16U;
    put32(b + 4U, n);
    memset(b + 16U, 'a', first);
    memset(tail, 'b', sizeof(tail));
    assert_int_equal(smb_process(fx.s, p, 4U + SMB_MSG_MAX, 1U, 10U), PROTO_PARSE_OK);
    assert_int_equal(smb_process(fx.s, tail, sizeof(tail), 1U, 11U), PROTO_PARSE_OK);
    assert_int_equal(fx.restored[offset - 1U], 0U);
    assert_memory_equal(fx.restored + offset, b + 16U, first);
    assert_memory_equal(fx.restored + offset + first, tail, sizeof(tail));
    assert_int_equal(fx.restored[offset + n], 0U);
}

static void test_read_buffer_overflow(void **state)
{
    (void)state;
    uint8_t p[256];
    open_file(p, 1U, 0x55U);
    uint8_t *b = file_message(p, SMB2_READ, false, 0U, 2U, 48U, 49U);
    put32(b + 4U, 4U);
    b[16] = 0x55U;
    b[31] = 0xa5U;
    send_file(p, 0U, sizeof(p));
    b = file_message(p, SMB2_READ, true, NT_STATUS_BUFFER_OVERFLOW, 2U, 20U, 17U);
    b[2] = SMB2_HDR + 16U;
    put32(b + 4U, 4U);
    put32(b + 8U, 8U);
    memcpy(b + 16U, "PIPE", 4U);
    const unsigned buffers = fx.buffers;
    send_file(p, 1U, sizeof(p));
    assert_int_equal(fx.buffers, buffers + 1U);
    assert_memory_equal(fx.restored, "PIPE", 4U);

    smb_session_free(fx.s, SMB_INCOMPLETE, 20U);
    fx.s = NULL;
    assert_int_equal(fx.events, 1U);
    assert_int_equal(fx.last[0].actions, SMB_ACT_CREATE | SMB_ACT_READ);
    assert_int_equal(fx.last[0].read_bytes, 4U);
}

static void test_file_io(void **state)
{
    (void)state;
    static uint8_t p[SMB_MSG_MAX + 512U];
    const uint32_t big = SMB_MSG_MAX + 32U;
    open_file(p, 1U, 0x55U);
    open_file(p, 2U, 0x66U);
    assert_int_equal(fx.begins, 2U);

    uint8_t *b = file_message(p, SMB2_WRITE, false, 0U, 3U, 48U + big, 49U);
    put16(b + 2U, SMB2_HDR + 48U);
    put32(b + 4U, big);
    put32(b + 8U, 4U);
    b[16] = 0x55U;
    b[31] = 0xa5U;
    memset(b + 48U, 'W', big);
    send_file(p, 0U, 853U);
    assert_int_equal(fx.restored[4], 0U);
    b = file_message(p, SMB2_WRITE, true, 0U, 3U, 16U, 17U);
    put32(b + 4U, big - 1U);
    send_file(p, 1U, 2U);
    assert_int_equal(fx.result.key.file_id[0], 0x55U);
    assert_int_equal(fx.result.len, big - 1U);
    assert_int_equal(fx.restored[big + 2U], 'W');
    assert_int_equal(fx.restored[big + 3U], 0U);

    b = file_message(p, SMB2_READ, false, 0U, 4U, 48U, 49U);
    put32(b + 4U, 4U);
    b[16] = 0x55U;
    b[31] = 0xa5U;
    send_file(p, 0U, 2U);
    b = file_message(p, SMB2_READ, true, 0U, 4U, 20U, 17U);
    b[2] = SMB2_HDR + 16U;
    put32(b + 4U, 4U);
    memcpy(b + 16U, "READ", 4U);
    send_file(p, 1U, 1U);
    assert_memory_equal(fx.restored, "READWWWW", 8U);

    b = file_message(p, SMB2_CLOSE, false, 0U, 5U, 24U, 24U);
    b[8] = 0x55U;
    b[23] = 0xa5U;
    send_file(p, 0U, 11U);
    (void)file_message(p, SMB2_CLOSE, true, 0U, 5U, 60U, 60U);
    send_file(p, 1U, 9U);
    assert_int_equal(fx.events, 1U);
    assert_int_equal(fx.last[0].actions,
                     SMB_ACT_CREATE | SMB_ACT_READ | SMB_ACT_WRITE | SMB_ACT_CLOSE);
    assert_int_equal(fx.last[0].read_bytes, 4U);
    assert_int_equal(fx.last[0].write_bytes, big - 1U);
    assert_true(fx.last[0].file_name.truncated);
    assert_memory_equal(fx.last[0].file_name_b, "main.bin", 8U);
    assert_int_equal(fx.end.key.file_id[0], 0x55U);
    assert_int_equal(fx.end.state, SMB_COMPLETE);

    b = file_message(p, SMB2_WRITE, false, 0U, 6U, 49U, 49U);
    put16(b + 2U, SMB2_HDR + 48U);
    put32(b + 4U, 1U);
    b[16] = 0x66U;
    b[31] = 0xa5U;
    b[48] = 'X';
    send_file(p, 0U, 17U);
    smb_gap(fx.s, 20U);
    assert_int_equal(fx.results, 2U);
    assert_int_equal(fx.result.state, SMB_GAP);
    assert_int_equal(fx.result.len, 0U);
    assert_memory_equal(fx.restored, "READ", 4U);
    assert_int_equal(fx.ends, 2U);
    assert_int_equal(fx.end.key.file_id[0], 0x66U);
    assert_int_equal(fx.end.state, SMB_GAP);
}

int main(void)
{
    if (smb_test_eal() < 0) {
        return 1;
    }
    const struct CMUnitTest tests[] = {
        cmocka_unit_test_setup_teardown(test_login_split, setup, teardown),
        cmocka_unit_test_setup_teardown(test_multileg_and_pending, setup, teardown),
        cmocka_unit_test_setup_teardown(test_restart_login, setup, teardown),
        cmocka_unit_test_setup_teardown(test_table_full_and_flush, setup, teardown),
        cmocka_unit_test_setup_teardown(test_gap_resync, setup, teardown),
        cmocka_unit_test_setup_teardown(test_encrypted_metadata, setup, teardown),
        cmocka_unit_test_setup_teardown(test_oversize_and_chain, setup, teardown),
        cmocka_unit_test_setup_teardown(test_utf16_and_probe, setup, teardown),
        cmocka_unit_test_setup_teardown(test_file_io, setup, teardown),
        cmocka_unit_test_setup_teardown(test_tree_create_compound, setup, teardown),
        cmocka_unit_test_setup_teardown(test_read_disjoint_fragments, setup, teardown),
        cmocka_unit_test_setup_teardown(test_read_buffer_overflow, setup, teardown),
    };
    const int rc = cmocka_run_group_tests(tests, NULL, NULL);
    (void)rte_eal_cleanup();
    return rc;
}
