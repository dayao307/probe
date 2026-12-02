/* T37 cmocka：单字节切分、生命周期、截断及密文边界。author : devin_ai */

#include "remote_test.h"
#include <setjmp.h>
#include <stdarg.h>
#include <cmocka.h>

struct fixture {
    struct remote_worker *worker;
    struct dp_flow flow;
    struct remote_session *session;
    struct remote_record records[2];
    unsigned emitted, inspected;
    enum remote_proto type;
};

static struct fixture f;

static bool emit_record(void *opaque, const struct remote_record *r)
{
    struct fixture *fx = opaque;
    uint8_t event[4096];
    assert_true(fx->emitted < 2U);
    assert_int_equal(r->txn_seq, 1U);
    assert_int_equal(r->session_id, 9U);
    assert_true(remote_record_event(r, r->tsc, 0U, event, sizeof(event)) > 0U);
    fx->records[fx->emitted++] = *r;
    return true;
}

static void inspect(void *opaque, struct dp_flow *flow, uint8_t dir, const struct detect_buf *b)
{
    struct fixture *fx = opaque;
    assert_ptr_equal(flow, &fx->flow);
    assert_true(dir <= 1U);
    assert_true(detect_buf_valid(b));
    ++fx->inspected;
}

static void start(enum remote_proto type)
{
    memset(&f, 0, sizeof(f));
    f.type = type;
    struct remote_config cfg;
    remote_config_default(&cfg, 1000U);
    cfg.sessions = 1U;
    cfg.limits[REMOTE_USER] = 4U;
    cfg.emit = emit_record;
    cfg.inspect = inspect;
    cfg.arg = &f;
    f.worker = remote_worker_create(&cfg);
    assert_non_null(f.worker);
    dp_flow_init(&f.flow, 0U, 9U);
    const struct pkt_meta meta = {.key = {.l4_proto = 6U}};
    f.session = remote_registry[type].session_init(f.worker, type, &f.flow, &meta);
    assert_non_null(f.session);
}

static void finish(enum remote_state state)
{
    remote_registry[f.type].session_free(f.session, state, 105U);
    assert_null(f.flow.cl2.parser_state);
    remote_worker_destroy(f.worker);
}

static void bytes(uint8_t dir, const void *data, uint32_t len)
{
    const uint8_t *p = data;
    for (uint32_t i = 0U; i < len; ++i) {
        const enum proto_parse_status status = remote_feed(f.type, &f.flow, dir, p + i, 1U, 20U);
        assert_true(status == PROTO_PARSE_OK || status == PROTO_PARSE_NEED_MORE);
    }
}

#define LINE(dir, s) bytes(dir, s, sizeof(s) - 1U)

static void text_field(unsigned row, enum remote_field field, const char *expected, bool trunc)
{
    const struct remote_text *t = &f.records[row].fields[field];
    assert_int_equal(t->len, strlen(expected));
    assert_memory_equal(t->bytes, expected, t->len);
    assert_int_equal(t->truncated, trunc);
}

static void ssh_versions_gap(void **state)
{
    (void)state;
    start(REMOTE_SSH);
    assert_true(remote_registry[REMOTE_SSH].probe((const uint8_t *)"SSH-", 4U, 0U));
    LINE(1U, "authorized use only\r\nSSH-2.0-server\r\n");
    LINE(0U, "SSH-2.0-client\r\n");
    struct dp_flow other;
    dp_flow_init(&other, 0U, 8U);
    const struct pkt_meta meta = {.key = {.l4_proto = 6U}};
    assert_null(remote_session_init(f.worker, REMOTE_SSH, &other, &meta));
    assert_int_equal(remote_worker_stats(f.worker)->session_full, 1U);
    remote_registry[f.type].gap(f.session, 50U);
    assert_int_equal(remote_feed(f.type, &f.flow, 0U, (const uint8_t *)"X", 1U, 60U),
                     PROTO_PARSE_REJECT);
    assert_int_equal(remote_worker_stats(f.worker)->gaps, 1U);
    finish(REMOTE_TIMEOUT);
    assert_int_equal(f.emitted, 1U);
    assert_int_equal(f.inspected, 2U);
    assert_int_equal(f.records[0].state, REMOTE_GAP);
    text_field(0U, REMOTE_CLIENT_VER, "SSH-2.0-client", false);
    text_field(0U, REMOTE_SERVER_VER, "SSH-2.0-server", false);
}

static void telnet_auth(void **state)
{
    (void)state;
    start(REMOTE_TELNET);
    LINE(0U, "ignore\r\n");
    LINE(1U, "\xff\xfb\x01Username: ");
    LINE(0U, "alx\x08ice\r\n");
    LINE(1U, "Password: ");
    LINE(0U, "not-a-real-password\r\n");
    LINE(1U, "Login incorrect\r\nlogin: ");
    assert_int_equal(f.emitted, 1U);
    LINE(0U, "bob\r\n");
    LINE(1U, "Password: ");
    LINE(0U, "not-a-real-password\r\n");
    LINE(1U, "Last login: yesterday\r\n");
    finish(REMOTE_INCOMPLETE);
    assert_int_equal(f.emitted, 2U);
    assert_int_equal(f.inspected, 2U);
    assert_int_equal(f.records[0].auth, REMOTE_FAILED);
    assert_false(f.records[0].is_final);
    assert_int_equal(f.records[1].auth, REMOTE_SUCCESS);
    assert_true(f.records[1].is_final);
    assert_int_equal(f.records[1].duration_ms, 105U);
    assert_int_equal(f.records[1].state, REMOTE_COMPLETE);
    assert_int_equal(f.records[1].attempts, 2U);
    assert_int_equal(f.records[1].resp_time_ms, 20U);
    text_field(0U, REMOTE_USER, "alic", true);
    text_field(1U, REMOTE_USER, "bob", false);
}

static void telnet_retry_incomplete(void **state)
{
    (void)state;
    start(REMOTE_TELNET);
    LINE(1U, "Username: ");
    LINE(0U, "alice\r\n");
    LINE(1U, "Login incorrect\r\nlogin: ");
    LINE(0U, "bob\r\n");
    finish(REMOTE_INCOMPLETE);
    assert_int_equal(f.emitted, 2U);
    assert_int_equal(f.records[0].auth, REMOTE_FAILED);
    assert_int_equal(f.records[0].attempts, 1U);
    text_field(0U, REMOTE_USER, "alic", true);
    assert_int_equal(f.records[1].state, REMOTE_INCOMPLETE);
    assert_int_equal(f.records[1].auth, REMOTE_UNKNOWN);
    assert_int_equal(f.records[1].attempts, 2U);
    text_field(1U, REMOTE_USER, "bob", false);
}

static void telnet_erase(void **state)
{
    (void)state;
    uint8_t long_user[REMOTE_TEXT_MAX + 1U];
    memset(long_user, 'x', sizeof(long_user));

    start(REMOTE_TELNET);
    LINE(1U, "login: ");
    bytes(0U, long_user, sizeof(long_user));
    LINE(0U, "\xff\xf8"
             "ax\xff\xf7"
             "bx\x7f"
             "cx\x08"
             "d\r\n");
    finish(REMOTE_INCOMPLETE);
    assert_int_equal(f.emitted, 1U);
    text_field(0U, REMOTE_USER, "abcd", false);

    start(REMOTE_TELNET);
    LINE(1U, "login: ");
    bytes(0U, long_user, sizeof(long_user));
    for (size_t i = 0U; i < sizeof(long_user) - 3U; ++i) {
        LINE(0U, "\xff\xf7");
    }
    LINE(0U, "y\r\n");
    finish(REMOTE_INCOMPLETE);
    assert_int_equal(f.emitted, 1U);
    text_field(0U, REMOTE_USER, "xxxy", false);
}

static void telnet_erase_filtered(void **state)
{
    (void)state;
    start(REMOTE_TELNET);
    LINE(1U, "login: ");
    LINE(0U, "a\t\xff\xf7"
             "b\xff\xff\xff\xf7"
             "x\t\xff\xf7\xff\xf7"
             "cd\r\n");
    finish(REMOTE_INCOMPLETE);
    assert_int_equal(f.emitted, 1U);
    text_field(0U, REMOTE_USER, "abcd", false);
}

static void rdp_negotiation(void **state)
{
    (void)state;
    start(REMOTE_RDP);
    LINE(0U, "\x03\x00\x00\x2b\x26\xe0\x00\x00\x00\x00\x00"
             "Cookie: mstshash=alice\r\n"
             "\x01\x00\x08\x00\x03\x00\x00\x00");
    LINE(1U, "\x03\x00\x00\x13\x0e\xd0\x00\x00\x00\x00\x00"
             "\x02\x00\x08\x00\x02\x00\x00\x00"
             "\x16\x03\x03");
    finish(REMOTE_INCOMPLETE);
    assert_int_equal(f.emitted, 1U);
    text_field(0U, REMOTE_USER, "alic", true);
    text_field(0U, REMOTE_SECURITY, "CredSSP", false);
    assert_int_equal(f.records[0].auth, REMOTE_UNKNOWN);
    assert_int_equal(f.records[0].state, REMOTE_COMPLETE);
}

static void vnc_auth(void **state)
{
    (void)state;
    start(REMOTE_VNC);
    LINE(1U, "RFB 003.008\n");
    LINE(0U, "RFB 003.007\n");
    LINE(1U, "\x02\x01\x02");
    LINE(0U, "\x02");
    LINE(1U, "0123456789abcdef");
    LINE(0U, "0123456789abcdef");
    LINE(1U, "\x00\x00\x00\x01");
    finish(REMOTE_TIMEOUT);
    assert_int_equal(f.emitted, 2U);
    text_field(0U, REMOTE_CLIENT_VER, "RFB 003.007", false);
    text_field(0U, REMOTE_SECURITY, "VNCAuth", false);
    assert_int_equal(f.records[1].auth, REMOTE_FAILED);
    assert_int_equal(f.records[1].attempts, 1U);
}

static void reject_and_timeout(void **state)
{
    (void)state;
    start(REMOTE_RDP);
    const uint8_t oversized[] = {3U, 0U, 0xffU, 0xffU};
    assert_int_equal(remote_feed(f.type, &f.flow, 0U, oversized, sizeof(oversized), 1U),
                     PROTO_PARSE_LIMIT);
    assert_int_equal(remote_worker_stats(f.worker)->input_limit, 1U);
    finish(REMOTE_TIMEOUT);
    assert_int_equal(f.emitted, 0U);

    start(REMOTE_VNC);
    LINE(1U, "RFB 003.008\n");
    finish(REMOTE_TIMEOUT);
    assert_int_equal(f.records[0].state, REMOTE_TIMEOUT);
}

int main(void)
{
    if (remote_test_eal() < 0) {
        return 1;
    }
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(ssh_versions_gap),   cmocka_unit_test(telnet_auth),
        cmocka_unit_test(rdp_negotiation),    cmocka_unit_test(vnc_auth),
        cmocka_unit_test(reject_and_timeout), cmocka_unit_test(telnet_retry_incomplete),
        cmocka_unit_test(telnet_erase),       cmocka_unit_test(telnet_erase_filtered),
    };
    const int rc = cmocka_run_group_tests(tests, NULL, NULL);
    (void)rte_eal_cleanup();
    return rc;
}
