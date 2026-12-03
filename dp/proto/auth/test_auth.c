#include "auth_test.h"

#include <setjmp.h>
#include <stdarg.h>
#include <cmocka.h>

#include "../common/ber.h"

struct fixture {
    struct auth_worker *worker;
    struct auth_session *session;
    struct dp_flow flow;
    struct pkt_meta meta;
    enum auth_proto proto;
    enum auth_state states[8];
    unsigned records, inspections;
};

static bool emit(void *opaque, const struct auth_record *r)
{
    struct fixture *f = opaque;
    assert_true(f->records < RTE_DIM(f->states));
    assert_int_equal(r->txn_seq, f->records + 1U);
    assert_int_equal(r->proto, f->proto);
    assert_int_equal(r->result, r->state == AUTH_COMPLETE ? AUTH_SUCCESS : AUTH_UNKNOWN);
    assert_int_equal(r->fields[AUTH_USER].len, 3U);
    assert_memory_equal(r->fields[AUTH_USER].bytes, "sam", 3U);
    assert_true(r->fields[AUTH_USER].truncated);
    uint8_t buf[2048];
    assert_int_equal(auth_record_event(r, 0U, 0U, buf, 1U), 0U);
    assert_true(auth_record_event(r, 0U, 0U, buf, sizeof(buf)) > 0U);
    f->states[f->records++] = r->state;
    return true;
}

static void inspect(void *opaque, struct dp_flow *f, uint8_t dir, const struct detect_buf *buf)
{
    struct fixture *fixture = opaque;
    assert_ptr_equal(f, &fixture->flow);
    assert_int_equal(dir, 0U);
    assert_true(detect_buf_valid(buf));
    if (buf->buffer_id == AUTH_BUFFER_USER) {
        assert_int_equal(buf->flags, DETECT_BUF_F_TRUNCATED);
        ++fixture->inspections;
    }
}

static void start_with_emit(struct fixture *f, enum auth_proto proto,
                            bool (*on_record)(void *, const struct auth_record *))
{
    struct auth_config config;
    auth_config_default(&config, 1000U);
    config.sessions = 1U;
    config.field_max[AUTH_USER] = 3U;
    config.emit = on_record;
    config.inspect = inspect;
    config.arg = f;
    f->proto = proto;
    assert_non_null(f->worker = auth_worker_create(&config));
    dp_flow_init(&f->flow, 0U, 1U);
    f->meta.key.l4_proto = proto == AUTH_RADIUS ? 17U : 6U;
    assert_non_null(f->session =
                        auth_registry[proto].session_init(f->worker, proto, &f->flow, &f->meta));
}

static void start(struct fixture *f, enum auth_proto proto) { start_with_emit(f, proto, emit); }

static void close_fixture(struct fixture *f)
{
    auth_registry[f->proto].session_free(f->session, AUTH_TIMEOUT, 1000U);
    assert_null(f->flow.cl2.parser_state);
    auth_worker_destroy(f->worker);
}

static void test_ber(void **state)
{
    (void)state;
    const uint8_t good[] = {0x30U, 0x81U, 0x03U, 0x02U, 1U, 42U};
    const uint8_t indefinite[] = {0x30U, 0x80U, 0U, 0U};
    const uint8_t high[] = {0x1fU, 0x03U, 0U, 0U, 0U};
    const uint8_t negative[] = {0xffU};
    const uint8_t lowest[] = {0x80U, 0U, 0U, 0U};
    uint32_t h, n;
    assert_int_equal(ber_header((struct ber_view){good, 1U}, &h, &n), BER_MORE);
    assert_int_equal(ber_header((struct ber_view){good, 2U}, &h, &n), BER_MORE);
    assert_int_equal(ber_header((struct ber_view){high, sizeof(high)}, &h, &n), BER_INVALID);
    assert_true(ber_validate((struct ber_view){good, sizeof(good)}));
    assert_false(ber_validate((struct ber_view){good, sizeof(good) - 1U}));
    assert_false(ber_validate((struct ber_view){indefinite, sizeof(indefinite)}));
    struct ber_view seq, value;
    assert_true(ber_unwrap((struct ber_view){good, sizeof(good)}, 0x30U, &seq));
    assert_true(ber_unwrap(seq, 2U, &value));
    assert_true(ber_uint(value, &n));
    assert_int_equal(n, 42U);
    assert_false(ber_uint((struct ber_view){negative, sizeof(negative)}, &n));
    int32_t signed_n;
    assert_true(ber_int32((struct ber_view){negative, sizeof(negative)}, &signed_n));
    assert_int_equal(signed_n, -1);
    assert_true(ber_int32((struct ber_view){lowest, sizeof(lowest)}, &signed_n));
    assert_int_equal(signed_n, INT32_MIN);
    uint8_t deep[BER_MAX_DEPTH * 2U + 2U];
    for (unsigned i = 0; i < BER_MAX_DEPTH; ++i) {
        deep[i * 2U] = 0x30U;
        deep[i * 2U + 1U] = sizeof(deep) - i * 2U - 2U;
    }
    deep[sizeof(deep) - 2U] = 4U;
    deep[sizeof(deep) - 1U] = 0U;
    assert_false(ber_validate((struct ber_view){deep, sizeof(deep)}));
    assert_true(ber_validate((struct ber_view){deep + 2U, sizeof(deep) - 2U}));
}

static const uint8_t bind[] = {0x30U, 0x10U, 2U, 1U,  1U,  0x60U, 0x0bU, 2U,    1U,
                               3U,    4U,    4U, 's', 'a', 'm',   'u',   0x80U, 0U};
static const uint8_t response[] = {0x30U, 12U, 2U, 1U, 1U, 0x61U, 7U, 10U, 1U, 0U, 4U, 0U, 4U, 0U};

static void test_ldap_byte_splits(void **state)
{
    (void)state;
    struct fixture f = {0};
    start(&f, AUTH_LDAP);
    assert_true(auth_registry[AUTH_LDAP].probe(bind, sizeof(bind), 0U));
    assert_false(auth_registry[AUTH_LDAP].probe(bind, sizeof(bind), 1U));
    for (unsigned i = 0U; i < sizeof(bind); ++i) {
        assert_int_equal(auth_feed(f.session, &f.meta, 0U, bind + i, 1U),
                         i + 1U == sizeof(bind) ? PROTO_PARSE_OK : PROTO_PARSE_NEED_MORE);
    }
    for (unsigned i = 0U; i < sizeof(response); ++i) {
        assert_int_equal(auth_feed(f.session, &f.meta, 1U, response + i, 1U),
                         i + 1U == sizeof(response) ? PROTO_PARSE_OK : PROTO_PARSE_NEED_MORE);
    }
    assert_int_equal(f.records, 1U);
    assert_int_equal(f.inspections, 1U);
    close_fixture(&f);
}

static void test_ldap_skip_large_frame(void **state)
{
    (void)state;
    struct fixture f = {0};
    start(&f, AUTH_LDAP);
    static const uint8_t extended[] = {
        0x30U, 0x82U, 0x40U, 0x12U, 2U,  1U,  2U,  0x77U, 0x82U, 0x40U, 0x0bU,
        0x80U, 5U,    '1',   '.',   '2', '.', '3', 0x81U, 0x82U, 0x40U, 0U,
    };
    assert_int_equal(auth_feed(f.session, &f.meta, 0U, extended, 3U), PROTO_PARSE_NEED_MORE);
    assert_int_equal(auth_feed(f.session, &f.meta, 0U, extended + 3U, sizeof(extended) - 3U),
                     PROTO_PARSE_NEED_MORE);
    uint8_t payload[8192U + sizeof(bind)] = {0};
    memcpy(payload, bind, sizeof(bind));
    assert_int_equal(auth_feed(f.session, &f.meta, 0U, payload, 8192U), PROTO_PARSE_NEED_MORE);
    memcpy(payload + 8192U, bind, sizeof(bind));
    assert_int_equal(auth_feed(f.session, &f.meta, 0U, payload, sizeof(payload)), PROTO_PARSE_OK);
    assert_int_equal(auth_feed(f.session, &f.meta, 1U, response, sizeof(response)), PROTO_PARSE_OK);
    assert_int_equal(f.records, 1U);
    assert_int_equal(auth_worker_stats(f.worker)->input_limit, 1U);
    close_fixture(&f);
}

static bool emit_mechanism_change(void *opaque, const struct auth_record *r)
{
    struct fixture *f = opaque;
    assert_int_equal(r->txn_seq, f->records + 1U);
    if (f->records == 0U) {
        assert_int_equal(r->state, AUTH_INCOMPLETE);
        assert_int_equal(r->result, AUTH_UNKNOWN);
        assert_int_equal(r->fields[AUTH_USER].len, 3U);
        assert_memory_equal(r->fields[AUTH_USER].bytes, "sam", 3U);
    } else {
        assert_int_equal(f->records, 1U);
        assert_int_equal(r->state, AUTH_COMPLETE);
        assert_int_equal(r->result, AUTH_SUCCESS);
        assert_int_equal(r->fields[AUTH_USER].len, 0U);
        assert_int_equal(r->resp_time_ms, 5U);
    }
    ++f->records;
    return true;
}

static void test_ldap_change_sasl_mechanism(void **state)
{
    (void)state;
    struct fixture f = {0};
    start_with_emit(&f, AUTH_LDAP, emit_mechanism_change);
    static const uint8_t gssapi[] = {
        0x30U, 24U, 2U,  1U,    1U, 0x60U, 19U, 2U,  1U,  3U,  4U,  4U,  's',
        'a',   'm', 'u', 0xa3U, 8U, 4U,    6U,  'G', 'S', 'S', 'A', 'P', 'I',
    };
    static const uint8_t plain[] = {
        0x30U, 19U,   2U, 1U, 2U, 0x60U, 14U, 2U,  1U,  3U,  4U,
        0U,    0xa3U, 7U, 4U, 5U, 'P',   'L', 'A', 'I', 'N',
    };
    uint8_t reply[sizeof(response)];
    memcpy(reply, response, sizeof(reply));
    reply[9] = 14U;
    assert_int_equal(auth_feed(f.session, &f.meta, 0U, gssapi, sizeof(gssapi)), PROTO_PARSE_OK);
    assert_int_equal(auth_feed(f.session, &f.meta, 1U, reply, sizeof(reply)), PROTO_PARSE_OK);
    f.meta.timestamp_tsc = 10U;
    assert_int_equal(auth_feed(f.session, &f.meta, 0U, plain, sizeof(plain)), PROTO_PARSE_OK);
    assert_int_equal(f.records, 1U);
    reply[4] = 2U;
    reply[9] = 0U;
    f.meta.timestamp_tsc = 15U;
    assert_int_equal(auth_feed(f.session, &f.meta, 1U, reply, sizeof(reply)), PROTO_PARSE_OK);
    assert_int_equal(f.records, 2U);
    close_fixture(&f);
}

static void test_overflow_gap_pool(void **state)
{
    (void)state;
    struct fixture f = {0};
    start(&f, AUTH_LDAP);
    struct dp_flow other;
    dp_flow_init(&other, 0U, 2U);
    const struct auth_entry *e = &auth_registry[AUTH_LDAP];
    assert_null(e->session_init(f.worker, AUTH_LDAP, &other, &f.meta));
    uint8_t req[sizeof(bind)];
    memcpy(req, bind, sizeof(req));
    for (unsigned i = 0; i < AUTH_TXN_MAX + 1U; ++i) {
        req[4] = (uint8_t)(i + 1U);
        assert_int_equal(auth_feed(f.session, &f.meta, 0U, req, sizeof(req)), PROTO_PARSE_OK);
    }
    assert_int_equal(f.records, 1U);
    assert_int_equal(f.states[0], AUTH_INCOMPLETE);
    e->gap(f.session, 1U);
    assert_int_equal(f.records, AUTH_TXN_MAX + 1U);
    for (unsigned i = 1U; i < f.records; ++i) {
        assert_int_equal(f.states[i], AUTH_GAP);
    }
    assert_int_equal(auth_feed(f.session, &f.meta, 0U, req, sizeof(req)), PROTO_PARSE_REJECT);
    const struct auth_stats *stats = auth_worker_stats(f.worker);
    assert_int_equal(stats->session_full, 1U);
    assert_int_equal(stats->txn_full, 1U);
    assert_int_equal(stats->gaps, 1U);
    close_fixture(&f);
}

static void test_radius_recover(void **state)
{
    (void)state;
    struct fixture f = {0};
    start(&f, AUTH_RADIUS);
    static const uint8_t bad[] = {1U, 1U, 0U, 22U, [20] = 1U, 1U};
    static const uint8_t req[] = {1U, 1U, 0U, 26U, [20] = 1U, 6U, 's', 'a', 'm', 'u'};
    assert_true(auth_registry[AUTH_RADIUS].probe(req, sizeof(req), 0U));
    assert_int_equal(auth_feed(f.session, &f.meta, 0U, bad, sizeof(bad)), PROTO_PARSE_REJECT);
    assert_int_equal(auth_feed(f.session, &f.meta, 0U, req, 2U), PROTO_PARSE_NEED_MORE);
    assert_int_equal(auth_feed(f.session, &f.meta, 0U, req + 2U, sizeof(req) - 2U), PROTO_PARSE_OK);
    assert_int_equal(auth_feed(f.session, &f.meta, 0U, req, sizeof(req)), PROTO_PARSE_OK);
    assert_int_equal(f.inspections, 1U);
    close_fixture(&f);
    assert_int_equal(f.records, 1U);
    assert_int_equal(f.states[0], AUTH_TIMEOUT);
}

int main(void)
{
    if (auth_test_eal() < 0) {
        return 1;
    }
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_ber),
        cmocka_unit_test(test_ldap_byte_splits),
        cmocka_unit_test(test_ldap_skip_large_frame),
        cmocka_unit_test(test_ldap_change_sasl_mechanism),
        cmocka_unit_test(test_overflow_gap_pool),
        cmocka_unit_test(test_radius_recover),
    };
    const int rc = cmocka_run_group_tests(tests, NULL, NULL);
    (void)rte_eal_cleanup();
    return rc;
}
