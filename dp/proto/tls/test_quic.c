/* author : devin_ai */
#include <setjmp.h>
#include <stdarg.h>
#include <stddef.h>

#include <cmocka.h>

#include "quic_internal.h"
#include "quic_rfc9001.h"

static const uint8_t cid[] = {0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08};
static const struct quic_parser_entry *entry = &quic_parser_registry[0];
static struct quic_session session;
static struct quic_worker *worker;

static int setup(void **state)
{
    (void)state;
    worker = quic_worker_create();
    return worker ? 0 : -1;
}

static int teardown(void **state)
{
    (void)state;
    quic_worker_destroy(worker);
    return 0;
}

static enum proto_parse_status feed(const uint8_t *data, size_t length, uint8_t direction)
{
    struct proto_parse_ctx ctx = {.session_state = &session};
    return proto_parser_run(entry->parser, &ctx, data, length, direction);
}

static void test_rfc_keys_and_server(void **state)
{
    (void)state;
    static const char *const expected[2][3] = {
        {"1f369613dd76d5467730efcbe3b1a22d", "fa044b2f42a3fd3b46fb255c",
         "9f50449e04a0e810283a1e9933adedd2"},
        {"cf3a5331653c364c88f0f379b6067e37", "0ac1493ca1905853b0bba03e",
         "c206b8d9b9f0f37644430b490eeaa314"},
    };
    struct quic_keys keys[2];
    quic_initial_keys((struct tls_bytes){cid, sizeof(cid)}, keys);
    for (size_t i = 0; i < 2; ++i) {
        char hex[33];
        tls_hexstr(hex, keys[i].key, sizeof(keys[i].key));
        assert_string_equal(hex, expected[i][0]);
        tls_hexstr(hex, keys[i].iv, sizeof(keys[i].iv));
        assert_string_equal(hex, expected[i][1]);
        tls_hexstr(hex, keys[i].hp, sizeof(keys[i].hp));
        assert_string_equal(hex, expected[i][2]);
    }
    uint64_t pn;
    struct tls_bytes plain;
    assert_true(quic_open(worker, &keys[PKT_DIR_S2C],
                          (struct tls_bytes){rfc9001_server, sizeof(rfc9001_server)}, 18, 0, &pn,
                          &plain));
    assert_int_equal(pn, 1);
    assert_int_equal(plain.n, 99);
    const uint8_t start[] = {2, 0, 0, 0, 0, 6, 0, 0x40, 0x5a, 2, 0, 0, 0x56, 3, 3};
    assert_memory_equal(plain.p, start, sizeof(start));
    assert_int_equal(quic_frames(&session, plain, false), PROTO_PARSE_NEED_MORE);
}

static bool collect(void *arg, const struct quic_record *record)
{
    uint32_t *count = arg;
    assert_ptr_equal(record, &session.record);
    ++*count;
    return true;
}

static void test_rfc_client_and_tampering(void **state)
{
    (void)state;
    uint32_t count = 0;
    struct tls_stats stats = {0};
    quic_session_init(&session, worker, NULL, &stats, collect, &count);
    assert_int_equal(entry->probe(rfc9001_client, sizeof(rfc9001_client)), PROTO_PARSE_OK);
    assert_int_equal(feed(rfc9001_server, sizeof(rfc9001_server), PKT_DIR_S2C),
                     PROTO_PARSE_NEED_MORE);
    for (size_t i = 1; i < sizeof(rfc9001_client); ++i) {
        assert_int_equal(feed(rfc9001_client, i, PKT_DIR_C2S), PROTO_PARSE_REJECT);
    }
    uint8_t changed[sizeof(rfc9001_client)];
    memcpy(changed, rfc9001_client, sizeof(changed));
    changed[sizeof(changed) - 1] ^= 1;
    assert_int_equal(feed(changed, sizeof(changed), PKT_DIR_C2S), PROTO_PARSE_REJECT);
    assert_false(session.have_keys);
    assert_int_equal(count, 0);
    assert_int_equal(feed(rfc9001_client, sizeof(rfc9001_client), PKT_DIR_C2S), PROTO_PARSE_OK);
    assert_int_equal(session.largest_pn[PKT_DIR_C2S], 2);
    assert_int_equal(session.record.txn_state, TLS_COMPLETE);
    assert_int_equal(session.record.version, 1);
    assert_int_equal(session.record.txn_seq, 1);
    assert_int_equal(session.record.sni.len, 11);
    assert_memory_equal(session.record.sni.data, "example.com", 11);
    assert_int_equal(session.record.alpn_count, 1);
    assert_int_equal(session.record.alpn[0].len, 4);
    assert_memory_equal(session.record.alpn[0].data, "alpn", 4);
    assert_int_equal(feed(rfc9001_client, sizeof(rfc9001_client), PKT_DIR_C2S), PROTO_PARSE_OK);
    quic_session_end(&session, false);
    assert_int_equal(count, 1);
    assert_int_equal(stats.malformed, sizeof(rfc9001_client));
}

static void test_gap_and_limits(void **state)
{
    (void)state;
    uint32_t count = 0;
    const struct tls_limits limits = {.sni = 7, .alpn_bytes = 2};
    quic_session_init(&session, worker, &limits, NULL, collect, &count);
    assert_int_equal(feed(rfc9001_client, sizeof(rfc9001_client), PKT_DIR_C2S), PROTO_PARSE_OK);
    assert_int_equal(session.record.sni.len, 7);
    assert_true(session.record.sni_cut);
    assert_int_equal(session.record.alpn[0].len, 2);
    assert_true(session.record.alpn_cut);
    struct detect_buf buf;
    assert_true(quic_detect_sni(&session.record, &buf));
    assert_true(buf.flags & DETECT_BUF_F_TRUNCATED);

    quic_session_init(&session, worker, NULL, NULL, collect, &count);
    const uint8_t fragment[] = {6, 2, 3, 'a', 'b', 'c'};
    const uint8_t overlap[] = {6, 3, 3, 'b', 'c', 'd'};
    const uint8_t conflicting[] = {6, 3, 1, 'x'};
    const uint8_t oversize[] = {6, 0x80, 0, 0x80, 4, 1, 0};
    struct proto_parse_ctx ctx = {.session_state = &session};
    assert_int_equal(quic_frames(&session, (struct tls_bytes){fragment, sizeof(fragment)}, true),
                     PROTO_PARSE_NEED_MORE);
    assert_int_equal(quic_frames(&session, (struct tls_bytes){overlap, sizeof(overlap)}, true),
                     PROTO_PARSE_NEED_MORE);
    assert_int_equal(
        quic_frames(&session, (struct tls_bytes){conflicting, sizeof(conflicting)}, true),
        PROTO_PARSE_REJECT);
    assert_int_equal(quic_frames(&session, (struct tls_bytes){oversize, sizeof(oversize)}, true),
                     PROTO_PARSE_LIMIT);
    session.active = true;
    entry->parser->reset(&ctx);
    assert_int_equal(session.record.txn_state, TLS_GAP);
    quic_session_end(&session, true);
    assert_int_equal(count, 2);
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test_setup_teardown(test_rfc_keys_and_server, setup, teardown),
        cmocka_unit_test_setup_teardown(test_rfc_client_and_tampering, setup, teardown),
        cmocka_unit_test_setup_teardown(test_gap_and_limits, setup, teardown),
    };
    return cmocka_run_group_tests(tests, NULL, NULL);
}
