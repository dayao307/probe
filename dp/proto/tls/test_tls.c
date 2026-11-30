#include <setjmp.h>
#include <stdarg.h>
#include <stddef.h>
#include <string.h>

#include <cmocka.h>

#include "gen/xdr_fields.h"
#include "tls_event.h"
#include "tls_test_input.h"

struct expected {
    struct tls_record record;
    unsigned count;
    bool drop;
};

static bool collect(void *arg, const struct tls_record *record)
{
    struct expected *out = arg;
    out->record = *record;
    ++out->count;
    return !out->drop;
}

static enum proto_parse_status feed(struct tls_session *s, const uint8_t *data, uint32_t n,
                                    uint8_t dir)
{
    struct proto_parse_ctx ctx = {.session_state = s};
    return proto_parser_run(tls_parser_registry[0].parser, &ctx, data, n, dir);
}

static void test_split_and_buffers(void **state)
{
    (void)state;
    assert_int_equal(tls_parser_registry_count, 1);
    const struct tls_parser_entry *entry = &tls_parser_registry[0];
    for (size_t i = 0; i <= CLIENT_LENGTH; ++i) {
        struct tls_session session;
        struct expected out = {0};
        tls_session_init(&session, NULL, NULL, collect, &out);
        assert_int_equal(entry->probe(client_hello, i),
                         i < 6 ? PROTO_PARSE_NEED_MORE : PROTO_PARSE_OK);
        assert_int_equal(feed(&session, client_hello, i, 1),
                         i == 0 || i == CLIENT_LENGTH ? PROTO_PARSE_OK : PROTO_PARSE_NEED_MORE);
        assert_int_equal(feed(&session, client_hello + i, CLIENT_LENGTH - i, 1), PROTO_PARSE_OK);
        struct detect_buf buf;
        assert_true(tls_detect_buffer(&session.record, TLS_BUF_SNI, &buf));
        assert_memory_equal(buf.data, "probe.fixture", 13);
        assert_int_equal(buf.length, 13);
        assert_false(tls_detect_buffer(&session.record, TLS_BUF_SHA256, &buf));
        tls_session_end(&session, true);
        tls_session_end(&session, true);
        assert_int_equal(out.count, 1);
        assert_int_equal(out.record.txn_state, TLS_TIMEOUT);
        assert_int_equal(out.record.txn_seq, 1);
        assert_int_equal(out.record.alpn_count, 2);
        assert_int_equal(feed(&session, client_hello, CLIENT_LENGTH, 1), PROTO_PARSE_REJECT);
    }
}

static void test_gap_limits_and_eviction(void **state)
{
    (void)state;
    struct tls_session session;
    struct expected out = {.drop = true};
    struct tls_stats stats = {0};
    struct tls_limits limits = {.sni = 4, .alpn_entries = 1, .alpn_bytes = 1};
    const struct tls_parser_entry *entry = &tls_parser_registry[0];
    assert_null(entry->session_init(NULL, NULL, &stats, NULL, NULL));
    assert_int_equal(stats.pool_full, 1);
    tls_session_init(&session, &limits, &stats, collect, &out);
    assert_int_equal(feed(&session, client_hello, CLIENT_LENGTH, 0), PROTO_PARSE_OK);
    assert_int_equal(feed(&session, client_hello, CLIENT_LENGTH, 0), PROTO_PARSE_OK);
    assert_int_equal(out.count, 1);
    assert_int_equal(out.record.txn_state, TLS_INCOMPLETE);
    assert_int_equal(stats.evicted, 1);
    assert_true(out.record.alpn_cut);
    assert_int_equal(out.record.alpn_count, 1);
    assert_int_equal(out.record.alpn[0].len, 1);
    struct detect_buf buf;
    assert_true(tls_detect_buffer(&session.record, TLS_BUF_SNI, &buf));
    assert_int_equal(buf.length, 4);
    assert_int_equal(buf.flags, DETECT_BUF_F_TRUNCATED);
    struct proto_parse_ctx ctx = {.session_state = &session};
    entry->parser->reset(&ctx);
    entry->gap(&session);
    assert_int_equal(out.count, 2);
    assert_int_equal(out.record.txn_state, TLS_GAP);
    assert_int_equal(out.record.txn_seq, 2);
    assert_int_equal(stats.emitted, 2);
    assert_int_equal(stats.output_dropped, 2);
    tls_session_init(&session, NULL, &stats, collect, &out);
    const uint8_t oversized[] = {22, 3, 3, 0, 4, 1, 0, 0x80, 1};
    assert_int_equal(feed(&session, oversized, sizeof(oversized), 0), PROTO_PARSE_LIMIT);
    assert_int_equal(stats.limit, 1);
    assert_int_equal(out.count, 3);
}

static void test_warning_alert_keeps_handshake(void **state)
{
    (void)state;
    struct tls_session session;
    struct expected out = {0};
    const uint8_t warning[] = {21, 3, 3, 0, 2, 1, 112};
    const uint8_t ccs_finished[] = {20, 3, 3, 0, 1, 1, 22, 3, 3, 0, 1, 0};
    tls_session_init(&session, NULL, NULL, collect, &out);
    assert_int_equal(feed(&session, client_hello, CLIENT_LENGTH, 0), PROTO_PARSE_OK);
    assert_int_equal(feed(&session, warning, sizeof(warning) - 1, 1), PROTO_PARSE_NEED_MORE);
    assert_int_equal(feed(&session, warning + sizeof(warning) - 1, 1, 1), PROTO_PARSE_OK);
    assert_int_equal(out.count, 0);
    assert_int_equal(feed(&session, server_hello_12, sizeof(server_hello_12) - 1, 1),
                     PROTO_PARSE_OK);
    assert_int_equal(feed(&session, ccs_finished, sizeof(ccs_finished), 0), PROTO_PARSE_OK);
    assert_int_equal(feed(&session, ccs_finished, sizeof(ccs_finished), 1), PROTO_PARSE_OK);
    assert_int_equal(out.count, 1);
    assert_int_equal(out.record.txn_seq, 1);
    assert_int_equal(out.record.result, TLS_OK);
    assert_int_equal(out.record.sni.len, 13);
    assert_memory_equal(out.record.sni.data, "probe.fixture", 13);
    assert_true(out.record.ja3[0] && out.record.ja4[0] && out.record.ja3s[0]);
}

static void test_event_and_malformed(void **state)
{
    (void)state;
    struct tls_session session;
    struct expected out = {0};
    struct tls_stats stats = {0};
    tls_session_init(&session, NULL, &stats, collect, &out);
    const uint8_t broken[] = {22, 3, 3, 0, 4, 1, 0, 0, 0};
    assert_int_equal(feed(&session, broken, sizeof(broken), 0), PROTO_PARSE_REJECT);
    assert_int_equal(stats.malformed, 1);
    assert_int_equal(out.count, 1);
    uint8_t encoded[128];
    size_t written;
    assert_false(tls_event_encode(&out.record, 1, NULL, 0, encoded, 40, &written));
    assert_true(tls_event_encode(&out.record, 1, NULL, 0, encoded, sizeof(encoded), &written));
    struct dp_event_header hdr;
    assert_int_equal(dp_event_header_decode(encoded, written, &hdr), DP_EVENT_OK);
    assert_int_equal(hdr.type, DP_EVENT_XDR);
    assert_int_equal(hdr.session_id, 1);
    assert_false(tls_cert_verify_signature(&out.record.cert));
}

static void test_session_reuse(void **state)
{
    (void)state;
    struct tls_session session;
    struct expected out = {0};
    tls_session_init(&session, NULL, NULL, collect, &out);
    for (uint8_t dir = 0; dir < 2; ++dir) {
        memset(session.stream[dir].body, 0xa5, sizeof(session.stream[dir].body));
        assert_int_equal(feed(&session, client_hello, 6, dir), PROTO_PARSE_NEED_MORE);
    }
    tls_session_end(&session, false);
    tls_session_init(&session, NULL, NULL, collect, &out);
    for (uint8_t dir = 0; dir < 2; ++dir) {
        const uint8_t *body = session.stream[dir].body;
        for (size_t i = 0; i < sizeof(session.stream[dir].body); ++i) {
            assert_int_equal(body[i], 0xa5);
        }
        assert_int_equal(feed(&session, client_hello, CLIENT_LENGTH, dir), PROTO_PARSE_OK);
    }
    tls_session_end(&session, true);
    assert_int_equal(out.count, 2);
    assert_int_equal(out.record.txn_state, TLS_TIMEOUT);
    assert_int_equal(out.record.txn_seq, 2);
}

static void test_opaque_alpn_output(void **state)
{
    (void)state;
    uint8_t bytes[128];
    size_t written, count;
    struct dp_event_tlv tlvs[8];
    struct tls_record record = {.alpn = {{.len = 3, .data = {0xff, '%', 0}}}, .alpn_count = 1};
    assert_true(tls_event_encode(&record, 1, NULL, 0, bytes, sizeof(bytes), &written));
    assert_int_equal(dp_event_tlvs_decode(bytes + DP_EVENT_HEADER_SIZE,
                                          written - DP_EVENT_HEADER_SIZE, tlvs, 8, &count),
                     DP_EVENT_OK);
    bool found = false;
    for (size_t i = 0; i < count; ++i) {
        if (tlvs[i].field_id == DP_XDR_TLS_FIELD_TLS_ALPN) {
            found = true;
            assert_int_equal(tlvs[i].length, 11);
            assert_memory_equal(tlvs[i].value, "\x09\x00%ff%25%00", 11);
        }
    }
    assert_true(found);
}

static void test_certificate_validity_output(void **state)
{
    (void)state;
    const uint8_t certificate[] = "\x16\x03\x03\x00\x41\x0b\x00\x00\x3d\x00\x00\x3a\x00\x00\x37"
                                  "\x30\x35\x30\x2d\x02\x01\x01\x30\x00\x30\x00\x30\x20"
                                  "\x17\x0d"
                                  "700101000001Z"
                                  "\x18\x0f"
                                  "99991231235959Z"
                                  "\x30\x00\x30\x00\x30\x00\x03\x02\x00\x00";
    struct tls_session session;
    tls_session_init(&session, NULL, NULL, NULL, NULL);
    assert_int_equal(feed(&session, client_hello, CLIENT_LENGTH, 0), PROTO_PARSE_OK);
    assert_int_equal(feed(&session, server_hello_12, sizeof(server_hello_12) - 1, 1),
                     PROTO_PARSE_OK);
    tls_session_time(&session, UINT64_MAX - 1);
    assert_int_equal(feed(&session, certificate, sizeof(certificate) - 1, 1), PROTO_PARSE_OK);
    assert_true(session.record.cert.present);
    assert_true(session.record.cert.expiry_known);
    assert_false(session.record.cert.expired);

    uint8_t bytes[1024];
    size_t written, count;
    struct dp_event_tlv tlvs[DP_EVENT_MAX_TLVS];
    assert_true(tls_event_encode(&session.record, 1, NULL, 0, bytes, sizeof(bytes), &written));
    assert_int_equal(dp_event_tlvs_decode(bytes + DP_EVENT_HEADER_SIZE,
                                          written - DP_EVENT_HEADER_SIZE, tlvs, DP_EVENT_MAX_TLVS,
                                          &count),
                     DP_EVENT_OK);
    bool before = false, after = false;
    for (size_t i = 0; i < count; ++i) {
        if (tlvs[i].field_id == DP_XDR_TLS_FIELD_TLS_CERT_NOT_BEFORE) {
            assert_int_equal(tlvs[i].length, 8);
            assert_memory_equal(tlvs[i].value, "\x00\xca\x9a\x3b\x00\x00\x00\x00", 8);
            before = true;
        } else if (tlvs[i].field_id == DP_XDR_TLS_FIELD_TLS_CERT_NOT_AFTER) {
            assert_int_equal(tlvs[i].length, 8);
            assert_memory_equal(tlvs[i].value, "\xff\xff\xff\xff\xff\xff\xff\x7f", 8);
            after = true;
        }
    }
    assert_true(before && after);
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_split_and_buffers),
        cmocka_unit_test(test_gap_limits_and_eviction),
        cmocka_unit_test(test_event_and_malformed),
        cmocka_unit_test(test_session_reuse),
        cmocka_unit_test(test_opaque_alpn_output),
        cmocka_unit_test(test_warning_alert_keeps_handshake),
        cmocka_unit_test(test_certificate_validity_output),
    };
    return cmocka_run_group_tests(tests, NULL, NULL);
}
