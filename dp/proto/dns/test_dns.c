#define _GNU_SOURCE

#include "dns_wire.h"
#include "test_support.h"

#include <setjmp.h>
#include <string.h>

#include <cmocka.h>

#include "event.h"
#include "gen/xdr_fields.h"

static const struct dns_parser_entry *entry;
static struct dns_worker *worker;
static struct dp_flow flow;
static struct dns_record records[32];
static size_t count, queries;
static char received_ip[46];
static bool drop_output;

static bool emit(void *arg, const struct dns_record *r)
{
    (void)arg;
    assert_true(count < RTE_DIM(records));
    records[count++] = *r;
    if (r->ip_count != 0U) {
        memcpy(received_ip, r->ips[0], sizeof(received_ip));
    }
    return !drop_output;
}

static void inspect(void *arg, const struct dp_flow *f, const struct detect_buf *query)
{
    (void)arg;
    assert_ptr_equal(f, &flow);
    assert_true(detect_buf_valid(query));
    assert_int_equal(query->buffer_id, entry->buffers[0].id);
    assert_true(query->length <= 253U);
    queries++;
}

static int setup(void **state)
{
    (void)state;
    struct dns_config cfg;
    dns_config_default(&cfg, 1000U);
    cfg.udp_sessions = cfg.tcp_sessions = 1U;
    cfg.emit = emit;
    cfg.inspect = inspect;
    worker = dns_worker_create(&cfg);
    assert_non_null(worker);
    flow = (struct dp_flow){0};
    count = queries = 0U;
    drop_output = false;
    return 0;
}

static int teardown(void **state)
{
    (void)state;
    dns_worker_destroy(worker, 0U);
    return 0;
}

static enum proto_parse_status udp(struct dns_session *s, const uint8_t *p, size_t n, uint8_t dir,
                                   uint64_t tsc)
{
    struct pkt_meta meta = {.timestamp_tsc = tsc};
    struct proto_parse_ctx ctx = {.flow = &flow, .meta = &meta, .session_state = s};
    return proto_parser_run(entry->parser, &ctx, p, n, dir);
}

static void udp_pair(void **state)
{
    (void)state;
    assert_non_null(entry);
    assert_null(dns_parser_lookup(0U));
    assert_string_equal(entry->buffers[0].name, "dns.query");
    assert_true(entry->probe(DNS_UDP, dns_test_query, sizeof(dns_test_query)));
    assert_false(entry->probe(DNS_UDP, dns_test_query, DNS_HEADER_SIZE));
    struct dns_session *s = entry->session_init(worker, &flow, DNS_UDP);
    assert_non_null(s);
    assert_int_equal(udp(s, dns_test_query, sizeof(dns_test_query), 0U, 10U), PROTO_PARSE_OK);
    assert_int_equal(udp(s, dns_test_query, sizeof(dns_test_query), 0U, 20U), PROTO_PARSE_OK);
    assert_int_equal(udp(s, dns_test_response, sizeof(dns_test_response), 0U, 30U), PROTO_PARSE_OK);
    assert_int_equal(udp(s, dns_test_response, sizeof(dns_test_response), 1U, 90U), PROTO_PARSE_OK);
    assert_int_equal(count, 1U);
    assert_int_equal(queries, 2U);
    assert_int_equal(records[0].dns_retrans, 1U);
    assert_int_equal(records[0].resp_time_ms, 80U);
    assert_int_equal(records[0].state, DNS_COMPLETE);
    assert_int_equal(records[0].answer_count, 1U);
    assert_string_equal(records[0].dns_qname, "a.test");
    assert_string_equal(received_ip, "192.0.2.1");
    assert_int_equal(dns_worker_stats(worker)->unpaired, 1U);
}

static void colliding_id(void **state)
{
    (void)state;
    struct dns_session *s = entry->session_init(worker, &flow, DNS_UDP);
    uint8_t query[sizeof(dns_test_query)], response[sizeof(dns_test_response)];
    uint8_t empty[DNS_HEADER_SIZE] = {0, 23, 0x81, 2};
    memcpy(query, dns_test_query, sizeof(query));
    memcpy(response, dns_test_response, sizeof(response));
    query[13] = response[13] = 'b';
    (void)udp(s, dns_test_query, sizeof(dns_test_query), 0U, 10U);
    (void)udp(s, query, sizeof(query), 0U, 20U);
    (void)udp(s, empty, sizeof(empty), 1U, 30U);
    assert_int_equal(count, 0U);
    (void)udp(s, response, sizeof(response), 1U, 40U);
    (void)udp(s, empty, sizeof(empty), 1U, 50U);
    assert_int_equal(count, 2U);
    assert_int_equal(records[0].txn_seq, 2U);
    assert_int_equal(records[1].txn_seq, 1U);
    assert_int_equal(records[1].rcode, 2U);
}

static void cookie_only(void **state)
{
    (void)state;
    struct dns_session *s = entry->session_init(worker, &flow, DNS_UDP);
    const uint8_t request[] = {
        0, 23, 1, 0, 0,  0, 0,  0, 0, 0, 0, 1, 0, 0, 41, 4, 208, 0,
        0, 0,  0, 0, 12, 0, 10, 0, 8, 1, 2, 3, 4, 5, 6,  7, 8,
    };
    uint8_t reply[sizeof(request) + 8U] = {0};
    memcpy(reply, request, sizeof(request));
    reply[2] = 0x81U;
    reply[3] = 0x80U;
    reply[22] = 20U;
    reply[26] = 16U;
    assert_true(entry->probe(DNS_UDP, request, sizeof(request)));
    assert_int_equal(udp(s, dns_test_query, sizeof(dns_test_query), 0U, 10U), PROTO_PARSE_OK);
    assert_int_equal(udp(s, request, sizeof(request), 0U, 20U), PROTO_PARSE_OK);
    assert_int_equal(udp(s, request, sizeof(request), 0U, 30U), PROTO_PARSE_OK);
    assert_int_equal(udp(s, reply, sizeof(reply), 1U, 40U), PROTO_PARSE_OK);
    assert_int_equal(count, 1U);
    assert_int_equal(records[0].state, DNS_COMPLETE);
    assert_int_equal(records[0].txn_seq, 2U);
    assert_int_equal(records[0].dns_retrans, 1U);
    assert_string_equal(records[0].dns_qname, "");
    assert_int_equal(records[0].qtype, 0U);
    assert_int_equal(records[0].qclass, 0U);
    uint8_t event[512], scratch[512];
    size_t size =
        dns_record_event(&records[0], 40U, 0U, event, sizeof(event), scratch, sizeof(scratch));
    assert_true(size > DP_EVENT_HEADER_SIZE);
    struct dp_event_tlv tlvs[21];
    size_t n;
    assert_int_equal(dp_event_tlvs_decode(event + DP_EVENT_HEADER_SIZE, size - DP_EVENT_HEADER_SIZE,
                                          tlvs, RTE_DIM(tlvs), &n),
                     DP_EVENT_OK);
    unsigned empty_question_fields = 0U;
    for (size_t i = 0U; i < n; i++) {
        if (tlvs[i].field_id == DP_XDR_DNS_FIELD_DNS_QNAME ||
            tlvs[i].field_id == DP_XDR_DNS_FIELD_DNS_QTYPE ||
            tlvs[i].field_id == DP_XDR_DNS_FIELD_DNS_QCLASS) {
            assert_int_equal(tlvs[i].length, 0U);
            empty_question_fields++;
        }
    }
    assert_int_equal(empty_question_fields, 3U);
    assert_int_equal(udp(s, dns_test_response, sizeof(dns_test_response), 1U, 50U), PROTO_PARSE_OK);
    assert_int_equal(count, 2U);
    assert_string_equal(records[1].dns_qname, "a.test");
    assert_int_equal(queries, 1U);
}

static void limits(void **state)
{
    (void)state;
    struct dp_flow other = {0};
    struct dns_session *s = entry->session_init(worker, &flow, DNS_UDP);
    assert_null(entry->session_init(worker, &other, DNS_UDP));
    uint8_t query[sizeof(dns_test_query)];
    memcpy(query, dns_test_query, sizeof(query));
    for (unsigned i = 0; i < DNS_TXN_MAX + 1U; i++) {
        query[1] = i;
        assert_int_equal(udp(s, query, sizeof(query), 0U, i), PROTO_PARSE_OK);
    }
    assert_int_equal(dns_worker_stats(worker)->pool_full, 1U);
    assert_int_equal(dns_worker_stats(worker)->evicted, 1U);
    assert_int_equal(records[0].txn_seq, 1U);
    assert_int_equal(records[0].state, DNS_INCOMPLETE);
    drop_output = true;
    dns_worker_timer(worker, 3004U);
    assert_int_equal(count, 5U);
    assert_int_equal(records[4].state, DNS_TIMEOUT);
    assert_int_equal(dns_worker_stats(worker)->output_dropped, 4U);
    drop_output = false;
    dns_flow_close(worker, &flow, 3004U);
    assert_int_equal(count, 9U);
    assert_int_equal(records[8].state, DNS_INCOMPLETE);
    s = entry->session_init(worker, &flow, DNS_UDP);
    assert_non_null(s);
    flow.cl2.txn_seq = UINT32_MAX;
    assert_int_equal(udp(s, query, sizeof(query), 0U, 3010U), PROTO_PARSE_LIMIT);
    assert_int_equal(dns_worker_stats(worker)->seq_full, 1U);
}

static void tcp_split(void **state)
{
    (void)state;
    uint8_t q[sizeof(dns_test_query) + 2U] = {0, sizeof(dns_test_query)};
    uint8_t r[sizeof(dns_test_response) + 2U] = {0, sizeof(dns_test_response)};
    memcpy(q + 2U, dns_test_query, sizeof(dns_test_query));
    memcpy(r + 2U, dns_test_response, sizeof(dns_test_response));
    assert_true(entry->probe(DNS_TCP, q, sizeof(q)));
    assert_false(entry->probe(DNS_TCP, q, sizeof(q) - 1U));
    for (size_t split = 1U; split < sizeof(q); split++) {
        assert_int_equal(dns_tcp_stream(worker, &flow, q, split, 0U, 1U), PROTO_PARSE_NEED_MORE);
        assert_int_equal(dns_tcp_stream(worker, &flow, r, 1U, 1U, 2U), PROTO_PARSE_NEED_MORE);
        assert_int_equal(dns_tcp_stream(worker, &flow, q + split, sizeof(q) - split, 0U, 3U),
                         PROTO_PARSE_OK);
        assert_int_equal(dns_tcp_stream(worker, &flow, r + 1U, sizeof(r) - 1U, 1U, 4U),
                         PROTO_PARSE_OK);
        assert_int_equal(records[split - 1U].state, DNS_COMPLETE);
        assert_int_equal(records[split - 1U].resp_time_ms, 1U);
    }
    uint8_t both[2U * sizeof(q)];
    memcpy(both, q, sizeof(q));
    memcpy(both + sizeof(q), q, sizeof(q));
    assert_int_equal(dns_tcp_stream(worker, &flow, both, sizeof(both), 0U, 25U), PROTO_PARSE_OK);
    dns_tcp_gap(worker, &flow, 26U);
    assert_int_equal(count, sizeof(q));
    assert_int_equal(records[count - 1U].state, DNS_GAP);
    assert_int_equal(records[count - 1U].dns_retrans, 1U);
    assert_int_equal(dns_tcp_stream(worker, &flow, q, sizeof(q), 0U, 27U), PROTO_PARSE_REJECT);
    assert_int_equal(dns_worker_stats(worker)->gaps, 1U);
    dns_flow_close(worker, &flow, 27U);
}

static void wire_errors(void **state)
{
    (void)state;
    struct dns_session *s = entry->session_init(worker, &flow, DNS_UDP);
    for (size_t len = 0U; len < sizeof(dns_test_response); len++) {
        assert_int_equal(udp(s, dns_test_response, len, 1U, len), PROTO_PARSE_REJECT);
    }
    uint8_t r[sizeof(dns_test_response)];
    memcpy(r, dns_test_response, sizeof(r));
    r[25] = 24U;
    assert_int_equal(udp(s, r, sizeof(r), 1U, 50U), PROTO_PARSE_REJECT);
    r[25] = 26U;
    assert_int_equal(udp(s, r, sizeof(r), 1U, 50U), PROTO_PARSE_REJECT);
    r[25] = 1U;
    assert_int_equal(udp(s, r, sizeof(r), 1U, 50U), PROTO_PARSE_REJECT);
    r[25] = 12U;
    r[35] = 3U;
    assert_int_equal(udp(s, r, sizeof(r) - 1U, 1U, 50U), PROTO_PARSE_REJECT);

    uint8_t pointers[12U + 40U * 6U] = {0};
    pointers[5] = 40U;
    pointers[12] = 0U;
    for (unsigned pos = 17U; pos + 6U <= sizeof(pointers); pos += 6U) {
        pointers[pos] = 0xc0U;
        pointers[pos + 1U] = pos == 17U ? 12U : pos - 6U;
    }
    assert_int_equal(udp(s, pointers, 12U + 5U + 39U * 6U, 0U, 50U), PROTO_PARSE_REJECT);
    assert_int_equal(count, 0U);
}

static void update_delete(void **state)
{
    (void)state;
    struct dns_session *s = entry->session_init(worker, &flow, DNS_UDP);
    uint8_t request[] = {
        0, 42, 0x28, 0, 0, 1, 0, 1, 0, 1, 0,   0, 1, 'z', 0, 0,   6, 0, 1, 1, 'z', 0, 0,
        1, 0,  254,  0, 0, 0, 0, 0, 0, 1, 'z', 0, 0, 28,  0, 255, 0, 0, 0, 0, 0,   0,
    };
    const uint8_t reply[DNS_HEADER_SIZE] = {0, 42, 0xa8, 0};
    const uint8_t invalid_reply[] = {
        0, 42, 0xa8, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 'z', 0, 0, 1, 0, 255, 0, 0, 0, 0, 0, 0,
    };
    request[25] = 1U;
    assert_int_equal(udp(s, request, sizeof(request), 0U, 5U), PROTO_PARSE_REJECT);
    request[25] = 254U;
    assert_int_equal(udp(s, request, sizeof(request), 0U, 10U), PROTO_PARSE_OK);
    assert_int_equal(udp(s, invalid_reply, sizeof(invalid_reply), 1U, 15U), PROTO_PARSE_REJECT);
    assert_int_equal(count, 0U);
    assert_int_equal(udp(s, reply, sizeof(reply), 1U, 20U), PROTO_PARSE_OK);
    assert_int_equal(count, 1U);
    assert_int_equal(records[0].state, DNS_COMPLETE);
    assert_int_equal(records[0].dns_trans_id, 42U);
    assert_int_equal(records[0].ip_count, 0U);
    request[2] = 0U;
    assert_int_equal(udp(s, request, sizeof(request), 0U, 30U), PROTO_PARSE_REJECT);
}

static void truncation(void **state)
{
    (void)state;
    struct dns_config cfg;
    dns_config_default(&cfg, 1000U);
    cfg.answer_limit = 0U;
    cfg.ip_limit = 1U;
    struct dns_message msg;
    assert_true(dns_message_read(dns_test_response, sizeof(dns_test_response), &cfg, &msg));
    assert_true(msg.answers_truncated);
    assert_false(msg.ips_truncated);
    assert_int_equal(msg.answer_count, 0U);
    assert_int_equal(msg.ip_count, 1U);
    cfg.answer_limit = 1U;
    cfg.rdata_limit = 3U;
    assert_true(dns_message_read(dns_test_response, sizeof(dns_test_response), &cfg, &msg));
    assert_true(msg.answers_truncated);
    assert_int_equal(msg.answer_count, 1U);
    char qname[4];
    assert_true(dns_name_text(&msg.question, qname, 3U));
    assert_string_equal(qname, "A.T");
}

int main(void)
{
    if (dns_test_eal() < 0) {
        return 1;
    }
    entry = dns_parser_lookup(DNS_APP_ID);
    const struct CMUnitTest tests[] = {
        cmocka_unit_test_setup_teardown(udp_pair, setup, teardown),
        cmocka_unit_test_setup_teardown(colliding_id, setup, teardown),
        cmocka_unit_test_setup_teardown(cookie_only, setup, teardown),
        cmocka_unit_test_setup_teardown(limits, setup, teardown),
        cmocka_unit_test_setup_teardown(tcp_split, setup, teardown),
        cmocka_unit_test_setup_teardown(wire_errors, setup, teardown),
        cmocka_unit_test_setup_teardown(update_delete, setup, teardown),
        cmocka_unit_test_setup_teardown(truncation, setup, teardown),
    };
    int rc = cmocka_run_group_tests(tests, NULL, NULL);
    (void)rte_eal_cleanup();
    return rc;
}
