#define _GNU_SOURCE

#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <string.h>

#include <cmocka.h>

#include "event.h"
#include "gen/xdr_fields.h"
#include "output.h"
#include "test_support.h"

#define HZ UINT64_C(1000000)
#define SEC(x) ((uint64_t)(x) * (HZ))
#define MAX_RECORDS 16U

struct capture {
    struct flow_session_record records[MAX_RECORDS];
    uint32_t count;
    bool blocked;
};

static bool capture_ready(void *arg) { return !((struct capture *)arg)->blocked; }

static bool capture_emit(void *arg, const struct flow_session_record *record)
{
    struct capture *c = arg;

    if (c->count == MAX_RECORDS) {
        return false;
    }
    c->records[c->count++] = *record;
    return true;
}

static struct flow_worker *make_worker(struct capture *c, uint32_t capacity, uint32_t interim,
                                       bool delta)
{
    struct flow_worker_params params = flow_test_params(capacity);
    static unsigned serial;
    char name[32];

    (void)snprintf(name, sizeof(name), "flow-session-%u", serial++);
    memset(c, 0, sizeof(*c));
    params.tsc_hz = HZ;
    params.interim_interval = interim;
    params.interim_delta = delta;
    params.instance_id = 2U;
    params.lcore_index = 7U;
    params.sink = (struct flow_record_sink){capture_ready, capture_emit, c};
    return flow_worker_create(name, &params);
}

static struct flow_worker *make_long_worker(struct capture *c, const char *name)
{
    struct flow_worker_params params = flow_test_params(8U);

    memset(c, 0, sizeof(*c));
    params.tsc_hz = HZ;
    params.tcp_timeout = FLOW_TIMEOUT_MAX;
    params.interim_interval = FLOW_INTERIM_DISABLED;
    params.sink = (struct flow_record_sink){capture_ready, capture_emit, c};
    return flow_worker_create(name, &params);
}

static struct dp_flow *tcp(struct flow_worker *w, uint32_t id, uint64_t tsc, bool reverse,
                           uint8_t flags, uint32_t seq, uint32_t payload)
{
    struct pkt_meta meta = {0};
    struct pkt_meta *metas[] = {&meta};
    struct flow_packet pkt = {.wire_len = 54U + payload,
                              .seq = seq,
                              .window = 1000U,
                              .tcp_flags = flags,
                              .tcp_valid = 1U};

    flow_test_meta(&meta, id, tsc, reverse);
    meta.payload_length = payload;
    meta.port_id = 3U;
    flow_worker_process_ex(w, metas, &pkt, 1U);
    return meta.flow;
}

static struct dp_flow *tcp_fin_burst(struct flow_worker *w, uint32_t id, uint64_t tsc)
{
    const bool reverse[] = {false, true, false, false, true, false};
    const uint8_t flags[] = {0x02U, 0x12U, 0x10U, 0x11U, 0x11U, 0x10U};
    const uint32_t seq[] = {100U, 500U, 101U, 101U, 501U, 102U};
    struct pkt_meta metas[RTE_DIM(flags)] = {0};
    struct pkt_meta *queries[RTE_DIM(flags)];
    struct flow_packet packets[RTE_DIM(flags)] = {0};

    for (size_t i = 0U; i < RTE_DIM(flags); i++) {
        flow_test_meta(&metas[i], id, tsc + i, reverse[i]);
        metas[i].port_id = 3U;
        queries[i] = &metas[i];
        packets[i] = (struct flow_packet){.wire_len = 54U,
                                          .seq = seq[i],
                                          .window = 1000U,
                                          .tcp_flags = flags[i],
                                          .tcp_valid = 1U};
    }
    flow_worker_process_ex(w, queries, packets, RTE_DIM(flags));
    return metas[0].flow;
}

static void handshake_fin(void **state)
{
    struct capture c;
    struct flow_worker *w = make_worker(&c, 8U, FLOW_INTERIM_DISABLED, false);
    const struct flow_session_record *r = &c.records[0];
    struct dp_session_id_fields id;
    struct dp_flow *flow;

    (void)state;
    assert_non_null(w);
    flow = tcp(w, 1U, 1000U, false, 0x02U, 100U, 0U);
    assert_non_null(flow);
    (void)tcp(w, 1U, 1500U, true, 0x12U, 500U, 0U);
    (void)tcp(w, 1U, 1800U, false, 0x10U, 101U, 0U);
    (void)tcp(w, 1U, 2000U, false, 0x18U, 101U, 100U);
    (void)tcp(w, 1U, 7000U, true, 0x18U, 501U, 300U);
    (void)tcp(w, 1U, 8000U, false, 0x11U, 201U, 0U);
    (void)tcp(w, 1U, 9000U, true, 0x11U, 801U, 0U);
    flow_worker_tick(w, SEC(2), UINT32_MAX);
    assert_int_equal(c.count, 0U);
    flow_worker_tick(w, SEC(6), UINT32_MAX);
    assert_int_equal(c.count, 1U);
    assert_true(dp_session_id_decode(r->session_id, &id));
    assert_int_equal(id.instance_id, 2U);
    assert_int_equal(id.lcore_id, 7U);
    assert_int_equal(id.sequence, 0U);
    assert_int_equal(r->end_reason, FLOW_END_FIN);
    assert_int_equal(r->tcp_state, FLOW_TCP_CLOSED);
    assert_int_equal(r->is_final, 1U);
    assert_int_equal(r->interim_seq, 1U);
    assert_int_equal(r->pkts[0], 4U);
    assert_int_equal(r->pkts[1], 3U);
    assert_int_equal(r->bytes[0], 54U * 4U + 100U);
    assert_int_equal(r->payload[0], 100U);
    assert_int_equal(r->payload[1], 300U);
    assert_int_equal(r->rtt_valid, 3U);
    assert_int_equal(r->rtt_server_us, 500U);
    assert_int_equal(r->rtt_client_us, 300U);
    assert_int_equal(r->first_resp_valid, 1U);
    assert_int_equal(r->first_resp_ms, 5U);
    assert_int_equal(r->duration_ms, 8U);
    assert_int_equal(r->tcp_flags, 0x1bU);
    assert_int_equal(r->retrans_pkts + r->ooo_pkts, 0U);
    assert_int_equal(r->ingress_port, 3U);
    assert_int_equal(rte_be_to_cpu_16(r->key.src_port), 1234U);
    assert_int_equal(rte_be_to_cpu_32(r->key.address.ipv4.dst), 1U);
    assert_int_equal(flow_worker_stats(w)->closed_fin, 1U);
    assert_int_equal(flow_worker_stats(w)->final_records, 1U);
    flow_worker_flush(w);
    assert_int_equal(c.count, 1U);
    assert_true(flow_worker_destroy(w));
}

static void closed_tuple_reconnects_on_syn(void **state)
{
    struct capture c;
    struct flow_worker *w = make_worker(&c, 8U, FLOW_INTERIM_DISABLED, false);
    struct dp_flow *old_flow;
    struct dp_flow *new_flow;
    uint64_t old_session_id;

    (void)state;
    assert_non_null(w);
    old_flow = tcp_fin_burst(w, 20U, 1000U);
    assert_non_null(old_flow);
    old_session_id = old_flow->cl0.session_id;
    new_flow = tcp(w, 20U, 2000U, false, 0x02U, 1000U, 0U);
    assert_non_null(new_flow);
    assert_int_equal(c.count, 1U);
    assert_int_equal(c.records[0].session_id, old_session_id);
    assert_int_equal(c.records[0].end_reason, FLOW_END_FIN);
    assert_int_equal(c.records[0].tcp_state, FLOW_TCP_CLOSED);
    assert_int_not_equal(new_flow->cl0.session_id, old_session_id);
    (void)tcp(w, 20U, 3000U, true, 0x12U, 2000U, 0U);
    (void)tcp(w, 20U, 4000U, false, 0x10U, 1001U, 0U);
    flow_worker_flush(w);
    assert_int_equal(c.count, 2U);
    assert_int_equal(c.records[1].session_id, new_flow->cl0.session_id);
    assert_int_equal(c.records[1].tcp_state, FLOW_TCP_ESTABLISHED);
    assert_true(flow_worker_destroy(w));
}

static void synack_first_and_rst(void **state)
{
    struct capture c;
    struct flow_worker *w = make_worker(&c, 8U, FLOW_INTERIM_DISABLED, false);
    const struct flow_session_record *r = &c.records[0];

    (void)state;
    assert_non_null(w);
    /* 先见 SYN-ACK：发送方 id:80 为服务端。 / A first SYN-ACK marks id:80 as the server. */
    (void)tcp(w, 2U, 1000U, true, 0x12U, 900U, 0U);
    (void)tcp(w, 2U, 1400U, false, 0x10U, 11U, 0U);
    (void)tcp(w, 2U, 1600U, false, 0x04U, 11U, 0U);
    flow_worker_tick(w, SEC(6), UINT32_MAX);
    assert_int_equal(c.count, 1U);
    assert_int_equal(r->end_reason, FLOW_END_RST);
    assert_int_equal(r->tcp_state, FLOW_TCP_CLOSED);
    assert_int_equal(r->rtt_valid, 1U);
    assert_int_equal(r->rtt_client_us, 400U);
    assert_int_equal(r->pkts[0], 2U);
    assert_int_equal(r->pkts[1], 1U);
    assert_int_equal(rte_be_to_cpu_16(r->key.dst_port), 80U);
    assert_int_equal(flow_worker_stats(w)->closed_rst, 1U);
    flow_worker_flush(w);
    assert_true(flow_worker_destroy(w));
}

static void midstream_retrans_ooo(void **state)
{
    struct capture c;
    struct flow_worker *w = make_worker(&c, 8U, FLOW_INTERIM_DISABLED, false);
    const struct flow_session_record *r = &c.records[0];
    struct pkt_meta meta = {0};
    struct pkt_meta *metas[] = {&meta};
    struct flow_packet zero = {.wire_len = 54U, .seq = 1300U, .tcp_flags = 0x10U, .tcp_valid = 1U};

    (void)state;
    assert_non_null(w);
    (void)tcp(w, 3U, 1000U, false, 0x18U, 1000U, 100U);
    (void)tcp(w, 3U, 1100U, false, 0x18U, 1200U, 100U);
    (void)tcp(w, 3U, 1200U, false, 0x18U, 1100U, 100U);
    (void)tcp(w, 3U, SEC(1), false, 0x18U, 1000U, 100U);
    for (uint32_t i = 0U; i < 2U; i++) {
        flow_test_meta(&meta, 3U, SEC(1) + i, false);
        flow_worker_process_ex(w, metas, &zero, 1U);
    }
    flow_worker_flush(w);
    assert_int_equal(c.count, 1U);
    assert_int_equal(r->tcp_state, FLOW_TCP_MIDSTREAM);
    assert_int_equal(r->end_reason, FLOW_END_SHUTDOWN);
    assert_int_equal(r->ooo_pkts, 1U);
    assert_int_equal(r->retrans_pkts, 1U);
    assert_int_equal(r->zero_win_cnt, 1U);
    assert_int_equal(r->rtt_valid, 0U);
    assert_int_equal(r->first_resp_valid, 0U);
    assert_true(flow_worker_destroy(w));
}

static void long_session_retrans_ooo_wrap(void **state)
{
    struct capture c;
    struct flow_worker *w = make_long_worker(&c, "flow-wrap-sequence");
    uint64_t t0 = SEC(1);

    (void)state;
    assert_non_null(w);
    (void)tcp(w, 16U, t0, false, 0x18U, 1000U, 100U);
    (void)tcp(w, 16U, t0 + SEC(59U * 60U), false, 0x10U, 1100U, 0U);
    flow_worker_tick(w, t0 + SEC(59U * 60U), UINT32_MAX);
    (void)tcp(w, 16U, t0 + SEC(80U * 60U), false, 0x18U, 1200U, 100U);
    (void)tcp(w, 16U, t0 + SEC(80U * 60U + 1U), false, 0x18U, 1100U, 100U);
    (void)tcp(w, 16U, t0 + SEC(80U * 60U + 2U), false, 0x18U, 1400U, 100U);
    (void)tcp(w, 16U, t0 + SEC(80U * 60U + 2U) + 1000U, false, 0x18U, 1300U, 100U);
    flow_worker_flush(w);
    assert_int_equal(c.count, 1U);
    assert_int_equal(c.records[0].retrans_pkts, 1U);
    assert_int_equal(c.records[0].ooo_pkts, 1U);
    assert_true(flow_worker_destroy(w));
}

static void first_response_wrap(void **state)
{
    struct capture c;
    struct flow_worker *w = make_long_worker(&c, "flow-wrap-first-response");
    uint64_t t0 = SEC(1);

    (void)state;
    assert_non_null(w);
    (void)tcp(w, 17U, t0, false, 0x02U, 100U, 0U);
    (void)tcp(w, 17U, t0 + 500U, true, 0x12U, 500U, 0U);
    (void)tcp(w, 17U, t0 + 800U, false, 0x10U, 101U, 0U);
    (void)tcp(w, 17U, t0 + SEC(59U * 60U), false, 0x18U, 101U, 10U);
    flow_worker_tick(w, t0 + SEC(59U * 60U), UINT32_MAX);
    (void)tcp(w, 17U, t0 + SEC(80U * 60U), true, 0x18U, 501U, 10U);
    flow_worker_flush(w);
    assert_int_equal(c.count, 1U);
    assert_int_equal(c.records[0].first_resp_valid, 1U);
    assert_int_equal(c.records[0].first_resp_ms, 1260000U);
    assert_true(flow_worker_destroy(w));
}

static void first_response_server_first(void **state)
{
    struct capture c;
    struct flow_worker *w = make_long_worker(&c, "flow-server-first-response");
    uint64_t t0 = SEC(1);

    (void)state;
    assert_non_null(w);
    (void)tcp(w, 18U, t0, false, 0x02U, 100U, 0U);
    (void)tcp(w, 18U, t0 + 1U, true, 0x12U, 500U, 0U);
    (void)tcp(w, 18U, t0 + 2U, false, 0x10U, 101U, 0U);
    (void)tcp(w, 18U, t0 + 3U, true, 0x18U, 501U, 10U);
    (void)tcp(w, 18U, t0 + 4U, false, 0x18U, 101U, 10U);
    (void)tcp(w, 18U, t0 + 5U, false, 0x11U, 111U, 0U);
    (void)tcp(w, 18U, t0 + 6U, true, 0x11U, 511U, 0U);
    (void)tcp(w, 18U, t0 + 7U, false, 0x10U, 112U, 0U);
    flow_worker_flush(w);
    assert_int_equal(c.count, 1U);
    assert_int_equal(c.records[0].first_resp_ms, 0U);
    assert_int_equal(c.records[0].first_resp_valid, 0U);
    assert_int_equal(c.records[0].is_final, 1U);
    assert_true(flow_worker_destroy(w));
}

static void syn_timeout_and_half_open_eviction(void **state)
{
    struct capture c;
    struct flow_worker *w = make_worker(&c, 2U, FLOW_INTERIM_DISABLED, false);

    (void)state;
    assert_non_null(w);
    (void)tcp(w, 4U, 1000U, false, 0x18U, 1U, 10U);
    (void)tcp(w, 5U, 2000U, false, 0x02U, 1U, 0U);
    (void)tcp(w, 6U, 3000U, false, 0x02U, 1U, 0U);
    assert_int_equal(c.count, 1U);
    assert_int_equal(c.records[0].end_reason, FLOW_END_FLOW_FULL);
    assert_int_equal(c.records[0].tcp_state, FLOW_TCP_SYN_ONLY);
    assert_int_equal(rte_be_to_cpu_32(c.records[0].key.address.ipv4.dst), 5U);
    assert_int_equal(flow_worker_stats(w)->half_open_evicted, 1U);
    flow_worker_tick(w, SEC(FLOW_TCP_SYN_TIMEOUT_DEFAULT + 1U), UINT32_MAX);
    assert_int_equal(c.count, 2U);
    assert_int_equal(c.records[1].end_reason, FLOW_END_TIMEOUT);
    assert_int_equal(c.records[1].tcp_state, FLOW_TCP_SYN_ONLY);
    assert_int_equal(flow_worker_stats(w)->active, 1U);
    flow_worker_flush(w);
    assert_int_equal(c.count, 3U);
    assert_int_equal(c.records[2].tcp_state, FLOW_TCP_MIDSTREAM);
    assert_true(flow_worker_destroy(w));
}

static void interim_records(void **state)
{
    for (int delta = 0; delta < 2; delta++) {
        struct capture c;
        struct flow_worker *w = make_worker(&c, 8U, 10U, delta != 0);
        const uint64_t cumulative[] = {2U, 3U, 3U};
        const uint64_t deltas[] = {2U, 1U, 0U};

        (void)state;
        assert_non_null(w);
        (void)tcp(w, 7U, SEC(1), false, 0x18U, 1U, 10U);
        flow_worker_tick(w, SEC(10), UINT32_MAX);
        assert_int_equal(c.count, 0U);
        (void)tcp(w, 7U, SEC(10) + 5U, false, 0x18U, 11U, 10U);
        flow_worker_tick(w, SEC(11), UINT32_MAX);
        assert_int_equal(c.count, 1U);
        (void)tcp(w, 7U, SEC(15), false, 0x18U, 21U, 10U);
        flow_worker_tick(w, SEC(21), UINT32_MAX);
        assert_int_equal(c.count, 2U);
        flow_worker_flush(w);
        assert_int_equal(c.count, 3U);
        for (uint32_t i = 0U; i < 3U; i++) {
            const struct flow_session_record *r = &c.records[i];

            assert_int_equal(r->interim_seq, i + 1U);
            assert_int_equal(r->is_final, i == 2U);
            assert_int_equal(r->end_reason, i == 2U ? FLOW_END_SHUTDOWN : FLOW_END_INTERIM);
            assert_int_equal(r->counter_delta, delta);
            assert_int_equal(r->pkts[0], delta != 0 ? deltas[i] : cumulative[i]);
            assert_int_equal(r->session_id, c.records[0].session_id);
        }
        assert_int_equal(flow_worker_stats(w)->interim_records, 2U);
        assert_true(flow_worker_destroy(w));
    }
}

static void first_udp_interim_deadline(void **state)
{
    struct capture c;
    struct flow_worker *w = make_worker(&c, 8U, 1U, false);
    struct pkt_meta first = {0};
    struct pkt_meta later = {0};
    struct pkt_meta *first_query[] = {&first};
    struct pkt_meta *later_query[] = {&later};
    struct flow_packet pkt = {.wire_len = 54U};

    (void)state;
    assert_non_null(w);
    flow_test_meta(&first, 15U, SEC(1), false);
    first.key.l4_proto = 17U;
    first.port_id = 3U;
    flow_worker_process_ex(w, first_query, &pkt, 1U);
    assert_non_null(first.flow);
    flow_test_meta(&later, 15U, SEC(2) + 1U, false);
    later.key.l4_proto = 17U;
    later.port_id = 3U;
    flow_worker_process_ex(w, later_query, &pkt, 1U);
    assert_non_null(later.flow);
    assert_int_equal(c.count, 1U);
    assert_int_equal(c.records[0].end_reason, FLOW_END_INTERIM);
    assert_int_equal(c.records[0].is_final, 0U);
    assert_int_equal(c.records[0].interim_seq, 1U);
    assert_int_equal(c.records[0].end_tsc, SEC(1));
    assert_int_equal(c.records[0].pkts[0], 1U);
    flow_worker_flush(w);
    assert_int_equal(c.count, 2U);
    assert_int_equal(c.records[1].pkts[0], 2U);
    assert_true(flow_worker_destroy(w));
}

static void sink_backpressure(void **state)
{
    struct capture c;
    struct flow_worker *w = make_worker(&c, 8U, FLOW_INTERIM_DISABLED, false);

    (void)state;
    assert_non_null(w);
    (void)tcp(w, 8U, 1000U, false, 0x02U, 1U, 0U);
    (void)tcp(w, 9U, 1000U, false, 0x02U, 1U, 0U);
    c.blocked = true;
    flow_worker_tick(w, SEC(40), UINT32_MAX);
    assert_int_equal(flow_worker_stats(w)->active, 2U);
    assert_true(flow_worker_stats(w)->sink_deferred >= 2U);
    c.blocked = false;
    flow_worker_tick(w, SEC(41), UINT32_MAX);
    assert_int_equal(c.count, 2U);
    assert_int_equal(flow_worker_stats(w)->active, 0U);
    (void)tcp(w, 10U, SEC(42), false, 0x02U, 1U, 0U);
    c.blocked = true;
    flow_worker_flush(w);
    assert_int_equal(flow_worker_stats(w)->final_dropped, 1U);
    assert_int_equal(flow_worker_stats(w)->final_records, 2U);
    assert_int_equal(c.count, 2U);
    assert_true(flow_worker_destroy(w));
}

struct close_capture {
    struct capture sink;
    unsigned int calls;
};

static void close_flow(void *arg, struct dp_flow *flow, enum flow_end_reason reason)
{
    struct close_capture *c = arg;
    assert_int_equal(reason, FLOW_END_SHUTDOWN);
    c->calls++;
    flow->cl2.app_id = 5U;
}

static void close_before_final_record(void **state)
{
    struct close_capture c = {0};
    struct flow_worker_params params = flow_test_params(8U);
    params.tsc_hz = HZ;
    params.interim_interval = FLOW_INTERIM_DISABLED;
    params.close = close_flow;
    params.close_arg = &c;
    params.sink = (struct flow_record_sink){capture_ready, capture_emit, &c.sink};
    (void)state;
    struct flow_worker *w = flow_worker_create("flow-close", &params);
    assert_non_null(w);
    struct dp_flow *flow = tcp(w, 8U, SEC(1), false, 0x02U, 1U, 0U);
    assert_non_null(flow);
    assert_true(dp_flow_inflight_acquire(flow));
    flow_worker_flush(w);
    assert_int_equal(c.calls, 0U);
    assert_int_equal(c.sink.count, 0U);
    assert_true(dp_flow_inflight_release(flow));
    flow_worker_flush(w);
    flow_worker_flush(w);
    assert_int_equal(c.calls, 1U);
    assert_int_equal(c.sink.count, 1U);
    assert_int_equal(c.sink.records[0].app_id, 5U);
    assert_true(flow_worker_destroy(w));
}

static void session_ids_unique(void **state)
{
    struct capture c;
    struct flow_worker *w = make_worker(&c, 8U, FLOW_INTERIM_DISABLED, false);
    struct dp_session_id_fields f;
    struct dp_flow *a;
    struct dp_flow *b;
    struct dp_flow *later;

    (void)state;
    assert_non_null(w);
    a = tcp(w, 11U, SEC(3), false, 0x02U, 1U, 0U);
    b = tcp(w, 12U, SEC(3), false, 0x02U, 1U, 0U);
    later = tcp(w, 13U, SEC(1), false, 0x02U, 1U, 0U);
    assert_int_not_equal(a->cl0.session_id, 0U);
    assert_int_not_equal(a->cl0.session_id, b->cl0.session_id);
    assert_true(dp_session_id_decode(b->cl0.session_id, &f));
    assert_int_equal(f.startup_seconds, 3U);
    assert_int_equal(f.sequence, 1U);
    /* 时钟回退时沿用最大秒，保持唯一。 / A backward clock reuses the max second. */
    assert_true(dp_session_id_decode(later->cl0.session_id, &f));
    assert_int_equal(f.startup_seconds, 3U);
    assert_int_equal(f.sequence, 2U);
    flow_worker_flush(w);
    assert_true(flow_worker_destroy(w));
}

static void session_id_zero_is_skipped(void **state)
{
    struct capture c;
    struct flow_worker_params params = flow_test_params(8U);
    struct flow_worker *w;
    struct dp_session_id_fields fields;
    struct dp_flow *flow;

    (void)state;
    memset(&c, 0, sizeof(c));
    params.tsc_hz = HZ;
    params.instance_id = 0U;
    params.lcore_index = 0U;
    params.boot_tsc = SEC(3);
    params.sink = (struct flow_record_sink){capture_ready, capture_emit, &c};
    w = flow_worker_create("flow-id-zero", &params);
    assert_non_null(w);
    flow = tcp(w, 14U, SEC(3), false, 0x02U, 1U, 0U);
    assert_non_null(flow);
    assert_int_not_equal(flow->cl0.session_id, 0U);
    assert_true(dp_session_id_decode(flow->cl0.session_id, &fields));
    assert_int_equal(fields.instance_id, 0U);
    assert_int_equal(fields.lcore_id, 0U);
    assert_int_equal(fields.startup_seconds, 0U);
    assert_int_equal(fields.sequence, 1U);
    flow_worker_flush(w);
    assert_true(flow_worker_destroy(w));
}

static const struct dp_event_tlv *find(const struct dp_event_tlv *t, size_t n, uint16_t id)
{
    for (size_t i = 0U; i < n; i++) {
        if (t[i].field_id == id) {
            return &t[i];
        }
    }
    return NULL;
}

static uint64_t le(const struct dp_event_tlv *t)
{
    uint64_t v = 0U;

    for (uint16_t i = 0U; i < t->length; i++) {
        v |= (uint64_t)t->value[i] << (8U * i);
    }
    return v;
}

static void encode_fields(void **state)
{
    struct flow_session_record r = {.session_id = 0x1122334455667788ULL,
                                    .start_tsc = 10U,
                                    .end_tsc = 20U,
                                    .duration_ms = 7U,
                                    .pkts = {1U, 2U},
                                    .bytes = {3U, 4U},
                                    .payload = {5U, 6U},
                                    .rtt_server_us = 9U,
                                    .retrans_pkts = 11U,
                                    .ooo_pkts = 12U,
                                    .zero_win_cnt = 13U,
                                    .interim_seq = 2U,
                                    .txn_count = 4U,
                                    .alert_count = 1U,
                                    .ingress_port = 5U,
                                    .tcp_flags = 0x12U,
                                    .end_reason = FLOW_END_FIN,
                                    .tcp_state = FLOW_TCP_ESTABLISHED,
                                    .is_final = 1U,
                                    .rtt_valid = 2U};
    const struct flow_clock clock = {.tsc0 = 10U, .ns0 = UINT64_C(1000000000), .hz = HZ};
    uint8_t buf[1024];
    struct dp_event_header h;
    struct dp_output_json json;
    struct dp_event_tlv tlvs[64];
    size_t n = 0U;
    size_t len;
    const struct {
        uint16_t id;
        uint64_t value;
        uint16_t length;
    } expect[] = {
        {DP_XDR_SESSION_FIELD_INGRESS_PORT, 5U, 2U},
        {DP_XDR_SESSION_FIELD_SRC_PORT, 1234U, 2U},
        {DP_XDR_SESSION_FIELD_DST_PORT, 80U, 2U},
        {DP_XDR_SESSION_FIELD_PROTO, 6U, 1U},
        {DP_XDR_SESSION_FIELD_TS, UINT64_C(1000010000), 8U},
        {DP_XDR_SESSION_FIELD_START_TS, UINT64_C(1000000000), 8U},
        {DP_XDR_SESSION_FIELD_END_TS, UINT64_C(1000010000), 8U},
        {DP_XDR_SESSION_FIELD_DURATION_MS, 7U, 8U},
        {DP_XDR_SESSION_FIELD_UP_PKTS, 1U, 8U},
        {DP_XDR_SESSION_FIELD_DOWN_PKTS, 2U, 8U},
        {DP_XDR_SESSION_FIELD_UP_BYTES, 3U, 8U},
        {DP_XDR_SESSION_FIELD_DOWN_BYTES, 4U, 8U},
        {DP_XDR_SESSION_FIELD_UP_PAYLOAD, 5U, 8U},
        {DP_XDR_SESSION_FIELD_DOWN_PAYLOAD, 6U, 8U},
        {DP_XDR_SESSION_FIELD_TCP_FLAGS, 0x12U, 2U},
        {DP_XDR_SESSION_FIELD_RETRANS_PKTS, 11U, 4U},
        {DP_XDR_SESSION_FIELD_OOO_PKTS, 12U, 4U},
        {DP_XDR_SESSION_FIELD_RTT_SERVER_US, 9U, 8U},
        {DP_XDR_SESSION_FIELD_INTERIM_SEQ, 2U, 4U},
        {DP_XDR_SESSION_FIELD_IS_FINAL, 1U, 1U},
        {DP_XDR_SESSION_FIELD_ZERO_WIN_CNT, 13U, 4U},
        {DP_XDR_SESSION_FIELD_TXN_COUNT, 4U, 4U},
        {DP_XDR_SESSION_FIELD_ALERT_COUNT, 1U, 4U},
    };

    (void)state;
    r.key = (struct pkt_flow_key){.ip_version = 4U, .l4_proto = 6U};
    r.key.address.ipv4.src = rte_cpu_to_be_32(0x0a000001U);
    r.key.src_port = rte_cpu_to_be_16(1234U);
    r.key.dst_port = rte_cpu_to_be_16(80U);
    len = flow_record_encode(&r, &clock, 4U, buf, sizeof(buf));
    assert_true(len > DP_EVENT_HEADER_SIZE);
    assert_int_equal(dp_event_header_decode(buf, len, &h), DP_EVENT_OK);
    assert_int_equal(h.type, DP_EVENT_SESSION);
    assert_int_equal(h.lcore_id, 4U);
    assert_int_equal(h.session_id, r.session_id);
    assert_int_equal(flow_record_encode(&r, NULL, 4U, buf, sizeof(buf)), 0U);
    assert_int_equal(flow_record_encode(&r, &(struct flow_clock){.tsc0 = 1U}, 4U, buf, sizeof(buf)),
                     0U);
    assert_int_equal(dp_event_tlvs_decode(buf + DP_EVENT_HEADER_SIZE, len - DP_EVENT_HEADER_SIZE,
                                          tlvs, RTE_DIM(tlvs), &n),
                     DP_EVENT_OK);
    for (size_t i = 0U; i < RTE_DIM(expect); i++) {
        const struct dp_event_tlv *t = find(tlvs, n, expect[i].id);

        assert_non_null(t);
        assert_int_equal(t->length, expect[i].length);
        assert_int_equal(le(t), expect[i].value);
    }
    assert_null(find(tlvs, n, DP_XDR_SESSION_FIELD_SESSION_ID));
    assert_non_null(find(tlvs, n, DP_XDR_SESSION_FIELD_RECORD_TYPE));
    assert_memory_equal(find(tlvs, n, DP_XDR_SESSION_FIELD_RECORD_TYPE)->value, "session",
                        sizeof("session") - 1U);
    assert_int_equal(find(tlvs, n, DP_XDR_SESSION_FIELD_RECORD_TYPE)->length, strlen("session"));
    assert_non_null(find(tlvs, n, DP_XDR_SESSION_FIELD_END_REASON));
    assert_memory_equal(find(tlvs, n, DP_XDR_SESSION_FIELD_END_REASON)->value, "fin",
                        sizeof("fin") - 1U);
    assert_int_equal(find(tlvs, n, DP_XDR_SESSION_FIELD_END_REASON)->length, strlen("fin"));
    assert_non_null(find(tlvs, n, DP_XDR_SESSION_FIELD_COUNTER_MODE));
    assert_memory_equal(find(tlvs, n, DP_XDR_SESSION_FIELD_COUNTER_MODE)->value, "cumulative",
                        sizeof("cumulative") - 1U);
    assert_int_equal(find(tlvs, n, DP_XDR_SESSION_FIELD_COUNTER_MODE)->length,
                     strlen("cumulative"));
    assert_non_null(find(tlvs, n, DP_XDR_SESSION_FIELD_TCP_STATE));
    assert_memory_equal(find(tlvs, n, DP_XDR_SESSION_FIELD_TCP_STATE)->value, "established",
                        sizeof("established") - 1U);
    assert_int_equal(find(tlvs, n, DP_XDR_SESSION_FIELD_TCP_STATE)->length, strlen("established"));
    assert_memory_equal(find(tlvs, n, DP_XDR_SESSION_FIELD_SRC_IP)->value, "\x0a\x00\x00\x01", 4U);
    assert_memory_equal(find(tlvs, n, DP_XDR_SESSION_FIELD_SCHEMA_VERSION)->value,
                        DP_XDR_SCHEMA_VERSION, sizeof(DP_XDR_SCHEMA_VERSION) - 1U);
    assert_null(find(tlvs, n, DP_XDR_SESSION_FIELD_RTT_CLIENT_US));
    assert_null(find(tlvs, n, DP_XDR_SESSION_FIELD_FIRST_RESP_MS));
    assert_true(dp_output_serialize(buf, len, &json));
    assert_int_equal(json.ts_ns, UINT64_C(1000010000));
    assert_non_null(strstr(json.data, "\"record_type\":\"session\""));
    assert_non_null(strstr(json.data, "\"end_reason\":\"fin\""));
    assert_non_null(strstr(json.data, "\"tcp_state\":\"established\""));
    assert_non_null(strstr(json.data, "\"counter_mode\":\"cumulative\""));
    assert_non_null(strstr(json.data, "\"session_id\":\"1122334455667788\""));
    assert_non_null(strstr(json.data, "\"ts\":1000010000"));
    dp_output_json_clear(&json);
    assert_int_equal(flow_record_encode(&r, &clock, 4U, buf, 40U), 0U);
    r.tcp_state = FLOW_TCP_NONE;
    r.is_final = 0U;
    len = flow_record_encode(&r, &clock, 4U, buf, sizeof(buf));
    assert_int_equal(dp_event_tlvs_decode(buf + DP_EVENT_HEADER_SIZE, len - DP_EVENT_HEADER_SIZE,
                                          tlvs, RTE_DIM(tlvs), &n),
                     DP_EVENT_OK);
    assert_null(find(tlvs, n, DP_XDR_SESSION_FIELD_TCP_STATE));
    assert_null(find(tlvs, n, DP_XDR_SESSION_FIELD_TXN_COUNT));
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(handshake_fin),
        cmocka_unit_test(closed_tuple_reconnects_on_syn),
        cmocka_unit_test(synack_first_and_rst),
        cmocka_unit_test(midstream_retrans_ooo),
        cmocka_unit_test(long_session_retrans_ooo_wrap),
        cmocka_unit_test(first_response_wrap),
        cmocka_unit_test(first_response_server_first),
        cmocka_unit_test(syn_timeout_and_half_open_eviction),
        cmocka_unit_test(interim_records),
        cmocka_unit_test(first_udp_interim_deadline),
        cmocka_unit_test(sink_backpressure),
        cmocka_unit_test(close_before_final_record),
        cmocka_unit_test(session_ids_unique),
        cmocka_unit_test(session_id_zero_is_skipped),
        cmocka_unit_test(encode_fields),
    };

    if (flow_test_eal("64") < 0) {
        return 1;
    }
    return cmocka_run_group_tests(tests, NULL, NULL);
}
