#define _GNU_SOURCE

#include <netinet/in.h>
#include <sched.h>
#include <setjmp.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>

#include <cmocka.h>
#include <rte_eal.h>
#include <rte_mbuf.h>
#include <rte_tcp.h>

#include "mempool_limits.h"
#include "pkt_meta.h"
#include "proto_parser.h"
#include "tcp_reasm_stage.h"

struct gap_event {
    uint8_t dir;
    uint32_t seq;
    uint32_t len;
    uint32_t stream_len_at_gap;
};

struct sink {
    uint8_t data[2][2][256];
    uint32_t length[2][2];
    const uint8_t *last_pointer;
    uint32_t alert_seq;
    uint32_t alert_len;
    uint8_t alert_dir;
    unsigned int alerts;
    struct gap_event gaps[16];
    unsigned int gap_count;
};

static struct rte_mempool *pool;

static void deliver(void *opaque, struct dp_flow *flow, uint8_t dir, const uint8_t *data,
                    uint32_t len, enum tcp_reasm_delivery mode)
{
    struct sink *sink = opaque;
    struct detect_buf buf;
    assert_non_null(flow);
    assert_true(tcp_reasm_detect_buf(&buf, 7U, data, len));
    assert_ptr_equal(buf.data, data);
    assert_int_equal(buf.length, len);
    assert_int_equal(buf.buffer_id, 7U);
    uint32_t *length = &sink->length[mode][dir];
    assert_true(len <= sizeof(sink->data[mode][dir]) - *length);
    memcpy(sink->data[mode][dir] + *length, data, len);
    *length += len;
    sink->last_pointer = data;
}

static void alert(void *opaque, struct dp_flow *flow, uint8_t dir, uint32_t seq, uint32_t len)
{
    struct sink *sink = opaque;
    assert_non_null(flow);
    ++sink->alerts;
    sink->alert_seq = seq;
    sink->alert_len = len;
    sink->alert_dir = dir;
}

static void gap_cb(void *opaque, struct dp_flow *flow, uint8_t dir, uint32_t seq, uint32_t len)
{
    struct sink *sink = opaque;
    assert_non_null(flow);
    assert_true(sink->gap_count < RTE_DIM(sink->gaps));
    sink->gaps[sink->gap_count++] = (struct gap_event){
        .dir = dir,
        .seq = seq,
        .len = len,
        .stream_len_at_gap = sink->length[TCP_REASM_STREAM][dir],
    };
}

static struct tcp_reasm_worker *worker(struct sink *sink, enum tcp_reasm_policy policy,
                                       uint32_t segments, uint32_t states, uint16_t per_dir)
{
    const struct tcp_reasm_config config = {
        .segment_capacity = segments,
        .state_capacity = states,
        .direction_capacity = per_dir,
        .policy = policy,
        .socket_id = SOCKET_ID_ANY,
    };
    const struct tcp_reasm_output output = {
        .deliver = deliver,
        .inconsistent = alert,
        .opaque = sink,
        .gap = gap_cb,
    };
    struct tcp_reasm_worker *w = tcp_reasm_worker_create(&config, &output);
    assert_non_null(w);
    return w;
}

static struct rte_mbuf *packet(const char *text)
{
    struct rte_mbuf *m = rte_pktmbuf_alloc(pool);
    assert_non_null(m);
    char *dst = rte_pktmbuf_append(m, (uint16_t)strlen(text));
    assert_non_null(dst);
    memcpy(dst, text, strlen(text));
    return m;
}

static enum tcp_reasm_result push_ts(struct tcp_reasm_worker *w, struct dp_flow *flow, uint8_t dir,
                                     uint32_t seq, bool syn, const char *text, uint64_t now_tsc)
{
    struct rte_mbuf *m = packet(text);
    const enum tcp_reasm_result r =
        tcp_reasm_push_ts(w, flow, dir, m, seq, syn, 0U, m->pkt_len, now_tsc);
    rte_pktmbuf_free(m);
    return r;
}

static enum tcp_reasm_result push(struct tcp_reasm_worker *w, struct dp_flow *flow, uint8_t dir,
                                  uint32_t seq, bool syn, const char *text)
{
    struct rte_mbuf *m = packet(text);
    const enum tcp_reasm_result r = tcp_reasm_push(w, flow, dir, m, seq, syn, 0U, m->pkt_len);
    rte_pktmbuf_free(m);
    return r;
}

static void expect(const struct sink *sink, enum tcp_reasm_delivery mode, uint8_t dir,
                   const char *text)
{
    assert_int_equal(sink->length[mode][dir], strlen(text));
    assert_memory_equal(sink->data[mode][dir], text, strlen(text));
}

static void close_flow(struct tcp_reasm_worker *w, struct dp_flow *f)
{
    assert_true(tcp_reasm_release(w, f));
    assert_null(f->cl1.reassembly_handle);
    assert_true(tcp_reasm_worker_destroy(w));
    assert_true(rte_mempool_full(pool));
}

static void test_fast_duplex(void **state)
{
    (void)state;
    struct sink sink = {0};
    struct dp_flow f = {0};
    struct tcp_reasm_worker *w = worker(&sink, TCP_REASM_FIRST, 8U, 1U, 0U);
    assert_int_equal(push(w, &f, 0U, 4U, false, ""), TCP_REASM_OK);
    assert_null(f.cl1.reassembly_handle);
    assert_int_equal(push(w, &f, 0U, 99U, true, ""), TCP_REASM_OK);
    struct rte_mbuf *m = packet("headABtail");
    assert_int_equal(tcp_reasm_push(w, &f, 0U, m, 100U, false, 4U, 2U), TCP_REASM_OK);
    assert_ptr_equal(sink.last_pointer, rte_pktmbuf_mtod_offset(m, const uint8_t *, 4U));
    assert_int_equal(rte_mbuf_refcnt_read(m), 1U);
    rte_pktmbuf_free(m);
    assert_int_equal(push(w, &f, 1U, 501U, false, "xy"), TCP_REASM_OK);
    assert_int_equal(push(w, &f, 0U, 105U, false, "F"), TCP_REASM_OK);
    assert_int_equal(push(w, &f, 1U, 503U, false, "z"), TCP_REASM_OK);
    expect(&sink, TCP_REASM_STREAM, 0U, "AB");
    expect(&sink, TCP_REASM_STREAM, 1U, "xyz");
    assert_int_equal(push(w, &f, 0U, 102U, false, "CDE"), TCP_REASM_OK);
    expect(&sink, TCP_REASM_STREAM, 0U, "ABCDEF");
    assert_int_equal(tcp_reasm_worker_stats(w)->in_order_fast, 4U);
    assert_int_equal(tcp_reasm_worker_stats(w)->delivered_bytes, 9U);
    assert_int_equal(f.cl1.out_of_order[0], 1U);
    assert_int_equal(f.cl1.out_of_order[1], 0U);
    assert_false(tcp_reasm_worker_destroy(w));
    close_flow(w, &f);
}

static void test_reorder_and_retransmit(void **state)
{
    (void)state;
    struct sink sink = {0};
    struct dp_flow f = {0};
    struct tcp_reasm_worker *w = worker(&sink, TCP_REASM_FIRST, 8U, 1U, 0U);
    assert_int_equal(push(w, &f, 0U, 99U, true, ""), TCP_REASM_OK);
    assert_int_equal(push(w, &f, 0U, 106U, false, "G"), TCP_REASM_OK);
    assert_int_equal(push(w, &f, 0U, 102U, false, "CD"), TCP_REASM_OK);
    assert_int_equal(push(w, &f, 0U, 102U, false, "CD"), TCP_REASM_OK);
    assert_int_equal(push(w, &f, 0U, 100U, false, "AB"), TCP_REASM_OK);
    expect(&sink, TCP_REASM_STREAM, 0U, "ABCD");
    assert_int_equal(push(w, &f, 0U, 102U, false, "CDEF"), TCP_REASM_OK);
    assert_int_equal(push(w, &f, 0U, 100U, false, "AB"), TCP_REASM_OK);
    expect(&sink, TCP_REASM_STREAM, 0U, "ABCDEFG");
    assert_int_equal(f.cl1.retransmits[0], 3U);
    assert_int_equal(tcp_reasm_worker_stats(w)->retransmit, 3U);
    assert_int_equal(tcp_reasm_worker_stats(w)->overlap, 1U);
    assert_int_equal(sink.alerts, 0U);
    f.cl1.retransmits[0] = UINT16_MAX;
    f.cl1.out_of_order[0] = UINT16_MAX;
    assert_int_equal(push(w, &f, 0U, 100U, false, "A"), TCP_REASM_OK);
    assert_int_equal(push(w, &f, 0U, 110U, false, "K"), TCP_REASM_OK);
    assert_int_equal(f.cl1.retransmits[0], UINT16_MAX);
    assert_int_equal(f.cl1.out_of_order[0], UINT16_MAX);
    close_flow(w, &f);
}

static void test_policies(void **state)
{
    (void)state;
    const char *expected_earlier[] = {"abcXYZ", "abcdYZ", "abcdYZ", "abcdYZ", "abcXYZ"};
    const char *expected_equal[] = {"abXYZf", "abcdef", "abXYZf", "abcdef", "abXYZf"};
    const char *expected_later[] = {"abWXYZ", "abWdeZ", "abWXYZ", "abWXYZ", "abWXYZ"};
    for (unsigned policy = TCP_REASM_FIRST; policy <= TCP_REASM_WINDOWS; ++policy) {
        for (unsigned variant = 0; variant < 3U; ++variant) {
            struct sink sink = {0};
            struct dp_flow f = {0};
            struct tcp_reasm_worker *w = worker(&sink, (enum tcp_reasm_policy)policy, 8U, 1U, 0U);
            assert_int_equal(push(w, &f, 0U, 99U, true, ""), TCP_REASM_OK);
            if (variant == 0U) {
                assert_int_equal(push(w, &f, 0U, 103U, false, "XYZ"), TCP_REASM_OK);
                assert_int_equal(push(w, &f, 0U, 102U, false, "cd"), TCP_REASM_OK);
                assert_int_equal(sink.alert_seq, 103U);
                assert_int_equal(sink.alert_len, 1U);
            } else if (variant == 1U) {
                assert_int_equal(push(w, &f, 0U, 102U, false, "XYZ"), TCP_REASM_OK);
                assert_int_equal(push(w, &f, 0U, 102U, false, "cdef"), TCP_REASM_OK);
                assert_int_equal(sink.alert_seq, 102U);
                assert_int_equal(sink.alert_len, 3U);
            } else {
                assert_int_equal(push(w, &f, 0U, 102U, false, "WXYZ"), TCP_REASM_OK);
                assert_int_equal(push(w, &f, 0U, 103U, false, "de"), TCP_REASM_OK);
                assert_int_equal(sink.alert_seq, 103U);
                assert_int_equal(sink.alert_len, 2U);
            }
            expect(&sink, TCP_REASM_STREAM, 0U, "");
            assert_int_equal(push(w, &f, 0U, 100U, false, "ab"), TCP_REASM_OK);
            const char *expected = variant == 0U   ? expected_earlier[policy]
                                   : variant == 1U ? expected_equal[policy]
                                                   : expected_later[policy];
            expect(&sink, TCP_REASM_STREAM, 0U, expected);
            assert_int_equal(tcp_reasm_worker_stats(w)->overlap_inconsistent, 1U);
            assert_int_equal(sink.alerts, 1U);
            assert_int_equal(sink.alert_dir, 0U);
            close_flow(w, &f);
        }
    }
}

static void test_multi_overlap(void **state)
{
    (void)state;
    for (unsigned policy = TCP_REASM_FIRST; policy <= TCP_REASM_LAST; ++policy) {
        struct sink sink = {0};
        struct dp_flow f = {0};
        struct tcp_reasm_worker *w = worker(&sink, (enum tcp_reasm_policy)policy, 8U, 1U, 0U);
        assert_int_equal(push(w, &f, 0U, 99U, true, ""), TCP_REASM_OK);
        assert_int_equal(push(w, &f, 0U, 101U, false, "BC"), TCP_REASM_OK);
        assert_int_equal(push(w, &f, 0U, 104U, false, "EF"), TCP_REASM_OK);
        assert_int_equal(push(w, &f, 0U, 107U, false, "HI"), TCP_REASM_OK);
        assert_int_equal(push(w, &f, 0U, 102U, false, "cdefgh"), TCP_REASM_OK);
        assert_int_equal(push(w, &f, 0U, 100U, false, "A"), TCP_REASM_OK);
        expect(&sink, TCP_REASM_STREAM, 0U, policy == TCP_REASM_FIRST ? "ABCdEFgHI" : "ABcdefghI");
        assert_int_equal(sink.alerts, 1U);
        close_flow(w, &f);
    }
}

static void test_wrap_and_scatter(void **state)
{
    (void)state;
    struct sink sink = {0};
    struct dp_flow f = {0};
    struct tcp_reasm_worker *w = worker(&sink, TCP_REASM_LAST, 8U, 1U, 0U);
    assert_int_equal(push(w, &f, 0U, UINT32_MAX - 2U, true, "A"), TCP_REASM_OK);
    struct rte_mbuf *first = packet("#DE");
    struct rte_mbuf *last = packet("FG#");
    assert_int_equal(rte_pktmbuf_chain(first, last), 0);
    assert_int_equal(tcp_reasm_push(w, &f, 0U, first, 1U, false, 1U, 4U), TCP_REASM_OK);
    assert_int_equal(rte_mbuf_refcnt_read(first), 2U);
    assert_int_equal(rte_mbuf_refcnt_read(last), 2U);
    rte_pktmbuf_free(first);
    assert_int_equal(push(w, &f, 0U, 2U, false, "EF"), TCP_REASM_OK);
    assert_int_equal(rte_mbuf_refcnt_read(first), 2U);
    assert_int_equal(rte_mbuf_refcnt_read(last), 2U);
    assert_int_equal(push(w, &f, 0U, UINT32_MAX, false, "BC"), TCP_REASM_OK);
    expect(&sink, TCP_REASM_STREAM, 0U, "ABCDEFG");
    assert_int_equal(sink.alerts, 0U);
    assert_int_equal(f.cl1.retransmits[0], 1U);
    assert_true(rte_mempool_full(pool));
    close_flow(w, &f);
}

static void test_bypass_limits(void **state)
{
    (void)state;
    for (unsigned variant = 0; variant < 2U; ++variant) {
        struct sink sink = {0};
        struct dp_flow f = {0};
        struct dp_flow unavailable = {0};
        struct tcp_reasm_worker *w =
            worker(&sink, TCP_REASM_FIRST, variant == 0U ? 1U : 8U, 1U, (uint16_t)variant);
        assert_int_equal(push(w, &f, 0U, 99U, true, ""), TCP_REASM_OK);
        assert_int_equal(push(w, &f, 0U, 102U, false, "C"), TCP_REASM_OK);
        assert_int_equal(push(w, &f, 0U, 104U, false, "E"), TCP_REASM_BYPASS);
        assert_true(rte_mempool_full(pool));
        assert_int_equal(push(w, &f, 0U, 100U, false, "AB"), TCP_REASM_BYPASS);
        assert_int_equal(push(w, &f, 1U, 400U, false, "ok"), TCP_REASM_OK);
        expect(&sink, TCP_REASM_PACKET, 0U, "EAB");
        expect(&sink, TCP_REASM_STREAM, 0U, "");
        expect(&sink, TCP_REASM_STREAM, 1U, "ok");
        assert_int_equal(push(w, &unavailable, 1U, 99U, false, "no"), TCP_REASM_BYPASS);
        assert_true(tcp_reasm_release(w, &f));
        assert_int_equal(push(w, &unavailable, 1U, 101U, false, "!"), TCP_REASM_BYPASS);
        expect(&sink, TCP_REASM_PACKET, 1U, "no!");
        assert_int_equal(tcp_reasm_worker_stats(w)->state_pool_exhausted, 1U);
        assert_int_equal(tcp_reasm_worker_stats(w)->seg_pool_exhausted, variant == 0U);
        assert_int_equal(tcp_reasm_worker_stats(w)->direction_limit, variant == 1U);
        close_flow(w, &unavailable);
    }
}

static void test_gap_fill_with_full_seg_pool(void **state)
{
    (void)state;
    const struct {
        enum tcp_reasm_policy policy;
        const char *cached;
        const char *stream;
        const char *continued;
    } cases[] = {
        {TCP_REASM_FIRST, "F", "ABCDEFG", "ABCDEFG!"},
        {TCP_REASM_FIRST, "FHH", "ABCDEFHH", "ABCDEFHH!"},
        {TCP_REASM_LAST, "FHH", "ABCxEyGH", "ABCxEyGH!"},
    };
    for (unsigned i = 0; i < RTE_DIM(cases); ++i) {
        struct sink sink = {0};
        struct dp_flow f = {0};
        struct tcp_reasm_worker *w = worker(&sink, cases[i].policy, 2U, 1U, 0U);
        assert_int_equal(push(w, &f, 0U, 100U, false, "A"), TCP_REASM_OK);
        assert_int_equal(push(w, &f, 0U, 103U, false, "D"), TCP_REASM_OK);
        assert_int_equal(push(w, &f, 0U, 105U, false, cases[i].cached), TCP_REASM_OK);
        expect(&sink, TCP_REASM_STREAM, 0U, "A");

        assert_int_equal(push(w, &f, 0U, 100U, false, "ABCxEyG"), TCP_REASM_OK);
        expect(&sink, TCP_REASM_STREAM, 0U, cases[i].stream);
        assert_int_equal(push(w, &f, 0U, 100U + (uint32_t)strlen(cases[i].stream), false, "!"),
                         TCP_REASM_OK);
        expect(&sink, TCP_REASM_STREAM, 0U, cases[i].continued);
        expect(&sink, TCP_REASM_PACKET, 0U, "");
        assert_int_equal(tcp_reasm_worker_stats(w)->seg_pool_exhausted, 0U);
        assert_int_equal(tcp_reasm_worker_stats(w)->overlap, 1U);
        assert_int_equal(f.cl1.retransmits[0], 1U);
        assert_int_equal(sink.alerts, 1U);
        assert_int_equal(sink.alert_seq, 103U);
        close_flow(w, &f);
    }
}

static void test_invalid(void **state)
{
    (void)state;
    struct sink sink = {0};
    struct dp_flow f = {0};
    struct tcp_reasm_worker *w = worker(&sink, TCP_REASM_FIRST, 8U, 1U, 0U);
    struct rte_mbuf *m = packet("ab");
    assert_int_equal(tcp_reasm_push(w, &f, 2U, m, 100U, false, 0U, 1U), TCP_REASM_INVALID);
    assert_int_equal(tcp_reasm_push(w, &f, 0U, m, 100U, false, 1U, 2U), TCP_REASM_INVALID);
    m->next = m;
    assert_int_equal(tcp_reasm_push(w, &f, 0U, m, 100U, false, 0U, 2U), TCP_REASM_INVALID);
    m->next = NULL;
    assert_null(f.cl1.reassembly_handle);
    assert_int_equal(push(w, &f, 0U, 99U, true, ""), TCP_REASM_OK);
    assert_int_equal(tcp_reasm_push(w, &f, 0U, m, 100U + UINT32_C(0x80000000), false, 0U, 1U),
                     TCP_REASM_INVALID);
    assert_int_equal(tcp_reasm_push(w, &f, 0U, m, 99U + UINT32_C(0x80000000), false, 0U, 2U),
                     TCP_REASM_INVALID);
    rte_mbuf_refcnt_set(m, UINT16_MAX);
    assert_int_equal(tcp_reasm_push(w, &f, 0U, m, 105U, false, 0U, 2U), TCP_REASM_BYPASS);
    assert_int_equal(rte_mbuf_refcnt_read(m), UINT16_MAX);
    assert_int_equal(tcp_reasm_worker_stats(w)->ref_limit, 1U);
    rte_mbuf_refcnt_set(m, 1U);
    rte_pktmbuf_free(m);
    expect(&sink, TCP_REASM_PACKET, 0U, "ab");
    expect(&sink, TCP_REASM_STREAM, 0U, "");
    assert_false(tcp_reasm_detect_buf(NULL, 1U, NULL, 0U));
    assert_null(tcp_reasm_worker_create(NULL, NULL));
    close_flow(w, &f);
}

static void test_stage(void **opaque)
{
    (void)opaque;
    struct sink sink = {0};
    struct dp_flow f = {0};
    struct tcp_reasm_worker *w = worker(&sink, TCP_REASM_FIRST, 8U, 1U, 0U);
    struct tcp_reasm_stage_state state = {.worker = w};
    struct dp_stage_ctx ctx = {.user_data = &state};
    struct rte_mbuf *m = packet(".................");
    struct rte_mbuf *tail = packet("...............");
    uint8_t *tcp_a = rte_pktmbuf_mtod_offset(m, uint8_t *, 7U);
    uint8_t *tcp_b = rte_pktmbuf_mtod(tail, uint8_t *);
    memset(tcp_a, 0, 10U);
    memset(tcp_b, 0, 15U);
    tcp_a[7] = 99U;
    tcp_b[2] = 0x60U;
    tcp_b[3] = RTE_TCP_SYN_FLAG;
    tcp_b[14] = 'a';
    assert_int_equal(rte_pktmbuf_chain(m, tail), 0);
    struct pkt_meta *meta = pkt_meta_from_mbuf(m);
    pkt_meta_init(meta);
    meta->key.l4_proto = IPPROTO_TCP;
    meta->offsets.inner_l4 = 7U;
    meta->offsets.outer_l4 = 2U;
    meta->payload_offset = 31U;
    meta->payload_length = 1U;
    struct rte_mbuf *batch[] = {m};
    uint8_t next[] = {DP_NEXT_DROP};
    assert_int_equal(dp_tcp_reasm_stage.process(&ctx, batch, 1U, next), 1U);
    assert_int_equal(next[0], DP_NEXT_CONTINUE);
    assert_null(f.cl1.reassembly_handle);
    meta->flow = &f;
    meta->key.l4_proto = IPPROTO_UDP;
    assert_int_equal(dp_tcp_reasm_stage.process(&ctx, batch, 1U, next), 1U);
    assert_null(f.cl1.reassembly_handle);
    meta->key.l4_proto = IPPROTO_TCP;
    meta->flags = PKT_META_F_FRAGMENT;
    assert_int_equal(dp_tcp_reasm_stage.process(&ctx, batch, 1U, next), 1U);
    assert_null(f.cl1.reassembly_handle);
    meta->flags = 0U;
    ++meta->payload_offset;
    assert_int_equal(dp_tcp_reasm_stage.process(&ctx, batch, 1U, next), 1U);
    assert_int_equal(next[0], DP_NEXT_CONTINUE);
    assert_int_equal(state.invalid, 1U);
    assert_null(f.cl1.reassembly_handle);
    --meta->payload_offset;
    assert_int_equal(dp_tcp_reasm_stage.process(&ctx, batch, 1U, next), 1U);
    expect(&sink, TCP_REASM_STREAM, 0U, "a");
    tcp_a[7] = 101U;
    tcp_b[3] = RTE_TCP_FIN_FLAG;
    tcp_b[14] = 'b';
    assert_int_equal(dp_tcp_reasm_stage.process(&ctx, batch, 1U, next), 1U);
    tcp_b[3] = RTE_TCP_RST_FLAG;
    meta->payload_length = 0U;
    assert_int_equal(dp_tcp_reasm_stage.process(&ctx, batch, 1U, next), 1U);
    expect(&sink, TCP_REASM_STREAM, 0U, "ab");
    assert_int_equal(state.fin, 1U);
    assert_int_equal(state.rst, 1U);
    assert_int_equal(state.invalid, 1U);
    rte_pktmbuf_free(m);
    close_flow(w, &f);
}

static void test_gap_timeout_and_callback(void **state)
{
    (void)state;
    struct tcp_reasm_config def;
    tcp_reasm_config_default(&def, 1000U);
    assert_int_equal(def.flow_max_bytes, DP_MEMPOOL_MAX_FLOW_BYTES);
    assert_int_equal(def.global_max_bytes, DP_MEMPOOL_MAX_REASSEMBLY_BYTES);
    assert_int_equal(def.gap_timeout_tsc, 2000U);
    assert_int_equal(def.direction_capacity, TCP_REASM_MAX_SEGS_PER_DIR);

    struct sink sink = {0};
    struct dp_flow f = {0};
    struct tcp_reasm_config config = {
        .segment_capacity = 16U,
        .state_capacity = 4U,
        .policy = TCP_REASM_FIRST,
        .socket_id = SOCKET_ID_ANY,
        .gap_timeout_tsc = 100U,
    };
    const struct tcp_reasm_output output = {
        .deliver = deliver,
        .inconsistent = alert,
        .opaque = &sink,
        .gap = gap_cb,
    };
    struct tcp_reasm_worker *w = tcp_reasm_worker_create(&config, &output);
    assert_non_null(w);

    assert_int_equal(push_ts(w, &f, 0U, 100U, false, "AB", 1000U), TCP_REASM_OK);
    assert_int_equal(push_ts(w, &f, 0U, 105U, false, "FG", 1000U), TCP_REASM_OK);
    assert_int_equal(tcp_reasm_worker_cached_bytes(w), 2U);
    assert_int_equal(tcp_reasm_timer(w, 1099U, 0U), 0U);
    assert_int_equal(sink.gap_count, 0U);
    expect(&sink, TCP_REASM_STREAM, 0U, "AB");

    /* 超时后先触发 gap 回调，再提交缺口后的连续流。 */
    assert_int_equal(tcp_reasm_timer(w, 1100U, 0U), 1U);
    assert_int_equal(sink.gap_count, 1U);
    assert_int_equal(sink.gaps[0].dir, 0U);
    assert_int_equal(sink.gaps[0].seq, 102U);
    assert_int_equal(sink.gaps[0].len, 3U);
    assert_int_equal(sink.gaps[0].stream_len_at_gap, 2U);
    expect(&sink, TCP_REASM_STREAM, 0U, "ABFG");
    assert_int_equal(tcp_reasm_worker_cached_bytes(w), 0U);
    assert_int_equal(tcp_reasm_worker_stats(w)->gaps, 1U);
    assert_int_equal(tcp_reasm_worker_stats(w)->gap_bytes, 3U);

    /* 连续两个缺口分别按各自到达时间超时。 */
    assert_int_equal(push_ts(w, &f, 0U, 109U, false, "JK", 1300U), TCP_REASM_OK);
    assert_int_equal(push_ts(w, &f, 0U, 114U, false, "OP", 1350U), TCP_REASM_OK);
    assert_int_equal(tcp_reasm_timer(w, 1400U, 0U), 1U);
    assert_int_equal(sink.gap_count, 2U);
    assert_int_equal(sink.gaps[1].seq, 107U);
    assert_int_equal(sink.gaps[1].len, 2U);
    assert_int_equal(sink.gaps[1].stream_len_at_gap, 4U);
    expect(&sink, TCP_REASM_STREAM, 0U, "ABFGJK");

    assert_int_equal(tcp_reasm_timer(w, 1450U, 0U), 1U);
    assert_int_equal(sink.gap_count, 3U);
    assert_int_equal(sink.gaps[2].seq, 111U);
    assert_int_equal(sink.gaps[2].len, 3U);
    assert_int_equal(sink.gaps[2].stream_len_at_gap, 6U);
    expect(&sink, TCP_REASM_STREAM, 0U, "ABFGJKOP");

    /* 序号回绕缺口与阶段 timer 预算轮询。 */
    struct dp_flow wrap = {0};
    struct dp_flow extra = {0};
    assert_int_equal(push_ts(w, &wrap, 0U, UINT32_MAX - 2U, true, "", 2000U), TCP_REASM_OK);
    assert_int_equal(push_ts(w, &wrap, 0U, 2U, false, "XY", 2000U), TCP_REASM_OK);
    assert_int_equal(push_ts(w, &extra, 1U, 10U, false, "a", 2000U), TCP_REASM_OK);
    assert_int_equal(push_ts(w, &extra, 1U, 15U, false, "z", 2000U), TCP_REASM_OK);
    struct tcp_reasm_stage_state stage_state = {.worker = w, .timer_budget = 1U};
    struct dp_stage_ctx ctx = {.user_data = &stage_state};
    dp_tcp_reasm_stage.timer(&ctx, 2100U);
    assert_int_equal(sink.gap_count, 4U);
    assert_int_equal(sink.gaps[3].seq, UINT32_MAX - 1U);
    assert_int_equal(sink.gaps[3].len, 4U);
    dp_tcp_reasm_stage.timer(&ctx, 2100U);
    assert_int_equal(sink.gap_count, 5U);
    assert_int_equal(sink.gaps[4].dir, 1U);
    assert_int_equal(sink.gaps[4].seq, 11U);
    assert_int_equal(sink.gaps[4].len, 4U);

    assert_true(tcp_reasm_release(w, &f));
    assert_true(tcp_reasm_release(w, &wrap));
    close_flow(w, &extra);
}

static void test_gap_window_and_no_callback(void **state)
{
    (void)state;
    struct sink sink = {0};
    struct dp_flow f = {0};
    struct tcp_reasm_config config = {
        .segment_capacity = 16U,
        .state_capacity = 2U,
        .policy = TCP_REASM_FIRST,
        .socket_id = SOCKET_ID_ANY,
        .gap_window_bytes = 8U,
    };
    const struct tcp_reasm_output output = {
        .deliver = deliver,
        .inconsistent = alert,
        .opaque = &sink,
        .gap = gap_cb,
    };
    struct tcp_reasm_worker *w = tcp_reasm_worker_create(&config, &output);
    assert_non_null(w);

    assert_int_equal(push(w, &f, 0U, 99U, true, ""), TCP_REASM_OK);
    assert_int_equal(push(w, &f, 0U, 103U, false, "DE"), TCP_REASM_OK);
    assert_int_equal(sink.gap_count, 0U);
    assert_int_equal(push(w, &f, 0U, 108U, false, "IJ"), TCP_REASM_OK);
    assert_int_equal(sink.gap_count, 1U);
    assert_int_equal(sink.gaps[0].seq, 100U);
    assert_int_equal(sink.gaps[0].len, 3U);
    expect(&sink, TCP_REASM_STREAM, 0U, "DE");
    close_flow(w, &f);

    /* 未提供 gap 回调时，触发缺口后不得向流式消费者继续交付不连续字节。 */
    memset(&sink, 0, sizeof(sink));
    memset(&f, 0, sizeof(f));
    config.gap_window_bytes = 0U;
    config.gap_timeout_tsc = 50U;
    const struct tcp_reasm_output no_gap = {.deliver = deliver, .opaque = &sink};
    w = tcp_reasm_worker_create(&config, &no_gap);
    assert_non_null(w);
    assert_int_equal(push_ts(w, &f, 0U, 100U, false, "AB", 100U), TCP_REASM_OK);
    assert_int_equal(push_ts(w, &f, 0U, 105U, false, "FG", 100U), TCP_REASM_OK);
    assert_int_equal(tcp_reasm_timer(w, 150U, 0U), 1U);
    expect(&sink, TCP_REASM_STREAM, 0U, "AB");
    assert_int_equal(tcp_reasm_worker_stats(w)->gaps, 1U);
    assert_int_equal(tcp_reasm_worker_stats(w)->gap_bytes, 3U);
    assert_int_equal(tcp_reasm_worker_stats(w)->degraded_flows, 1U);
    assert_int_equal(push_ts(w, &f, 0U, 107U, false, "HI", 160U), TCP_REASM_BYPASS);
    expect(&sink, TCP_REASM_STREAM, 0U, "AB");
    expect(&sink, TCP_REASM_PACKET, 0U, "HI");
    close_flow(w, &f);
}

struct mock_parser_state {
    uint32_t parsed_bytes;
    uint32_t resets;
    uint8_t last_buf[64];
    uint32_t last_len;
};

static enum proto_parse_status mock_parse(struct proto_parse_ctx *ctx, const uint8_t *data,
                                          uint32_t length, uint8_t direction)
{
    (void)direction;
    struct mock_parser_state *st = ctx->session_state;
    st->parsed_bytes += length;
    if (length <= sizeof(st->last_buf) - st->last_len) {
        memcpy(st->last_buf + st->last_len, data, length);
        st->last_len += length;
    }
    return PROTO_PARSE_OK;
}

static void mock_reset(struct proto_parse_ctx *ctx)
{
    struct mock_parser_state *st = ctx->session_state;
    ++st->resets;
    st->last_len = 0U;
}

struct parser_adapter {
    const struct proto_parser *parser;
    struct mock_parser_state state;
};

static void adapter_deliver(void *opaque, struct dp_flow *flow, uint8_t dir, const uint8_t *data,
                            uint32_t len, enum tcp_reasm_delivery mode)
{
    if (mode != TCP_REASM_STREAM) {
        return;
    }
    struct parser_adapter *ad = opaque;
    struct proto_parse_ctx ctx = {.flow = flow, .session_state = &ad->state};
    assert_int_equal(proto_parser_run(ad->parser, &ctx, data, len, dir), PROTO_PARSE_OK);
}

static void adapter_gap(void *opaque, struct dp_flow *flow, uint8_t dir, uint32_t seq, uint32_t len)
{
    (void)dir;
    (void)seq;
    (void)len;
    struct parser_adapter *ad = opaque;
    struct proto_parse_ctx ctx = {.flow = flow, .session_state = &ad->state};
    ad->parser->reset(&ctx);
}

static void test_gap_proto_parser_adapter(void **state)
{
    (void)state;
    const struct proto_parser parser = {
        .name = "mock",
        .app_proto_id = 1U,
        .parse = mock_parse,
        .reset = mock_reset,
    };
    assert_true(proto_parser_valid(&parser));
    struct parser_adapter adapter = {.parser = &parser};
    const struct tcp_reasm_config config = {
        .segment_capacity = 8U,
        .state_capacity = 1U,
        .policy = TCP_REASM_FIRST,
        .socket_id = SOCKET_ID_ANY,
        .gap_timeout_tsc = 10U,
    };
    const struct tcp_reasm_output output = {
        .deliver = adapter_deliver,
        .opaque = &adapter,
        .gap = adapter_gap,
    };
    struct tcp_reasm_worker *w = tcp_reasm_worker_create(&config, &output);
    assert_non_null(w);
    struct dp_flow f = {0};
    assert_int_equal(push_ts(w, &f, 0U, 100U, false, "GET ", 100U), TCP_REASM_OK);
    assert_int_equal(push_ts(w, &f, 0U, 110U, false, "HTTP/1.1", 100U), TCP_REASM_OK);
    assert_int_equal(adapter.state.resets, 0U);
    assert_int_equal(adapter.state.last_len, 4U);
    assert_int_equal(tcp_reasm_timer(w, 110U, 0U), 1U);
    assert_int_equal(adapter.state.resets, 1U);
    assert_int_equal(adapter.state.last_len, 8U);
    assert_memory_equal(adapter.state.last_buf, "HTTP/1.1", 8U);
    assert_int_equal(adapter.state.parsed_bytes, 12U);
    close_flow(w, &f);
}

static void test_flow_and_global_memory_limits(void **state)
{
    (void)state;
    /* 单会话字节上限：双向合并计数，超限后整会话释放并降级为逐包模式。 */
    struct sink sink = {0};
    struct dp_flow f = {0};
    struct tcp_reasm_config config = {
        .segment_capacity = 16U,
        .state_capacity = 4U,
        .policy = TCP_REASM_LAST,
        .socket_id = SOCKET_ID_ANY,
        .flow_max_bytes = 8U,
    };
    const struct tcp_reasm_output output = {
        .deliver = deliver,
        .inconsistent = alert,
        .opaque = &sink,
        .gap = gap_cb,
    };
    struct tcp_reasm_worker *w = tcp_reasm_worker_create(&config, &output);
    assert_non_null(w);

    assert_int_equal(push(w, &f, 0U, 99U, true, ""), TCP_REASM_OK);
    assert_int_equal(push(w, &f, 1U, 199U, true, ""), TCP_REASM_OK);
    assert_int_equal(push(w, &f, 0U, 101U, false, "BCDE"), TCP_REASM_OK);
    assert_int_equal(push(w, &f, 1U, 201U, false, "1234"), TCP_REASM_OK);
    assert_int_equal(tcp_reasm_worker_cached_bytes(w), 8U);

    /* 在满预算时拆分区间（TCP_REASM_LAST 覆盖中间），不应误触单会话上限。 */
    assert_int_equal(push(w, &f, 0U, 102U, false, "xy"), TCP_REASM_OK);
    assert_int_equal(tcp_reasm_worker_cached_bytes(w), 8U);
    assert_int_equal(tcp_reasm_worker_stats(w)->flow_mem_limit, 0U);

    /* 再增加 1 字节乱序缓存，触发单会话上限，清空双向缓存并释放状态。 */
    assert_int_equal(push(w, &f, 0U, 110U, false, "Z"), TCP_REASM_BYPASS);
    assert_int_equal(tcp_reasm_worker_stats(w)->flow_mem_limit, 1U);
    assert_int_equal(tcp_reasm_worker_stats(w)->degraded_flows, 1U);
    assert_int_equal(tcp_reasm_worker_stats(w)->bypass_packets, 1U);
    assert_int_equal(tcp_reasm_worker_cached_bytes(w), 0U);
    assert_int_equal(tcp_reasm_worker_active_states(w), 0U);
    assert_true(rte_mempool_full(pool));

    assert_int_equal(push(w, &f, 1U, 200U, false, "0"), TCP_REASM_BYPASS);
    assert_int_equal(tcp_reasm_worker_stats(w)->bypass_packets, 2U);
    expect(&sink, TCP_REASM_PACKET, 0U, "Z");
    expect(&sink, TCP_REASM_PACKET, 1U, "0");
    close_flow(w, &f);

    /* 跨 Worker 共享全局字节预算（原子计数）。 */
    struct tcp_reasm_budget budget;
    assert_true(tcp_reasm_budget_init(&budget, 10U));
    struct sink s1 = {0};
    struct sink s2 = {0};
    struct tcp_reasm_config c1 = {
        .segment_capacity = 8U,
        .state_capacity = 2U,
        .policy = TCP_REASM_FIRST,
        .socket_id = SOCKET_ID_ANY,
        .flow_max_bytes = 64U,
        .global_budget = &budget,
    };
    const struct tcp_reasm_output o1 = {.deliver = deliver, .opaque = &s1, .gap = gap_cb};
    const struct tcp_reasm_output o2 = {.deliver = deliver, .opaque = &s2, .gap = gap_cb};
    struct tcp_reasm_worker *w1 = tcp_reasm_worker_create(&c1, &o1);
    struct tcp_reasm_worker *w2 = tcp_reasm_worker_create(&c1, &o2);
    assert_non_null(w1);
    assert_non_null(w2);

    struct dp_flow fa = {0};
    struct dp_flow fb = {0};
    assert_int_equal(push(w1, &fa, 0U, 99U, true, ""), TCP_REASM_OK);
    assert_int_equal(push(w1, &fa, 0U, 102U, false, "123456"), TCP_REASM_OK);
    assert_int_equal(tcp_reasm_budget_used(&budget), 6U);

    assert_int_equal(push(w2, &fb, 0U, 199U, true, ""), TCP_REASM_OK);
    assert_int_equal(push(w2, &fb, 0U, 202U, false, "ABCDE"), TCP_REASM_BYPASS);
    assert_int_equal(tcp_reasm_worker_stats(w2)->global_mem_limit, 1U);
    assert_int_equal(tcp_reasm_worker_stats(w2)->degraded_flows, 1U);
    assert_int_equal(tcp_reasm_worker_stats(w2)->bypass_packets, 1U);
    assert_int_equal(tcp_reasm_budget_used(&budget), 6U);
    expect(&s2, TCP_REASM_PACKET, 0U, "ABCDE");

    /* Worker 1 的流不受影响，正常补齐交付并释放全局预算。 */
    assert_int_equal(push(w1, &fa, 0U, 100U, false, "00"), TCP_REASM_OK);
    expect(&s1, TCP_REASM_STREAM, 0U, "00123456");
    assert_int_equal(tcp_reasm_budget_used(&budget), 0U);
    assert_true(tcp_reasm_release(w1, &fa));
    assert_true(tcp_reasm_release(w2, &fb));
    assert_true(tcp_reasm_worker_destroy(w1));
    assert_true(tcp_reasm_worker_destroy(w2));
    assert_true(rte_mempool_full(pool));
}

static void test_inspect_depth_and_state_release(void **state)
{
    (void)state;
    struct sink sink = {0};
    struct dp_flow f = {0};
    struct tcp_reasm_config config = {
        .segment_capacity = 16U,
        .state_capacity = 2U,
        .policy = TCP_REASM_FIRST,
        .socket_id = SOCKET_ID_ANY,
        .gap_timeout_tsc = 50U,
        .inspect_depth_bytes = 10U,
    };
    const struct tcp_reasm_output output = {
        .deliver = deliver,
        .inconsistent = alert,
        .opaque = &sink,
        .gap = gap_cb,
    };
    struct tcp_reasm_worker *w = tcp_reasm_worker_create(&config, &output);
    assert_non_null(w);

    /* 快路径触发检测深度：精确截断到 10 字节并立即释放状态与另一方向缓存。 */
    assert_int_equal(push_ts(w, &f, 0U, 100U, false, "ABCDEF", 100U), TCP_REASM_OK);
    assert_int_equal(push_ts(w, &f, 1U, 200U, true, "", 100U), TCP_REASM_OK);
    assert_int_equal(push_ts(w, &f, 1U, 205U, false, "1234", 100U), TCP_REASM_OK);
    assert_int_equal(tcp_reasm_worker_active_states(w), 1U);
    assert_int_equal(tcp_reasm_worker_cached_bytes(w), 4U);

    assert_int_equal(push_ts(w, &f, 0U, 106U, false, "GHIJKL", 100U), TCP_REASM_OK);
    expect(&sink, TCP_REASM_STREAM, 0U, "ABCDEFGHIJ");
    expect(&sink, TCP_REASM_PACKET, 0U, "");
    assert_int_equal(tcp_reasm_worker_active_states(w), 0U);
    assert_int_equal(tcp_reasm_worker_cached_bytes(w), 0U);
    assert_int_equal(tcp_reasm_worker_stats(w)->depth_reached, 1U);
    assert_true(rte_mempool_full(pool));

    /* 达限后的后续包直接跳过重组与流式交付。 */
    assert_int_equal(push_ts(w, &f, 0U, 112U, false, "MNOP", 100U), TCP_REASM_DEPTH_DONE);
    assert_int_equal(push_ts(w, &f, 1U, 201U, false, "0000", 100U), TCP_REASM_DEPTH_DONE);
    assert_int_equal(tcp_reasm_worker_stats(w)->depth_skipped, 2U);
    expect(&sink, TCP_REASM_STREAM, 0U, "ABCDEFGHIJ");
    expect(&sink, TCP_REASM_STREAM, 1U, "");
    expect(&sink, TCP_REASM_PACKET, 0U, "");

    /* 在 timer 跳过缺口后排空缓存时达到检测深度，同样释放状态。 */
    struct dp_flow f2 = {0};
    memset(&sink, 0, sizeof(sink));
    assert_int_equal(push_ts(w, &f2, 0U, 500U, false, "123456", 200U), TCP_REASM_OK);
    assert_int_equal(push_ts(w, &f2, 0U, 510U, false, "ABCDEFGH", 200U), TCP_REASM_OK);
    assert_int_equal(tcp_reasm_timer(w, 250U, 0U), 1U);
    expect(&sink, TCP_REASM_STREAM, 0U, "123456ABCD");
    assert_int_equal(tcp_reasm_worker_active_states(w), 0U);
    assert_int_equal(tcp_reasm_worker_cached_bytes(w), 0U);
    assert_int_equal(tcp_reasm_worker_stats(w)->depth_reached, 2U);
    assert_int_equal(push_ts(w, &f2, 0U, 518U, false, "ZZ", 260U), TCP_REASM_DEPTH_DONE);

    assert_true(tcp_reasm_release(w, &f));
    close_flow(w, &f2);
}

static void test_part2_config_validation(void **state)
{
    (void)state;
    struct tcp_reasm_budget b;
    assert_false(tcp_reasm_budget_init(NULL, 1024U));
    assert_false(tcp_reasm_budget_init(&b, 0U));
    assert_false(tcp_reasm_budget_init(&b, DP_MEMPOOL_MAX_REASSEMBLY_BYTES + 1U));
    assert_int_equal(tcp_reasm_budget_used(NULL), 0U);
    assert_int_equal(tcp_reasm_worker_cached_bytes(NULL), 0U);
    assert_int_equal(tcp_reasm_worker_active_states(NULL), 0U);
    assert_int_equal(tcp_reasm_timer(NULL, 100U, 0U), 0U);

    struct sink sink = {0};
    const struct tcp_reasm_output output = {.deliver = deliver, .opaque = &sink};
    struct tcp_reasm_config bad = {
        .segment_capacity = 8U,
        .state_capacity = 1U,
        .socket_id = SOCKET_ID_ANY,
        .flow_max_bytes = DP_MEMPOOL_MAX_FLOW_BYTES + 1U,
    };
    assert_null(tcp_reasm_worker_create(&bad, &output));
    bad.flow_max_bytes = 0U;
    bad.global_max_bytes = DP_MEMPOOL_MAX_REASSEMBLY_BYTES + 1U;
    assert_null(tcp_reasm_worker_create(&bad, &output));
}

int main(void)
{
    int cpu = sched_getcpu();
    if (cpu < 0) {
        return 1;
    }
    char cores[32];
    (void)snprintf(cores, sizeof(cores), "0@%d", cpu);
    char *argv[] = {"test-tcp-reasm", "--lcores",       cores,           "--no-huge", "--no-pci",
                    "--no-shconf",    "--no-telemetry", "--log-level=3", NULL};
    if (rte_eal_init((int)(sizeof(argv) / sizeof(argv[0]) - 1U), argv) < 0) {
        return 1;
    }
    pool = rte_pktmbuf_pool_create("tcp_reasm_test", 63U, 0U, PKT_META_PRIV_SIZE,
                                   RTE_MBUF_DEFAULT_BUF_SIZE, SOCKET_ID_ANY);
    if (pool == NULL) {
        (void)rte_eal_cleanup();
        return 1;
    }
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_fast_duplex),
        cmocka_unit_test(test_reorder_and_retransmit),
        cmocka_unit_test(test_policies),
        cmocka_unit_test(test_multi_overlap),
        cmocka_unit_test(test_wrap_and_scatter),
        cmocka_unit_test(test_bypass_limits),
        cmocka_unit_test(test_gap_fill_with_full_seg_pool),
        cmocka_unit_test(test_invalid),
        cmocka_unit_test(test_stage),
        cmocka_unit_test(test_gap_timeout_and_callback),
        cmocka_unit_test(test_gap_window_and_no_callback),
        cmocka_unit_test(test_gap_proto_parser_adapter),
        cmocka_unit_test(test_flow_and_global_memory_limits),
        cmocka_unit_test(test_inspect_depth_and_state_release),
        cmocka_unit_test(test_part2_config_validation),
    };
    int result = cmocka_run_group_tests(tests, NULL, NULL);
    rte_mempool_free(pool);
    (void)rte_eal_cleanup();
    return result;
}
