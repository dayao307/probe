#define _GNU_SOURCE

#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <string.h>

#include <cmocka.h>
#include <rte_malloc.h>

#include "dp_reclaim.h"
#include "test_support.h"

static struct dp_flow *send_meta(struct flow_worker *worker, struct pkt_meta *meta)
{
    const uint32_t bytes = 64U;

    flow_worker_process(worker, &meta, &bytes, 1U);
    return meta->flow;
}

static void teardown(struct flow_worker *worker)
{
    flow_worker_flush(worker);
    assert_true(flow_worker_destroy(worker));
}

static void normalize(void **state)
{
    struct pkt_flow_key first = {.ip_version = 6U, .l4_proto = 17U, .reserved = {1U, 2U}};
    struct pkt_flow_key reversed;
    struct pkt_flow_key key1;
    struct pkt_flow_key key2;
    uint8_t direction;

    (void)state;
    first.address.ipv6.src[15] = 1U;
    first.address.ipv6.dst[15] = 1U;
    first.src_port = rte_cpu_to_be_16(256U);
    first.dst_port = rte_cpu_to_be_16(1U);
    reversed = first;
    reversed.src_port = first.dst_port;
    reversed.dst_port = first.src_port;
    assert_true(flow_key_normalize(&first, &key1, &direction));
    assert_int_equal(direction, 1U);
    assert_true(flow_key_normalize(&reversed, &key2, &direction));
    assert_int_equal(direction, 0U);
    assert_memory_equal(&key1, &key2, sizeof(key1));
    assert_int_equal(key2.reserved[0], 0U);
    first.ip_version = 5U;
    assert_false(flow_key_normalize(&first, &key1, &direction));
    assert_false(flow_key_normalize(NULL, &key1, &direction));
}

static void burst_eviction(void **state)
{
    struct flow_worker_params params = flow_test_params(2U);
    struct flow_worker *worker = flow_worker_create("flow-burst", &params);
    struct pkt_meta a = {0};
    struct pkt_meta b = {0};
    struct pkt_meta c = {0};
    struct pkt_meta d = {0};
    struct pkt_meta *metas[] = {&a, &b, &c};
    const uint32_t lengths[] = {60U, 70U, 80U};
    struct dp_flow *original;

    (void)state;
    assert_non_null(worker);
    flow_test_meta(&a, 1U, 10U, true);
    flow_test_meta(&b, 1U, 10U, false);
    flow_test_meta(&c, 2U, 10U, false);
    flow_worker_process(worker, metas, lengths, 3U);
    assert_int_equal(flow_worker_stats(worker)->created, 2U);
    assert_ptr_equal(a.flow, b.flow);
    assert_int_equal(a.direction, PKT_DIR_C2S);
    assert_int_equal(b.direction, PKT_DIR_S2C);
    assert_int_equal(dp_flow_counter48_load(a.flow->cl0.bytes[PKT_DIR_C2S]), 60U);
    assert_int_equal(dp_flow_counter48_load(a.flow->cl0.bytes[PKT_DIR_S2C]), 70U);
    original = a.flow;

    flow_test_meta(&a, 3U, 11U, false);
    flow_test_meta(&b, 1U, 11U, true);
    flow_test_meta(&c, 4U, 11U, false);
    flow_worker_process(worker, metas, lengths, 3U);
    assert_non_null(a.flow);
    assert_ptr_equal(b.flow, original);
    assert_null(c.flow);
    assert_int_equal(flow_worker_stats(worker)->evicted, 1U);
    assert_int_equal(flow_worker_stats(worker)->not_created_full, 1U);
    assert_false(flow_worker_destroy(worker));
    flow_test_meta(&d, 2U, 12U, false);
    assert_non_null(send_meta(worker, &d));
    assert_int_equal(flow_worker_stats(worker)->evicted, 2U);
    flow_worker_flush(worker);
    flow_worker_flush(worker);
    assert_int_equal(flow_worker_stats(worker)->flushed, 2U);
    assert_true(flow_worker_destroy(worker));
}

static void aging(void **state)
{
    struct flow_worker_params params = flow_test_params(8U);
    struct flow_worker *worker = flow_worker_create("flow-wheel", &params);
    struct pkt_meta udp = {0};
    struct pkt_meta icmp = {0};
    struct pkt_meta tcp = {0};
    struct pkt_meta other = {0};
    struct dp_flow *busy;

    (void)state;
    assert_non_null(worker);
    flow_test_meta(&udp, 1U, 62U, false);
    udp.key.l4_proto = 17U;
    flow_test_meta(&icmp, 2U, 62U, false);
    icmp.key.l4_proto = 1U;
    flow_test_meta(&tcp, 3U, 62U, false);
    flow_test_meta(&other, 4U, 62U, false);
    other.key.l4_proto = 47U;
    busy = send_meta(worker, &udp);
    assert_true(dp_flow_inflight_acquire(busy));
    assert_non_null(send_meta(worker, &icmp));
    assert_non_null(send_meta(worker, &tcp));
    assert_non_null(send_meta(worker, &other));
    flow_worker_tick(worker, 67U, 32U);
    assert_int_equal(flow_worker_stats(worker)->expired, 1U);
    assert_true(dp_flow_inflight_release(busy));
    flow_worker_tick(worker, 68U, 1U);
    assert_int_equal(flow_worker_stats(worker)->expired, 2U);
    tcp.timestamp_tsc = 180U;
    assert_non_null(send_meta(worker, &tcp));
    flow_worker_tick(worker, 200U, 256U);
    assert_int_equal(flow_worker_stats(worker)->active, 2U);
    flow_worker_tick(worker, 300U, 256U);
    assert_int_equal(flow_worker_stats(worker)->expired, 3U);
    flow_worker_tick(worker, 3662U, 4096U);
    assert_int_equal(flow_worker_stats(worker)->expired, 4U);
    teardown(worker);
}

static void expired_hash_hit(void **state)
{
    struct flow_worker_params params = flow_test_params(4U);
    struct flow_worker *worker;
    struct pkt_meta a = {0};
    struct pkt_meta b = {0};
    struct pkt_meta *metas[] = {&a, &b};
    const uint32_t lengths[] = {64U, 64U};
    struct dp_flow *old;

    (void)state;
    params.tcp_timeout = FLOW_TIMEOUT_MAX;
    worker = flow_worker_create("flow-expired-hit", &params);
    assert_non_null(worker);
    flow_test_meta(&a, 1U, 10U, false);
    old = send_meta(worker, &a);
    assert_non_null(old);
    a.timestamp_tsc = 3610U;
    flow_test_meta(&b, 1U, 3610U, true);
    assert_true(dp_flow_inflight_acquire(old));
    flow_worker_process(worker, metas, lengths, 2U);
    assert_null(a.flow);
    assert_null(b.flow);
    assert_int_equal(old->cl0.last_tsc, 10U);
    assert_int_equal(flow_worker_stats(worker)->not_created_expired_busy, 2U);
    assert_true(dp_flow_inflight_release(old));

    flow_worker_process(worker, metas, lengths, 2U);
    assert_non_null(a.flow);
    assert_ptr_equal(b.flow, a.flow);
    assert_int_equal(b.direction, PKT_DIR_S2C);
    assert_int_equal(a.flow != NULL ? a.flow->cl0.first_tsc : 0U, 3610U);
    assert_int_equal(flow_worker_stats(worker)->created, 2U);
    assert_int_equal(flow_worker_stats(worker)->expired, 1U);
    teardown(worker);
}

static void burst_crosses_deadline(void **state)
{
    struct flow_worker_params params = flow_test_params(4U);
    struct flow_worker *worker = flow_worker_create("flow-cross-deadline", &params);
    struct pkt_meta a = {0};
    struct pkt_meta b = {0};
    struct pkt_meta *metas[] = {&a, &b};
    const uint32_t lengths[] = {64U, 64U};
    struct dp_flow *original;

    (void)state;
    assert_non_null(worker);
    flow_test_meta(&a, 1U, 100U, false);
    flow_test_meta(&b, 1U, 103U, true);
    a.key.l4_proto = 17U;
    b.key.l4_proto = 17U;
    original = send_meta(worker, &a);
    assert_non_null(original);
    a.timestamp_tsc = 102U;
    flow_worker_process(worker, metas, lengths, 2U);
    assert_ptr_equal(a.flow, original);
    assert_ptr_equal(b.flow, original);
    assert_int_equal(original->cl0.first_tsc, 100U);
    assert_int_equal(original->cl0.last_tsc, 103U);
    assert_int_equal(flow_worker_stats(worker)->created, 1U);
    assert_int_equal(flow_worker_stats(worker)->expired, 0U);

    a.timestamp_tsc = 105U;
    b.timestamp_tsc = 108U;
    flow_worker_process(worker, metas, lengths, 2U);
    assert_ptr_equal(a.flow, original);
    assert_null(b.flow);
    assert_int_equal(original->cl0.last_tsc, 105U);
    assert_int_equal(flow_worker_stats(worker)->not_created_expired_busy, 1U);
    assert_non_null(send_meta(worker, &b));
    assert_int_equal(b.flow->cl0.first_tsc, 108U);
    assert_int_equal(flow_worker_stats(worker)->expired, 1U);
    teardown(worker);
}

static void full_burst_ages_before_eviction(void **state)
{
    struct flow_worker_params params = flow_test_params(3U);
    struct flow_worker *worker = flow_worker_create("flow-full-burst", &params);
    struct pkt_meta tcp = {0};
    struct pkt_meta udp = {0};
    struct pkt_meta early = {0};
    struct pkt_meta fresh = {0};
    struct pkt_meta *metas[] = {&early, &fresh};
    const uint32_t lengths[] = {64U, 64U};
    struct dp_flow *active;

    (void)state;
    assert_non_null(worker);
    flow_test_meta(&tcp, 1U, 100U, false);
    active = send_meta(worker, &tcp);
    assert_non_null(active);
    flow_test_meta(&udp, 2U, 101U, false);
    udp.key.l4_proto = 17U;
    assert_non_null(send_meta(worker, &udp));
    flow_test_meta(&early, 3U, 101U, false);
    assert_non_null(send_meta(worker, &early));

    early.timestamp_tsc = 102U;
    flow_test_meta(&fresh, 4U, 104U, false);
    flow_worker_process(worker, metas, lengths, 2U);
    assert_non_null(early.flow);
    assert_non_null(fresh.flow);
    assert_int_equal(flow_worker_stats(worker)->expired, 1U);
    assert_int_equal(flow_worker_stats(worker)->evicted, 0U);
    tcp.timestamp_tsc = 104U;
    assert_ptr_equal(send_meta(worker, &tcp), active);
    assert_int_equal(active->cl0.first_tsc, 100U);
    teardown(worker);
}

static void rate_limit(void **state)
{
    struct flow_worker_params params = flow_test_params(16U);
    struct pkt_meta meta = {0};
    struct flow_worker *worker;

    (void)state;
    params.source_rate = 1U;
    params.source_burst = 2U;
    params.source_buckets = 1U;
    worker = flow_worker_create("flow-source", &params);
    assert_non_null(worker);
    for (uint32_t id = 1U; id <= 4U; id++) {
        flow_test_meta(&meta, id, 10U, true);
        assert_non_null(send_meta(worker, &meta));
    }
    flow_test_meta(&meta, 5U, 10U, true);
    assert_null(send_meta(worker, &meta));
    assert_int_equal(flow_worker_stats(worker)->source_table_full, 1U);
    flow_test_meta(&meta, 1U, 10U, true);
    meta.key.dst_port = 1U;
    assert_non_null(send_meta(worker, &meta));
    meta.key.dst_port = 2U;
    assert_null(send_meta(worker, &meta));
    assert_int_equal(flow_worker_stats(worker)->rate_limited, 1U);
    flow_test_meta(&meta, 1U, 10U, false);
    assert_non_null(send_meta(worker, &meta));
    assert_int_equal(meta.direction, PKT_DIR_S2C);
    flow_test_meta(&meta, 1U, 11U, true);
    meta.key.dst_port = 2U;
    assert_non_null(send_meta(worker, &meta));
    flow_test_meta(&meta, 5U, 11U, true);
    assert_non_null(send_meta(worker, &meta));
    teardown(worker);
}

static void deallocated_after_qsbr(void **state)
{
    struct rte_rcu_qsbr *qsbr =
        rte_zmalloc(NULL, rte_rcu_qsbr_get_memsize(1U), RTE_CACHE_LINE_SIZE);
    struct dp_reclaim_entry pending[1];
    struct dp_reclaim_queue queue;
    struct flow_worker_params params = flow_test_params(1U);
    struct pkt_meta meta = {0};
    struct flow_worker *worker;
    struct dp_flow *original;

    (void)state;
    assert_non_null(qsbr);
    assert_int_equal(rte_rcu_qsbr_init(qsbr, 1U), 0);
    assert_int_equal(rte_rcu_qsbr_thread_register(qsbr, 0U), 0);
    rte_rcu_qsbr_thread_online(qsbr, 0U);
    assert_int_equal(dp_reclaim_init(&queue, qsbr, pending, 1U), 0);
    params.reclaim = &queue;
    worker = flow_worker_create("flow-qsbr", &params);
    assert_non_null(worker);
    flow_test_meta(&meta, 1U, 10U, false);
    original = send_meta(worker, &meta);
    assert_non_null(original);
    assert_true(dp_flow_inflight_acquire(original));
    flow_test_meta(&meta, 2U, 10U, false);
    assert_null(send_meta(worker, &meta));
    assert_int_equal(flow_worker_stats(worker)->evicted, 0U);
    assert_true(dp_flow_inflight_release(original));
    assert_null(send_meta(worker, &meta));
    assert_int_equal(flow_worker_stats(worker)->retired, 1U);
    assert_null(send_meta(worker, &meta));
    assert_false(dp_flow_inflight_acquire(original));
    rte_rcu_qsbr_quiescent(qsbr, 0U);
    assert_ptr_equal(send_meta(worker, &meta), original);
    assert_int_equal(flow_worker_stats(worker)->retired, 0U);
    rte_rcu_qsbr_thread_offline(qsbr, 0U);
    teardown(worker);
    rte_free(qsbr);
}

static void stage_contract(void **state)
{
    struct flow_worker_params params = flow_test_params(4U);
    struct dp_stage_ctx ctx = {.user_data = flow_worker_create("flow-stage", &params)};
    struct rte_mbuf *packets[2] = {NULL, NULL};
    struct rte_mbuf *mbuf =
        rte_zmalloc(NULL, sizeof(*mbuf) + PKT_META_PRIV_SIZE, RTE_CACHE_LINE_SIZE);
    struct pkt_meta *meta;
    uint8_t next[2] = {0};

    (void)state;
    assert_non_null(mbuf);
    assert_true(dp_stage_valid(&flow_table_stage));
    assert_int_equal(flow_table_stage.init(&ctx), 0);
    assert_int_equal(flow_table_stage.init(NULL), -1);
    mbuf->priv_size = PKT_META_PRIV_SIZE;
    mbuf->pkt_len = 80U;
    meta = pkt_meta_from_mbuf(mbuf);
    flow_test_meta(meta, 1U, 100U, false);
    packets[0] = mbuf;
    assert_int_equal(flow_table_stage.process(&ctx, packets, 2U, next), 2U);
    assert_int_equal(next[0], DP_NEXT_CONTINUE);
    assert_int_equal(next[1], DP_NEXT_DROP);
    assert_non_null(meta->flow);
    meta->key.ip_version = 0U;
    assert_int_equal(flow_table_stage.process(&ctx, packets, 1U, next), 1U);
    assert_null(meta->flow);
    assert_int_equal(flow_worker_stats(ctx.user_data)->invalid_key, 1U);
    flow_table_stage.timer(&ctx, 220U);
    assert_int_equal(flow_worker_stats(ctx.user_data)->expired, 1U);
    teardown(ctx.user_data);
    rte_free(mbuf);
}

static void ten_million(void **state)
{
    const uint32_t population = 10000000U;
    struct flow_worker_params params = flow_test_params(population);
    struct flow_worker *worker = flow_worker_create("flow-10m", &params);
    struct pkt_meta metas[DP_MAX_BURST] = {0};
    struct pkt_meta *q[DP_MAX_BURST];
    uint32_t lengths[DP_MAX_BURST];

    (void)state;
    assert_non_null(worker);
    for (uint32_t i = 0U; i < DP_MAX_BURST; i++) {
        q[i] = &metas[i];
        lengths[i] = 80U;
    }
    for (uint32_t i = 0U; i < population; i += DP_MAX_BURST) {
        for (uint32_t j = 0U; j < DP_MAX_BURST; j++) {
            flow_test_meta(q[j], i + j + 1U, 10U, false);
        }
        flow_worker_process(worker, q, lengths, DP_MAX_BURST);
    }
    assert_int_equal(flow_worker_stats(worker)->created, population);
    assert_int_equal(flow_worker_stats(worker)->not_created_full, 0U);
    for (uint32_t i = 0U; i < population; i += DP_MAX_BURST) {
        for (uint32_t j = 0U; j < DP_MAX_BURST; j++) {
            flow_test_meta(q[j], i + j + 1U, 11U, true);
        }
        flow_worker_process(worker, q, lengths, DP_MAX_BURST);
        for (uint32_t j = 0U; j < DP_MAX_BURST; j++) {
            assert_non_null(q[j]->flow);
            assert_int_equal(q[j]->direction, PKT_DIR_S2C);
        }
    }
    for (uint32_t i = 0U; i < population * 2U + 256U; i += 8192U) {
        flow_worker_tick(worker, 131U, 8192U);
    }
    assert_int_equal(flow_worker_stats(worker)->expired, population);
    assert_int_equal(flow_worker_stats(worker)->active, 0U);
    assert_true(flow_worker_destroy(worker));
}

int main(int argc, char **argv)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(normalize),
        cmocka_unit_test(burst_eviction),
        cmocka_unit_test(aging),
        cmocka_unit_test(expired_hash_hit),
        cmocka_unit_test(rate_limit),
        cmocka_unit_test(deallocated_after_qsbr),
        cmocka_unit_test(stage_contract),
        cmocka_unit_test(burst_crosses_deadline),
        cmocka_unit_test(full_burst_ages_before_eviction),
    };
    const struct CMUnitTest capacity[] = {cmocka_unit_test(ten_million)};
    bool large = argc == 2 && strcmp(argv[1], "--capacity") == 0;
    int result;

    if (flow_test_eal(large ? "4608" : "64") < 0) {
        return 1;
    }
    result = large ? cmocka_run_group_tests(capacity, NULL, NULL)
                   : cmocka_run_group_tests(tests, NULL, NULL);
    return rte_eal_cleanup() != 0 ? 1 : result;
}
