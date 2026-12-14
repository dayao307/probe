#include <setjmp.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <cmocka.h>
#include <rte_eal.h>
#include <rte_ethdev.h>
#include <rte_mbuf.h>

#include "dp_rtc.h"
#include "pkt_meta.h"

#define TEST_POOL_SIZE 255U

static struct rte_mempool *g_pool;
static struct dp_rtc_worker g_worker;
static _Atomic bool g_stop;

static uint16_t drop_odd_process(struct dp_stage_ctx *ctx, struct rte_mbuf **packets,
                                 uint16_t count, uint8_t *next)
{
    uint16_t i;

    (void)ctx;
    for (i = 0U; i < count; i++) {
        struct pkt_meta *meta = pkt_meta_from_mbuf(packets[i]);

        assert_int_equal(meta->port_id, 3);
        assert_int_equal(meta->queue_id, 2);
        assert_int_equal(meta->timestamp_tsc, 1234);
        next[i] = (i % 2U) != 0U ? DP_NEXT_DROP : DP_NEXT_CONTINUE;
    }
    return count;
}

static uint16_t fail_process(struct dp_stage_ctx *ctx, struct rte_mbuf **packets, uint16_t count,
                             uint8_t *next)
{
    (void)ctx;
    (void)packets;
    (void)next;
    return (uint16_t)(count - 1U);
}

static int setup(void **state)
{
    char *argv[] = {"test_dp_rtc", "--no-huge", "--no-pci", "--no-shconf",   "-m",
                    "64",          "-l",        "0",        "--log-level=3", NULL};

    (void)state;
    if (rte_eal_init((int)(sizeof(argv) / sizeof(argv[0])) - 1, argv) < 0) {
        return -1;
    }
    g_pool = rte_pktmbuf_pool_create("t_rtc", TEST_POOL_SIZE, 0U, PKT_META_PRIV_SIZE,
                                     RTE_MBUF_DEFAULT_BUF_SIZE, SOCKET_ID_ANY);
    return g_pool == NULL ? -1 : 0;
}

static int teardown(void **state)
{
    (void)state;
    rte_mempool_free(g_pool);
    (void)rte_eal_cleanup();
    return 0;
}

static void fill_burst(struct rte_mbuf **packets, uint16_t count, uint16_t length)
{
    uint16_t i;

    assert_int_equal(rte_pktmbuf_alloc_bulk(g_pool, packets, count), 0);
    for (i = 0U; i < count; i++) {
        char *data = rte_pktmbuf_append(packets[i], length);

        assert_non_null(data);
        memset(data, (int)(i + 1U), length);
    }
}

static void init_worker(const struct dp_stage *stages, uint16_t count)
{
    uint16_t ports[1] = {3U};

    atomic_init(&g_stop, false);
    assert_int_equal(dp_rtc_worker_init(&g_worker, stages, count, DP_MAX_BURST, ports, 1U, 2U, 0U,
                                        0U, &g_stop, 0U),
                     0);
}

static void test_rtc_count_stage_burst32(void **state)
{
    static const struct dp_stage stages[] = {
        {.name = "count", .process = dp_count_stage_process},
    };
    struct rte_mbuf *packets[DP_MAX_BURST];
    unsigned int before;

    (void)state;
    init_worker(stages, 1U);
    before = rte_mempool_avail_count(g_pool);
    fill_burst(packets, DP_MAX_BURST, 100U);
    dp_rtc_process_burst(&g_worker, packets, DP_MAX_BURST, 3U, 1234U);
    assert_int_equal(g_worker.count.packets, 32);
    assert_int_equal(g_worker.count.bytes, 3200);
    assert_int_equal(g_worker.count.segments, 32);
    assert_int_equal(g_worker.bursts, 1);
    assert_int_equal(dp_stats_read(&g_worker.stats, DP_STAT_PACKETS), 32);
    assert_int_equal(rte_mempool_avail_count(g_pool), before);
}

static void test_rtc_digest_order_independent(void **state)
{
    static const struct dp_stage stages[] = {
        {.name = "count", .process = dp_count_stage_process},
    };
    struct rte_mbuf *packets[4];
    struct rte_mbuf *reversed[4];
    uint64_t digest;
    uint16_t i;

    (void)state;
    init_worker(stages, 1U);
    fill_burst(packets, 4U, 64U);
    dp_rtc_process_burst(&g_worker, packets, 4U, 3U, 1234U);
    digest = g_worker.count.digest;
    assert_int_not_equal(digest, 0);
    init_worker(stages, 1U);
    fill_burst(packets, 4U, 64U);
    for (i = 0U; i < 4U; i++) {
        reversed[i] = packets[3U - i];
    }
    dp_rtc_process_burst(&g_worker, reversed, 2U, 3U, 1234U);
    dp_rtc_process_burst(&g_worker, &reversed[2], 2U, 3U, 1234U);
    assert_int_equal(g_worker.count.digest, digest);
}

static void test_rtc_multiseg_digest(void **state)
{
    struct rte_mbuf *single;
    struct rte_mbuf *head;
    struct rte_mbuf *tail;
    char *data;
    bool truncated = false;
    uint32_t a;
    uint32_t b;

    (void)state;
    single = rte_pktmbuf_alloc(g_pool);
    head = rte_pktmbuf_alloc(g_pool);
    tail = rte_pktmbuf_alloc(g_pool);
    assert_non_null(single);
    assert_non_null(head);
    assert_non_null(tail);
    data = rte_pktmbuf_append(single, 200U);
    memset(data, 0x5a, 200U);
    data = rte_pktmbuf_append(head, 120U);
    memset(data, 0x5a, 120U);
    data = rte_pktmbuf_append(tail, 80U);
    memset(data, 0x5a, 80U);
    assert_int_equal(rte_pktmbuf_chain(head, tail), 0);
    a = dp_rtc_packet_digest(single, &truncated);
    assert_false(truncated);
    b = dp_rtc_packet_digest(head, &truncated);
    assert_false(truncated);
    assert_int_equal(a, b);
    rte_pktmbuf_free(single);
    rte_pktmbuf_free(head);
}

static void test_rtc_drop_and_error_paths(void **state)
{
    static const struct dp_stage drop_stages[] = {
        {.name = "drop_odd", .process = drop_odd_process},
        {.name = "count", .process = dp_count_stage_process},
    };
    static const struct dp_stage fail_stages[] = {
        {.name = "fail", .process = fail_process},
    };
    struct rte_mbuf *packets[8];
    unsigned int before;

    (void)state;
    before = rte_mempool_avail_count(g_pool);
    init_worker(drop_stages, 2U);
    fill_burst(packets, 8U, 64U);
    dp_rtc_process_burst(&g_worker, packets, 8U, 3U, 1234U);
    assert_int_equal(g_worker.count.packets, 4);
    assert_int_equal(dp_stats_read(&g_worker.stats, DP_STAT_DROPS), 4);
    assert_int_equal(rte_mempool_avail_count(g_pool), before);

    init_worker(fail_stages, 1U);
    fill_burst(packets, 8U, 64U);
    dp_rtc_process_burst(&g_worker, packets, 8U, 3U, 1234U);
    assert_int_equal(g_worker.stage_errors, 1);
    assert_int_equal(dp_stats_read(&g_worker.stats, DP_STAT_DROPS), 8);
    assert_int_equal(rte_mempool_avail_count(g_pool), before);
}

static void test_rtc_worker_init_rejects(void **state)
{
    static const struct dp_stage stages[] = {
        {.name = "count", .process = dp_count_stage_process},
    };
    uint16_t ports[2] = {0U, 1U};

    (void)state;
    assert_int_not_equal(
        dp_rtc_worker_init(&g_worker, stages, 1U, 33U, ports, 1U, 0U, 0U, 0U, &g_stop, 0U), 0);
    assert_int_not_equal(
        dp_rtc_worker_init(&g_worker, stages, 0U, 32U, ports, 1U, 0U, 0U, 0U, &g_stop, 0U), 0);
    assert_int_not_equal(
        dp_rtc_worker_init(&g_worker, stages, 1U, 32U, ports, 3U, 0U, 0U, 0U, &g_stop, 0U), 0);
    assert_int_not_equal(
        dp_rtc_worker_init(&g_worker, stages, 1U, 32U, ports, 1U, 0U, 0U, 0U, NULL, 0U), 0);
    dp_rtc_process_burst(&g_worker, NULL, 0U, 0U, 0U);
}

struct stage_calls {
    uint16_t packets;
    unsigned init;
    unsigned tick;
};

static int stage_init(struct dp_stage_ctx *ctx)
{
    struct stage_calls *calls = ctx->user_data;
    assert_int_equal(ctx->lcore_id, 7U);
    assert_int_equal(ctx->numa_id, 1U);
    calls->init++;
    return 0;
}

static uint16_t stage_jump(struct dp_stage_ctx *ctx, struct rte_mbuf **packets, uint16_t count,
                           uint8_t *next)
{
    struct stage_calls *calls = ctx->user_data;
    (void)packets;
    calls->packets += count;
    next[0] = DP_NEXT_STAGE(1U);
    return count;
}

static uint16_t stage_finish(struct dp_stage_ctx *ctx, struct rte_mbuf **packets, uint16_t count,
                             uint8_t *next)
{
    struct stage_calls *calls = ctx->user_data;
    (void)packets;
    (void)next;
    calls->packets += count;
    return count;
}

static void stage_timer(struct dp_stage_ctx *ctx, uint64_t now)
{
    struct stage_calls *calls = ctx->user_data;
    assert_true(now >= 1U);
    calls->tick++;
}

static void test_rtc_stage_contexts(void **state)
{
    (void)state;
    struct stage_calls calls[2] = {0};
    struct dp_stage_ctx ctx[] = {{.user_data = &calls[0]}, {.user_data = &calls[1]}};
    const struct dp_stage stages[] = {
        {.name = "jump", .process = stage_jump, .init = stage_init, .timer = stage_timer},
        {.name = "finish", .process = stage_finish, .init = stage_init, .timer = stage_timer},
    };
    struct rte_mbuf *packets[2];
    assert_int_equal(dp_rtc_worker_init_stages(&g_worker, stages, ctx, 2U, DP_MAX_BURST, NULL, 0U,
                                               0U, 7U, 1U, &g_stop, 0U),
                     0);
    fill_burst(packets, 2U, 32U);
    dp_rtc_process_burst(&g_worker, packets, 2U, 0U, 1U);
    assert_int_equal(dp_rtc_poll_once(&g_worker), 0U);
    assert_int_equal(g_worker.stage_errors, 0U);
    for (unsigned i = 0U; i < 2U; i++) {
        assert_int_equal(calls[i].init, 1U);
        assert_int_equal(calls[i].packets, 2U);
        assert_int_equal(calls[i].tick, 1U);
    }
}

static uint32_t mock_rx_queue_count(void *queue) { return *(const uint32_t *)queue; }

static uint16_t mock_rx_burst(void *queue, struct rte_mbuf **packets, uint16_t count)
{
    uint32_t *used = queue;

    *used -= count;
    fill_burst(packets, count, 64U);
    atomic_store_explicit(&g_stop, true, memory_order_release);
    return count;
}

static uint16_t record_burst_time(struct dp_stage_ctx *ctx, struct rte_mbuf **packets,
                                  uint16_t count, uint8_t *next)
{
    uint64_t *times = ctx->user_data;
    (void)next;
    times[0] = pkt_meta_from_mbuf(packets[0])->timestamp_tsc;
    return count;
}

static void record_timer_time(struct dp_stage_ctx *ctx, uint64_t now)
{
    uint64_t *times = ctx->user_data;
    times[1] = now;
}

static void test_rtc_busy_timer_uses_burst_time(void **state)
{
    const uint16_t port = 3U;
    uint64_t times[2] = {0U};
    struct stage_calls calls = {0};
    struct dp_stage_ctx ctx[] = {{.user_data = times}, {.user_data = &calls}};
    const struct dp_stage stages[] = {
        {.name = "time", .process = record_burst_time, .timer = record_timer_time},
        {.name = "finish", .process = stage_finish},
    };
    uint32_t used = 32U;
    void *queues[] = {&used};
    RTE_ATOMIC(void *) callbacks[1] = {NULL};
    struct rte_eth_fp_ops saved = rte_eth_fp_ops[port];
    uint32_t received;

    (void)state;
    assert_int_equal(dp_rtc_worker_init_stages(&g_worker, stages, ctx, 2U, DP_MAX_BURST, &port, 1U,
                                               0U, 0U, 0U, &g_stop, 0U),
                     0);
    rte_eth_fp_ops[port].rxq.data = queues;
    rte_eth_fp_ops[port].rxq.clbk = callbacks;
    rte_eth_fp_ops[port].rx_pkt_burst = mock_rx_burst;
    received = dp_rtc_poll_once(&g_worker);
    rte_eth_fp_ops[port] = saved;

    assert_int_equal(received, 32U);
    assert_int_equal(calls.packets, 32U);
    assert_true(times[0] > 0U);
    assert_int_equal(times[1], times[0]);
}

static void test_rtc_samples_before_burst(void **state)
{
    const struct dp_port_info port = {.port_id = 3U, .plan.rx_desc = 512U};
    _Atomic uint64_t request = 2U;
    uint32_t used = 384U;
    void *queues[] = {NULL, NULL, &used};
    RTE_ATOMIC(void *) callbacks[3] = {NULL, NULL, NULL};
    struct rte_eth_fp_ops saved = rte_eth_fp_ops[port.port_id];
    int rc;

    (void)state;
    init_worker(&dp_count_stage, 1U);
    g_worker.rx_monitor.request = &request;
    g_worker.rx_monitor.ports = &port;
    atomic_init(&g_worker.rx_monitor.result, 0U);
    rte_eth_fp_ops[port.port_id].rxq.data = queues;
    rte_eth_fp_ops[port.port_id].rxq.clbk = callbacks;
    rte_eth_fp_ops[port.port_id].rx_queue_count = mock_rx_queue_count;
    rte_eth_fp_ops[port.port_id].rx_pkt_burst = mock_rx_burst;
    rc = dp_rtc_worker_main(&g_worker);
    rte_eth_fp_ops[port.port_id] = saved;

    assert_int_equal(rc, 0);
    assert_int_equal(g_worker.count.packets, 32U);
    assert_int_equal(used, 352U);
    assert_int_equal(atomic_load(&g_worker.rx_monitor.result), 3U);
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_rtc_count_stage_burst32),
        cmocka_unit_test(test_rtc_digest_order_independent),
        cmocka_unit_test(test_rtc_multiseg_digest),
        cmocka_unit_test(test_rtc_drop_and_error_paths),
        cmocka_unit_test(test_rtc_worker_init_rejects),
        cmocka_unit_test(test_rtc_stage_contexts),
        cmocka_unit_test(test_rtc_busy_timer_uses_burst_time),
        cmocka_unit_test(test_rtc_samples_before_burst),
    };

    return cmocka_run_group_tests(tests, setup, teardown);
}
