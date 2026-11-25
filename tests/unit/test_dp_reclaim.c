#include <setjmp.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <cmocka.h>
#include <rte_eal.h>
#include <rte_malloc.h>
#include <rte_rcu_qsbr.h>

#include "dp_reclaim.h"
#include "flow.h"

static struct rte_rcu_qsbr *g_qsbr;
static unsigned int g_freed;

static void count_free(void *ptr, void *arg)
{
    (void)ptr;
    (void)arg;
    g_freed++;
}

static int setup(void **state)
{
    char *argv[] = {
        "test_dp_reclaim", "--no-huge", "--no-pci", "--no-shconf", "-m", "64", "-l", "0",
        "--log-level=3",   NULL};

    (void)state;
    if (rte_eal_init((int)(sizeof(argv) / sizeof(argv[0])) - 1, argv) < 0) {
        return -1;
    }
    g_qsbr = rte_zmalloc(NULL, rte_rcu_qsbr_get_memsize(2U), RTE_CACHE_LINE_SIZE);
    if (g_qsbr == NULL || rte_rcu_qsbr_init(g_qsbr, 2U) != 0) {
        return -1;
    }
    return rte_rcu_qsbr_thread_register(g_qsbr, 0U) | rte_rcu_qsbr_thread_register(g_qsbr, 1U);
}

static int teardown(void **state)
{
    (void)state;
    rte_free(g_qsbr);
    (void)rte_eal_cleanup();
    return 0;
}

/* 两个读者都越过静默点之前回调不得执行。 */
static void test_grace_period(void **state)
{
    struct dp_reclaim_entry storage[4];
    struct dp_reclaim_queue queue;
    int object;

    (void)state;
    g_freed = 0U;
    rte_rcu_qsbr_thread_online(g_qsbr, 0U);
    rte_rcu_qsbr_thread_online(g_qsbr, 1U);
    assert_int_equal(dp_reclaim_init(&queue, g_qsbr, storage, 4U), 0);
    assert_true(dp_reclaim_defer(&queue, count_free, &object, NULL));
    assert_int_equal(dp_reclaim_poll(&queue, 8U), 0U);
    rte_rcu_qsbr_quiescent(g_qsbr, 0U);
    assert_int_equal(dp_reclaim_poll(&queue, 8U), 0U);
    assert_int_equal(g_freed, 0U);
    rte_rcu_qsbr_quiescent(g_qsbr, 1U);
    assert_int_equal(dp_reclaim_poll(&queue, 8U), 1U);
    assert_int_equal(g_freed, 1U);
    /* 离线读者不阻塞宽限期。 */
    rte_rcu_qsbr_thread_offline(g_qsbr, 1U);
    assert_true(dp_reclaim_defer(&queue, count_free, &object, NULL));
    rte_rcu_qsbr_quiescent(g_qsbr, 0U);
    assert_int_equal(dp_reclaim_poll(&queue, 8U), 1U);
    rte_rcu_qsbr_thread_offline(g_qsbr, 0U);
    assert_int_equal(queue.deferred, 2U);
    assert_int_equal(queue.reclaimed, 2U);
}

static void test_queue_full_and_drain(void **state)
{
    struct dp_reclaim_entry storage[2];
    struct dp_reclaim_queue queue;
    int object;

    (void)state;
    g_freed = 0U;
    rte_rcu_qsbr_thread_online(g_qsbr, 0U);
    assert_int_equal(dp_reclaim_init(&queue, g_qsbr, storage, 2U), 0);
    assert_true(dp_reclaim_defer(&queue, count_free, &object, NULL));
    assert_true(dp_reclaim_defer(&queue, count_free, &object, NULL));
    assert_false(dp_reclaim_defer(&queue, count_free, &object, NULL));
    assert_int_equal(queue.full, 1U);
    assert_int_equal(dp_reclaim_pending(&queue), 2U);
    rte_rcu_qsbr_thread_offline(g_qsbr, 0U);
    assert_int_equal(dp_reclaim_drain(&queue), 2U);
    assert_int_equal(g_freed, 2U);
    assert_int_equal(dp_reclaim_init(NULL, g_qsbr, storage, 2U), -1);
    assert_false(dp_reclaim_defer(&queue, NULL, &object, NULL));
}

/* inflight 非零时 BUSY；归零后关闭并延迟释放，之后 acquire 失败。 */
static void test_flow_retire(void **state)
{
    struct dp_reclaim_entry storage[1];
    struct dp_reclaim_queue queue;
    struct dp_flow flow;
    struct dp_flow other;

    (void)state;
    g_freed = 0U;
    memset(&flow, 0, sizeof(flow));
    memset(&other, 0, sizeof(other));
    atomic_init(&flow.cl0.inflight, 0U);
    atomic_init(&other.cl0.inflight, 0U);
    rte_rcu_qsbr_thread_online(g_qsbr, 0U);
    assert_int_equal(dp_reclaim_init(&queue, g_qsbr, storage, 1U), 0);
    assert_true(dp_flow_inflight_acquire(&flow));
    assert_int_equal(dp_flow_retire(&queue, &flow, count_free, NULL), DP_FLOW_RETIRE_BUSY);
    assert_true(dp_flow_inflight_release(&flow));
    assert_int_equal(dp_flow_retire(&queue, &flow, count_free, NULL), DP_FLOW_RETIRE_DEFERRED);
    assert_false(dp_flow_inflight_acquire(&flow));
    /* 队列满：会话保持打开，可下次再试。 */
    assert_int_equal(dp_flow_retire(&queue, &other, count_free, NULL), DP_FLOW_RETIRE_QUEUE_FULL);
    assert_true(dp_flow_inflight_acquire(&other));
    assert_true(dp_flow_inflight_release(&other));
    rte_rcu_qsbr_quiescent(g_qsbr, 0U);
    assert_int_equal(dp_flow_retire(&queue, &other, count_free, NULL), DP_FLOW_RETIRE_DEFERRED);
    assert_int_equal(g_freed, 1U);
    rte_rcu_qsbr_thread_offline(g_qsbr, 0U);
    assert_int_equal(dp_reclaim_drain(&queue), 1U);
    assert_int_equal(dp_flow_retire(NULL, &flow, count_free, NULL), DP_FLOW_RETIRE_INVALID);
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_grace_period),
        cmocka_unit_test(test_queue_full_and_drain),
        cmocka_unit_test(test_flow_retire),
    };

    return cmocka_run_group_tests(tests, setup, teardown);
}
