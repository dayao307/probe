#include <setjmp.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include <cmocka.h>
#include <rte_cycles.h>
#include <rte_eal.h>
#include <rte_launch.h>
#include <rte_lcore.h>
#include <rte_mbuf.h>
#include <rte_pause.h>

#include "dp_ordered.h"
#include "dp_pipeline.h"
#include "flow.h"
#include "pkt_meta.h"

#define TEST_POOL_SIZE 8191U
#define TEST_FLOWS 64U
#define TEST_ALIVE 0xa11fe5a1U
#define TEST_DEAD 0xdeadbeefU

static struct rte_mempool *g_pool;
static struct dp_pipeline g_pipeline;
static _Atomic bool g_stop;

/* 报文载荷前 8 字节：flow id 与序号。 */
static uint32_t pkt_flow(const struct rte_mbuf *mbuf)
{
    uint32_t value;

    memcpy(&value, rte_pktmbuf_mtod(mbuf, const uint8_t *), sizeof(value));
    return value;
}

static uint32_t pkt_seq(const struct rte_mbuf *mbuf)
{
    uint32_t value;

    memcpy(&value, rte_pktmbuf_mtod(mbuf, const uint8_t *) + 4, sizeof(value));
    return value;
}

static void make_burst(struct rte_mbuf **packets, uint16_t count, uint32_t *seq, uint32_t flows)
{
    uint16_t i;

    assert_int_equal(rte_pktmbuf_alloc_bulk(g_pool, packets, count), 0);
    for (i = 0U; i < count; i++) {
        uint8_t *data = (uint8_t *)rte_pktmbuf_append(packets[i], 64U);
        uint32_t flow = (*seq * 7U) % flows;

        assert_non_null(data);
        memset(data, 0, 64U);
        memcpy(data, &flow, sizeof(flow));
        memcpy(data + 4, seq, sizeof(*seq));
        (*seq)++;
    }
}

/* RX 级：由 flow id 派生哈希。 */
static uint16_t tag_process(struct dp_stage_ctx *ctx, struct rte_mbuf **packets, uint16_t count,
                            uint8_t *next)
{
    uint16_t i;

    (void)ctx;
    for (i = 0U; i < count; i++) {
        pkt_meta_from_mbuf(packets[i])->symmetric_hash = pkt_flow(packets[i]) * 2654435761U;
        next[i] = DP_NEXT_CONTINUE;
    }
    return count;
}

static const struct dp_stage g_tag_stage = {.name = "tag", .process = tag_process};

/* 末级：校验每个 flow 只落在一个核且同核内序号递增。 */
static int g_flow_core[TEST_FLOWS];
static uint32_t g_flow_last[TEST_FLOWS];
static unsigned int g_order_errors;

static uint16_t order_process(struct dp_stage_ctx *ctx, struct rte_mbuf **packets, uint16_t count,
                              uint8_t *next)
{
    struct dp_pipe_core *core = dp_pipe_core_from_ctx(ctx);
    uint16_t i;

    for (i = 0U; i < count; i++) {
        uint32_t flow = pkt_flow(packets[i]) % TEST_FLOWS;
        uint32_t seq = pkt_seq(packets[i]) + 1U;

        if (g_flow_core[flow] < 0) {
            g_flow_core[flow] = core->index;
        } else if (g_flow_core[flow] != core->index || seq <= g_flow_last[flow]) {
            g_order_errors++;
        }
        g_flow_last[flow] = seq;
        next[i] = DP_NEXT_CONTINUE;
    }
    return dp_count_stage_process(ctx, packets, count, next);
}

static const struct dp_stage g_order_stage = {.name = "order", .process = order_process};
static const struct dp_stage g_count_only = {.name = "count", .process = dp_count_stage_process};

/* 会话级（单线程用例）：按 flow id 绑定 g_flows，已关闭的 flow 由 pipeline 丢弃。 */
static struct dp_flow g_flows[TEST_FLOWS];

static uint16_t session_process(struct dp_stage_ctx *ctx, struct rte_mbuf **packets, uint16_t count,
                                uint8_t *next)
{
    uint16_t i;

    (void)ctx;
    for (i = 0U; i < count; i++) {
        pkt_meta_from_mbuf(packets[i])->flow = &g_flows[pkt_flow(packets[i]) % TEST_FLOWS];
        next[i] = DP_NEXT_CONTINUE;
    }
    return count;
}

static const struct dp_stage g_session_stage = {.name = "session", .process = session_process};

static int setup(void **state)
{
    char lcores[32];
    char *argv[] = {"test_dp_pipeline", "--no-huge", "--no-pci",      "--no-shconf", "-m", "128",
                    "--lcores",         lcores,      "--log-level=3", NULL};

    (void)state;
    /* 至少 4 个 CPU 时每个 lcore 独占一个 CPU，否则 4 个 lcore 共用 CPU 0（仍可验证正确性）。 */
    (void)snprintf(lcores, sizeof(lcores), "%s",
                   sysconf(_SC_NPROCESSORS_ONLN) >= 4 ? "0-3" : "(0-3)@0");
    if (rte_eal_init((int)(sizeof(argv) / sizeof(argv[0])) - 1, argv) < 0) {
        return -1;
    }
    g_pool = rte_pktmbuf_pool_create("t_pipe", TEST_POOL_SIZE, 0U, PKT_META_PRIV_SIZE,
                                     RTE_MBUF_DEFAULT_BUF_SIZE, SOCKET_ID_ANY);
    atomic_init(&g_stop, false);
    return g_pool == NULL ? -1 : 0;
}

static int teardown(void **state)
{
    (void)state;
    rte_mempool_free(g_pool);
    (void)rte_eal_cleanup();
    return 0;
}

static void base_params(struct dp_pipeline_params *params, enum dp_sched_mode mode)
{
    memset(params, 0, sizeof(*params));
    params->mode = mode;
    params->stages[0] = &g_tag_stage;
    params->stage_count[0] = 1U;
    params->burst = DP_MAX_BURST;
    params->ring_size = 64U;
    params->high_watermark_pct = 80U;
    params->full_policy = DP_PIPE_FULL_DROP;
    params->wait_tsc = rte_get_tsc_hz() / 1000U;
    params->socket_id = SOCKET_ID_ANY;
    params->stop = &g_stop;
}

static void reset_order(void)
{
    uint32_t i;

    for (i = 0U; i < TEST_FLOWS; i++) {
        g_flow_core[i] = -1;
        g_flow_last[i] = 0U;
    }
    g_order_errors = 0U;
}

static void poll_tier(uint8_t tier)
{
    uint16_t i;

    for (i = 0U; i < g_pipeline.tier_cores[tier]; i++) {
        while (dp_pipe_core_poll_once(dp_pipeline_core(&g_pipeline, tier, i)) > 0U) {
        }
    }
}

static void test_init_rejects(void **state)
{
    struct dp_pipeline_params params;
    char error[DP_PIPE_ERR_MAX];

    (void)state;
    base_params(&params, DP_SCHED_RTC);
    params.tier_cores[0] = 1U;
    params.tier_cores[1] = 1U;
    assert_int_equal(dp_pipeline_init(&g_pipeline, &params, error, sizeof(error)), -1);
    base_params(&params, DP_SCHED_PIPELINE2);
    params.tier_cores[0] = 1U;
    assert_int_equal(dp_pipeline_init(&g_pipeline, &params, error, sizeof(error)), -1);
    params.tier_cores[1] = 1U;
    params.ring_size = 100U;
    assert_int_equal(dp_pipeline_init(&g_pipeline, &params, error, sizeof(error)), -1);
    params.ring_size = 64U;
    params.high_watermark_pct = 100U;
    assert_int_equal(dp_pipeline_init(&g_pipeline, &params, error, sizeof(error)), -1);
    base_params(&params, DP_SCHED_PIPELINE3);
    params.tier_cores[0] = 2U;
    params.tier_cores[1] = 3U;
    params.tier_cores[2] = 4U;
    assert_int_equal(dp_pipeline_ring_slots(&params), (2U * 3U + 3U * 4U) * 64U);
}

/* pipeline2：flow 固定到同一 Worker、组内保序，总数与注入一致，mbuf 全部归还。 */
static void test_pipeline2_dispatch(void **state)
{
    struct dp_pipeline_params params;
    struct dp_pipeline_totals totals;
    struct rte_mbuf *packets[DP_MAX_BURST];
    char error[DP_PIPE_ERR_MAX];
    uint32_t seq = 0U;
    uint16_t used = 0U;
    uint16_t i;
    int b;

    (void)state;
    reset_order();
    base_params(&params, DP_SCHED_PIPELINE2);
    params.tier_cores[0] = 1U;
    params.tier_cores[1] = 3U;
    params.stages[1] = &g_order_stage;
    params.stage_count[1] = 1U;
    assert_int_equal(dp_pipeline_init(&g_pipeline, &params, error, sizeof(error)), 0);
    for (b = 0; b < 64; b++) {
        make_burst(packets, DP_MAX_BURST, &seq, TEST_FLOWS);
        dp_pipe_ingest(dp_pipeline_core(&g_pipeline, 0U, 0U), packets, DP_MAX_BURST, 0U, 1U);
        poll_tier(1U);
    }
    dp_pipeline_totals(&g_pipeline, &totals);
    assert_int_equal(totals.packets, 64U * DP_MAX_BURST);
    assert_int_equal(totals.rx_packets, 64U * DP_MAX_BURST);
    assert_int_equal(totals.drops, 0U);
    assert_int_equal(totals.ring_full, 0U);
    assert_int_equal(totals.rings, 3U);
    assert_int_equal(g_order_errors, 0U);
    for (i = 0U; i < 3U; i++) {
        used += dp_pipeline_core(&g_pipeline, 1U, i)->count.packets > 0U ? 1U : 0U;
    }
    assert_int_equal(used, 3U);
    dp_pipeline_free(&g_pipeline);
    assert_int_equal(rte_mempool_avail_count(g_pool), TEST_POOL_SIZE);
}

static uint32_t rx_ring_dropped;

static void count_rx_ring_drops(struct rte_mbuf **packets, uint16_t count)
{
    for (uint16_t i = 0U; i < count; i++) {
        assert_non_null(packets[i]);
    }
    rx_ring_dropped += count;
}

/* DROP 策略：ring 满不阻塞，丢弃计 ring_full，高水位事件与 pressure 可见。 */
static void test_ring_full_drop(void **state)
{
    struct dp_pipeline_params params;
    struct dp_pipeline_totals totals;
    struct rte_mbuf *packets[DP_MAX_BURST];
    char error[DP_PIPE_ERR_MAX];
    uint32_t seq = 0U;
    bool complete;
    int b;

    (void)state;
    base_params(&params, DP_SCHED_PIPELINE2);
    params.tier_cores[0] = 1U;
    params.tier_cores[1] = 1U;
    params.stages[1] = &g_count_only;
    params.stage_count[1] = 1U;
    params.rx_ring_drop = count_rx_ring_drops;
    rx_ring_dropped = 0U;
    assert_int_equal(dp_pipeline_init(&g_pipeline, &params, error, sizeof(error)), 0);
    for (b = 0; b < 5; b++) {
        make_burst(packets, DP_MAX_BURST, &seq, TEST_FLOWS);
        dp_pipe_ingest(dp_pipeline_core(&g_pipeline, 0U, 0U), packets, DP_MAX_BURST, 0U, 1U);
    }
    assert_int_equal(dp_pipeline_pressure(&g_pipeline, &complete), 1U);
    assert_true(complete);
    dp_pipeline_totals(&g_pipeline, &totals);
    assert_int_equal(totals.ring_enqueued, 64U);
    assert_int_equal(totals.ring_full, 96U);
    assert_int_equal(rx_ring_dropped, totals.ring_full);
    assert_int_equal(totals.drops, 96U);
    assert_int_equal(totals.ring_high_events, 1U);
    assert_int_equal(totals.ring_max_used, 64U);
    poll_tier(1U);
    assert_int_equal(dp_pipeline_pressure(&g_pipeline, &complete), 0U);
    assert_true(complete);
    dp_pipeline_totals(&g_pipeline, &totals);
    assert_int_equal(totals.packets, 64U);
    dp_pipeline_free(&g_pipeline);
    assert_int_equal(rte_mempool_avail_count(g_pool), TEST_POOL_SIZE);
}

static void test_pressure_tail_samples(void **state)
{
    struct rte_ring ring = {.mask = 127U, .capacity = 64U};
    struct dp_pipe_ring link = {.ring = &ring, .capacity = 64U, .high = 48U};
    bool complete;

    (void)state;
    memset(&g_pipeline, 0, sizeof(g_pipeline));
    g_pipeline.links[0] = &link;
    g_pipeline.link_rings[0] = 1U;

    /* 旧生产位置 + 新消费位置 / Stale producer paired with a newer consumer. */
    rte_atomic_store_explicit(&ring.prod.tail, 100U, rte_memory_order_relaxed);
    rte_atomic_store_explicit(&ring.cons.tail, 101U, rte_memory_order_relaxed);
    assert_int_equal(dp_pipeline_pressure(&g_pipeline, &complete), 0U);
    assert_false(complete);

    /* 32 位序号回绕时，合法的差值仍然触发高水位 / A valid count survives index wrap. */
    rte_atomic_store_explicit(&ring.prod.tail, 32U, rte_memory_order_relaxed);
    rte_atomic_store_explicit(&ring.cons.tail, UINT32_MAX - 15U, rte_memory_order_relaxed);
    assert_int_equal(dp_pipeline_pressure(&g_pipeline, &complete), 1U);
    assert_true(complete);
    rte_atomic_store_explicit(&ring.prod.tail, 31U, rte_memory_order_relaxed);
    assert_int_equal(dp_pipeline_pressure(&g_pipeline, &complete), 0U);
    assert_true(complete);
    memset(&g_pipeline, 0, sizeof(g_pipeline));
}

/* WAIT 策略：消费者不动时等待 wait_tsc 后仍丢弃，不会无限阻塞。 */
static void test_ring_full_wait_timeout(void **state)
{
    struct dp_pipeline_params params;
    struct dp_pipeline_totals totals;
    struct rte_mbuf *packets[DP_MAX_BURST];
    char error[DP_PIPE_ERR_MAX];
    uint32_t seq = 0U;
    int b;

    (void)state;
    base_params(&params, DP_SCHED_PIPELINE2);
    params.tier_cores[0] = 1U;
    params.tier_cores[1] = 1U;
    params.full_policy = DP_PIPE_FULL_WAIT;
    assert_int_equal(dp_pipeline_init(&g_pipeline, &params, error, sizeof(error)), 0);
    for (b = 0; b < 3; b++) {
        make_burst(packets, DP_MAX_BURST, &seq, TEST_FLOWS);
        dp_pipe_ingest(dp_pipeline_core(&g_pipeline, 0U, 0U), packets, DP_MAX_BURST, 0U, 1U);
    }
    dp_pipeline_totals(&g_pipeline, &totals);
    assert_int_equal(totals.ring_full, 32U);
    assert_true(totals.wait_spins > 0U);
    /* 末级无阶段：残留报文由 dp_pipeline_free 清空并归还。 */
    dp_pipeline_free(&g_pipeline);
    assert_int_equal(rte_mempool_avail_count(g_pool), TEST_POOL_SIZE);
}

static unsigned int g_retired;

static void retired(void *ptr, void *arg)
{
    (void)ptr;
    (void)arg;
    g_retired++;
}

/* pipeline3：在途计数随报文进出 ring 增减；非零时不能回收；已关闭 flow 的报文被丢弃。 */
static void test_pipeline3_inflight(void **state)
{
    struct dp_pipeline_params params;
    struct dp_pipeline_totals totals;
    struct rte_mbuf *packets[DP_MAX_BURST];
    char error[DP_PIPE_ERR_MAX];
    struct dp_pipe_core *session;
    uint64_t inflight = 0U;
    uint32_t seq = 0U;
    uint32_t i;

    (void)state;
    memset(g_flows, 0, sizeof(g_flows));
    for (i = 0U; i < TEST_FLOWS; i++) {
        atomic_init(&g_flows[i].cl0.inflight, 0U);
    }
    base_params(&params, DP_SCHED_PIPELINE3);
    params.tier_cores[0] = 1U;
    params.tier_cores[1] = 2U;
    params.tier_cores[2] = 2U;
    params.stages[1] = &g_session_stage;
    params.stage_count[1] = 1U;
    params.stages[2] = &g_count_only;
    params.stage_count[2] = 1U;
    assert_int_equal(dp_pipeline_init(&g_pipeline, &params, error, sizeof(error)), 0);
    make_burst(packets, DP_MAX_BURST, &seq, 4U);
    dp_pipe_ingest(dp_pipeline_core(&g_pipeline, 0U, 0U), packets, DP_MAX_BURST, 0U, 1U);
    poll_tier(1U);
    for (i = 0U; i < TEST_FLOWS; i++) {
        inflight += dp_flow_inflight_count(&g_flows[i]);
    }
    assert_int_equal(inflight, DP_MAX_BURST);
    session = dp_pipeline_core(&g_pipeline, 1U, 0U);
    assert_int_equal(dp_flow_retire(&session->reclaim, &g_flows[0], retired, NULL),
                     DP_FLOW_RETIRE_BUSY);
    poll_tier(2U);
    for (i = 0U; i < TEST_FLOWS; i++) {
        assert_int_equal(dp_flow_inflight_count(&g_flows[i]), 0U);
    }
    g_retired = 0U;
    assert_int_equal(dp_flow_retire(&session->reclaim, &g_flows[0], retired, NULL),
                     DP_FLOW_RETIRE_DEFERRED);
    /* 核未上线（offline）时宽限期立即结束。 */
    assert_int_equal(dp_reclaim_poll(&session->reclaim, 8U), 1U);
    assert_int_equal(g_retired, 1U);
    /* flow 0 已关闭：后续属于 flow 0 的 8 个报文在会话级出口被丢弃。 */
    make_burst(packets, DP_MAX_BURST, &seq, 4U);
    dp_pipe_ingest(dp_pipeline_core(&g_pipeline, 0U, 0U), packets, DP_MAX_BURST, 0U, 1U);
    poll_tier(1U);
    poll_tier(2U);
    dp_pipeline_totals(&g_pipeline, &totals);
    assert_int_equal(totals.flow_closed, 8U);
    assert_int_equal(totals.packets, 2U * DP_MAX_BURST - 8U);
    assert_int_equal(totals.ring_enqueued, 4U * DP_MAX_BURST - 8U);
    assert_int_equal(totals.reclaim_done, 1U);
    make_burst(packets, 3U, &seq, 4U);
    dp_pipe_ingest(dp_pipeline_core(&g_pipeline, 0U, 0U), packets, 3U, 0U, 1U);
    poll_tier(1U);
    assert_int_equal(dp_flow_inflight_count(&g_flows[3]), 1U);
    assert_int_equal(dp_flow_retire(&session->reclaim, &g_flows[3], retired, NULL),
                     DP_FLOW_RETIRE_BUSY);
    assert_int_equal(dp_flow_retire(&session->reclaim, &g_flows[1], retired, NULL),
                     DP_FLOW_RETIRE_DEFERRED);
    dp_pipeline_drain(&g_pipeline);
    for (i = 0U; i < TEST_FLOWS; i++) {
        assert_int_equal(dp_flow_inflight_count(&g_flows[i]), 0U);
    }
    assert_non_null(session->reclaim.entries);
    assert_int_equal(g_retired, 2U);
    dp_pipeline_free(&g_pipeline);
    assert_int_equal(rte_mempool_avail_count(g_pool), TEST_POOL_SIZE);
}

static void tick_count(struct dp_stage_ctx *ctx, uint64_t now)
{
    struct dp_count_state *counter = ctx->user_data;
    assert_true(now > 0U);
    counter->truncated++;
}

static void test_pipeline_stage_contexts(void **state)
{
    (void)state;
    struct dp_pipeline_params params;
    struct dp_count_state counters[2] = {0};
    struct dp_stage_ctx ctx[] = {{.user_data = &counters[0]}, {.user_data = &counters[1]}};
    struct dp_stage_ctx *contexts[] = {NULL, ctx};
    const struct dp_stage stages[] = {
        {.name = "first", .process = dp_count_stage_process, .timer = tick_count},
        {.name = "second", .process = dp_count_stage_process, .timer = tick_count},
    };
    char error[DP_PIPE_ERR_MAX];
    struct rte_mbuf *packets[2];
    uint32_t seq = 0U;
    base_params(&params, DP_SCHED_PIPELINE2);
    params.tier_cores[0] = 1U;
    params.tier_cores[1] = 1U;
    params.stages[1] = stages;
    params.stage_count[1] = 2U;
    params.stage_ctx = contexts;
    assert_int_equal(dp_pipeline_init(&g_pipeline, &params, error, sizeof(error)), 0);
    struct dp_pipe_core *worker = dp_pipeline_core(&g_pipeline, 1U, 0U);
    assert_int_equal(dp_pipe_core_poll_timed(worker), 0U);
    make_burst(packets, 2U, &seq, 4U);
    dp_pipe_ingest(dp_pipeline_core(&g_pipeline, 0U, 0U), packets, 2U, 0U, 1U);
    worker->last_timer_tsc = 0U;
    assert_int_equal(dp_pipe_core_poll_timed(worker), 2U);
    for (unsigned i = 0U; i < 2U; i++) {
        assert_int_equal(counters[i].packets, 2U);
        assert_int_equal(counters[i].truncated, 2U);
    }
    assert_int_equal(worker->count.packets, 0U);
    dp_pipeline_free(&g_pipeline);
}

/*
 * 多核压力：主线程充当 RX 级注入；1 个会话核持续创建/关闭会话并经 QSBR 延迟回收，
 * 2 个检测核既通过 pkt_meta.flow（受在途计数保护）也通过共享会话表（只受 QSBR 保护）
 * 读取会话；回收回调把魔数改为 DEAD，任何读到 DEAD 的情况都计为释放后使用。
 */
struct stress_flow {
    struct dp_flow flow;
    _Atomic uint32_t magic;
    uint32_t key;
    struct stress_flow *next_free;
};

#define STRESS_POOL 1024U
#define STRESS_KEYS 512U
#define STRESS_FLOWS 4099U
#define STRESS_PACKETS 200000U

static struct stress_flow g_stress[STRESS_POOL];
/* FIFO 空闲链：被回收的对象长时间保持 DEAD，便于检测过早回收。 */
static struct stress_flow *g_free_list;
static struct stress_flow *g_free_tail;
static struct stress_flow *_Atomic g_table[STRESS_KEYS];
static _Atomic uint32_t g_uaf;
static uint64_t g_session_seen;
static uint64_t g_retire_busy;

static void stress_free(void *ptr, void *arg)
{
    struct stress_flow *flow = ptr;

    (void)arg;
    atomic_store_explicit(&flow->magic, TEST_DEAD, memory_order_relaxed);
    flow->next_free = NULL;
    if (g_free_tail != NULL) {
        g_free_tail->next_free = flow;
    } else {
        g_free_list = flow;
    }
    g_free_tail = flow;
}

static uint16_t stress_session(struct dp_stage_ctx *ctx, struct rte_mbuf **packets, uint16_t count,
                               uint8_t *next)
{
    struct dp_pipe_core *core = dp_pipe_core_from_ctx(ctx);
    uint16_t i;

    /* 会话关闭只在批首进行（对应老化定时器），本批已绑定 flow 的报文不会被关闭误伤。 */
    for (i = 0U; i < count; i += 16U) {
        uint32_t victim_key = (uint32_t)((g_session_seen + i) >> 4) % STRESS_KEYS;
        struct stress_flow *victim =
            atomic_load_explicit(&g_table[victim_key], memory_order_relaxed);

        if (victim == NULL) {
            continue;
        }
        if (dp_flow_retire(&core->reclaim, &victim->flow, stress_free, NULL) ==
            DP_FLOW_RETIRE_DEFERRED) {
            atomic_store_explicit(&g_table[victim_key], NULL, memory_order_release);
        } else {
            g_retire_busy++;
        }
    }
    for (i = 0U; i < count; i++) {
        uint32_t key = pkt_flow(packets[i]) % STRESS_KEYS;
        struct stress_flow *flow = atomic_load_explicit(&g_table[key], memory_order_relaxed);

        if (flow == NULL && g_free_list != NULL) {
            flow = g_free_list;
            g_free_list = flow->next_free;
            if (g_free_list == NULL) {
                g_free_tail = NULL;
            }
            atomic_store_explicit(&flow->flow.cl0.inflight, 0U, memory_order_relaxed);
            flow->key = key;
            atomic_store_explicit(&flow->magic, TEST_ALIVE, memory_order_relaxed);
            atomic_store_explicit(&g_table[key], flow, memory_order_release);
        }
        pkt_meta_from_mbuf(packets[i])->flow = flow != NULL ? &flow->flow : NULL;
        next[i] = DP_NEXT_CONTINUE;
    }
    g_session_seen += count;
    return count;
}

static uint16_t stress_detect(struct dp_stage_ctx *ctx, struct rte_mbuf **packets, uint16_t count,
                              uint8_t *next)
{
    uint16_t i;

    for (i = 0U; i < count; i++) {
        struct dp_flow *flow = pkt_meta_from_mbuf(packets[i])->flow;
        uint32_t key = pkt_flow(packets[i]) % STRESS_KEYS;
        /* 读相邻键的会话：不受本报文在途计数保护，只靠 QSBR 宽限期。 */
        struct stress_flow *shared =
            atomic_load_explicit(&g_table[(key + 1U) % STRESS_KEYS], memory_order_acquire);
        int spin;

        if (flow != NULL && atomic_load_explicit(&((struct stress_flow *)(void *)flow)->magic,
                                                 memory_order_relaxed) != TEST_ALIVE) {
            atomic_fetch_add_explicit(&g_uaf, 1U, memory_order_relaxed);
        }
        if (shared != NULL) {
            /* 拉长读窗口，放大回收过早时的竞争。 */
            for (spin = 0; spin < 256; spin++) {
                rte_pause();
            }
            if (atomic_load_explicit(&shared->magic, memory_order_relaxed) == TEST_DEAD) {
                atomic_fetch_add_explicit(&g_uaf, 1U, memory_order_relaxed);
            }
        }
        next[i] = DP_NEXT_CONTINUE;
    }
    return dp_count_stage_process(ctx, packets, count, next);
}

static const struct dp_stage g_stress_session = {.name = "s_session", .process = stress_session};
static const struct dp_stage g_stress_detect = {.name = "s_detect", .process = stress_detect};

static void test_pipeline3_qsbr_stress(void **state)
{
    static const uint16_t lcore_ids[] = {0U, 1U, 2U, 3U};
    struct dp_pipeline_params params;
    struct dp_pipeline_totals totals;
    struct rte_mbuf *packets[DP_MAX_BURST];
    char error[DP_PIPE_ERR_MAX];
    struct dp_pipe_core *rx;
    uint32_t seq = 0U;
    uint32_t i;

    (void)state;
    if (rte_lcore_count() < 4U) {
        skip();
    }
    memset(g_stress, 0, sizeof(g_stress));
    g_free_list = NULL;
    g_free_tail = NULL;
    for (i = 0U; i < STRESS_POOL; i++) {
        stress_free(&g_stress[i], NULL);
    }
    for (i = 0U; i < STRESS_KEYS; i++) {
        atomic_init(&g_table[i], NULL);
    }
    atomic_init(&g_uaf, 0U);
    g_session_seen = 0U;
    g_retire_busy = 0U;
    base_params(&params, DP_SCHED_PIPELINE3);
    params.tier_cores[0] = 1U;
    params.tier_cores[1] = 1U;
    params.tier_cores[2] = 2U;
    params.stages[1] = &g_stress_session;
    params.stage_count[1] = 1U;
    params.stages[2] = &g_stress_detect;
    params.stage_count[2] = 1U;
    params.lcore_ids = lcore_ids;
    params.ring_size = 256U;
    params.full_policy = DP_PIPE_FULL_WAIT;
    params.wait_tsc = rte_get_tsc_hz() * 5U;
    assert_int_equal(dp_pipeline_init(&g_pipeline, &params, error, sizeof(error)), 0);
    for (i = 1U; i < g_pipeline.core_count; i++) {
        assert_int_equal(
            rte_eal_remote_launch(dp_pipe_core_main, &g_pipeline.cores[i], lcore_ids[i]), 0);
    }
    rx = dp_pipeline_core(&g_pipeline, 0U, 0U);
    while (seq < STRESS_PACKETS) {
        make_burst(packets, DP_MAX_BURST, &seq, STRESS_FLOWS);
        dp_pipe_ingest(rx, packets, DP_MAX_BURST, 0U, rte_rdtsc());
    }
    atomic_store_explicit(&rx->finished, true, memory_order_release);
    rte_eal_mp_wait_lcore();
    dp_pipeline_totals(&g_pipeline, &totals);
    printf("stress: packets=%" PRIu64 " deferred=%" PRIu64 " reclaimed=%" PRIu64 " busy=%" PRIu64
           " uaf=%u\n",
           totals.packets, totals.reclaim_deferred, totals.reclaim_done, g_retire_busy,
           atomic_load(&g_uaf));
    assert_int_equal(atomic_load(&g_uaf), 0U);
    assert_int_equal(totals.packets, seq);
    assert_int_equal(totals.drops, 0U);
    assert_true(totals.reclaim_done > 100U);
    dp_pipeline_free(&g_pipeline);
    assert_int_equal(rte_mempool_avail_count(g_pool), TEST_POOL_SIZE);
}

static void test_ordered_commit(void **state)
{
    struct dp_ordered order;
    _Atomic uint64_t cells[2];
    uint64_t first = 0U, second = 0U, third = 0U, fourth = 0U, ticket = 0U;
    uint16_t token = 0U;
    (void)state;

    assert_false(dp_ordered_init(&order, cells, 3U));
    assert_true(dp_ordered_init(&order, cells, RTE_DIM(cells)));
    assert_int_equal(dp_ordered_take(&order, 1U, 5U, &ticket, &token), DP_ORDERED_IDLE);
    assert_int_equal(dp_ordered_reserve_batch(&order, 1U, &first), 1U);
    assert_int_equal(dp_ordered_reserve_batch(&order, 1U, &second), 1U);
    assert_int_equal(dp_ordered_reserve_batch(&order, 1U, &ticket), 0U);
    assert_int_equal(atomic_load(&order.rejected), 1U);
    assert_false(dp_ordered_publish(&order, second + 1U, 3U));
    assert_true(dp_ordered_publish(&order, second, 2U));
    assert_false(dp_ordered_publish(&order, second, 3U));
    assert_int_equal(dp_ordered_take(&order, 2U, 5U, &ticket, &token), DP_ORDERED_IDLE);
    assert_true(dp_ordered_publish(&order, first, 1U));
    assert_int_equal(dp_ordered_take(&order, 3U, 5U, &ticket, &token), DP_ORDERED_READY);
    assert_int_equal(ticket, first);
    assert_int_equal(token, 1U);
    assert_int_equal(dp_ordered_reserve_batch(&order, 1U, &third), 1U);
    assert_int_equal(dp_ordered_take(&order, 3U, 5U, &ticket, &token), DP_ORDERED_READY);
    assert_int_equal(ticket, second);
    assert_int_equal(token, 2U);
    assert_int_equal(dp_ordered_reserve_batch(&order, 1U, &fourth), 1U);
    assert_true(dp_ordered_publish(&order, fourth, 4U));
    assert_int_equal(dp_ordered_take(&order, 4U, 5U, &ticket, &token), DP_ORDERED_IDLE);
    assert_int_equal(dp_ordered_take(&order, 8U, 5U, &ticket, &token), DP_ORDERED_IDLE);
    assert_int_equal(dp_ordered_take(&order, 9U, 5U, &ticket, &token), DP_ORDERED_EXPIRED);
    assert_int_equal(ticket, third);
    assert_int_equal(atomic_load(&order.expired), 1U);
    assert_false(dp_ordered_publish(&order, third, 3U));
    assert_int_equal(dp_ordered_take(&order, 9U, 5U, &ticket, &token), DP_ORDERED_READY);
    assert_int_equal(ticket, fourth);
    assert_int_equal(token, 4U);
    assert_int_equal(dp_ordered_take(&order, 9U, 5U, &ticket, &token), DP_ORDERED_IDLE);
}

static void test_ordered_reserve_batch(void **state)
{
    struct dp_ordered order;
    _Atomic uint64_t cells[4];
    uint64_t first = 0U, next = 0U, ticket = 0U;
    uint16_t token = 0U;
    (void)state;

    assert_true(dp_ordered_init(&order, cells, RTE_DIM(cells)));
    assert_int_equal(dp_ordered_reserve_batch(&order, 0U, &first), 0U);
    assert_int_equal(dp_ordered_reserve_batch(&order, 3U, &first), 3U);
    assert_int_equal(first, 0U);
    assert_int_equal(dp_ordered_reserve_batch(&order, 3U, &next), 1U);
    assert_int_equal(next, 3U);
    assert_int_equal(dp_ordered_reserve_batch(&order, 2U, &next), 0U);
    assert_int_equal(atomic_load(&order.rejected), 4U);
    assert_false(dp_ordered_publish(&order, 4U, 1U));
    for (uint64_t i = 4U; i != 0U; i--) {
        assert_true(dp_ordered_publish(&order, i - 1U, (uint16_t)i));
    }
    for (uint64_t i = 0U; i < 4U; i++) {
        assert_int_equal(dp_ordered_take(&order, 1U, 5U, &ticket, &token), DP_ORDERED_READY);
        assert_int_equal(ticket, i);
        assert_int_equal(token, i + 1U);
    }
    assert_int_equal(dp_ordered_reserve_batch(&order, 4U, &next), 4U);
    assert_int_equal(next, 4U);
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_init_rejects),
        cmocka_unit_test(test_pipeline2_dispatch),
        cmocka_unit_test(test_ring_full_drop),
        cmocka_unit_test(test_ring_full_wait_timeout),
        cmocka_unit_test(test_pressure_tail_samples),
        cmocka_unit_test(test_pipeline3_inflight),
        cmocka_unit_test(test_pipeline3_qsbr_stress),
        cmocka_unit_test(test_pipeline_stage_contexts),
        cmocka_unit_test(test_ordered_commit),
        cmocka_unit_test(test_ordered_reserve_batch),
    };

    return cmocka_run_group_tests(tests, setup, teardown);
}
