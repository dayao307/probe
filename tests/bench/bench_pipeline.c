/*
 * pipeline 调度开销微基准（单核内测量调度层本身，不含跨核缓存迁移）：
 *   RTC      ：dp_rtc_process_burst（计数阶段 + 释放）；
 *   pipeline2：RX 级 dp_pipe_ingest（分发 + SPSC 入队）→ Worker 级出队 + 计数 + 释放；
 *   pipeline3：再多一跳会话级（出队 + 在途计数 + 入队），会话级不挂阶段。
 * 三者阶段工作量相同，按 burst 交替执行以抵消频率漂移；输出 ns/包、每跳开销中位数，
 * 每跳开销中位数超过阈值（ns/包，默认 BENCH_LIMIT_NS）返回非 0。
 *
 * Pipeline scheduling overhead micro-benchmark (single core, scheduler cost only):
 * RTC vs pipeline2 (dispatch + SPSC ring hop) vs pipeline3 (one extra session hop).
 * Exits non-zero when the median per-hop overhead exceeds the limit in ns/packet.
 */

#include <inttypes.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <rte_cycles.h>
#include <rte_eal.h>
#include <rte_mbuf.h>

#include "dp_pipeline.h"
#include "dp_rtc.h"
#include "pkt_meta.h"

#define BENCH_POOL 2047U
#define BENCH_BURSTS 20000U
#define BENCH_ROUNDS 9U
#define BENCH_LIMIT_NS 40.0

static struct dp_rtc_worker g_worker;
static struct dp_pipeline g_p2;
static struct dp_pipeline g_p3;
static _Atomic bool g_stop;

static const struct dp_stage g_count[] = {
    {.name = "count", .process = dp_count_stage_process},
};

static int fill(struct rte_mempool *pool, struct rte_mbuf **packets, uint16_t length)
{
    uint16_t i;

    if (rte_pktmbuf_alloc_bulk(pool, packets, DP_MAX_BURST) != 0) {
        return -1;
    }
    for (i = 0U; i < DP_MAX_BURST; i++) {
        char *data = rte_pktmbuf_append(packets[i], length);

        if (data == NULL) {
            return -1;
        }
        memset(data, (int)i, length);
    }
    return 0;
}

static int timed_rtc(struct rte_mempool *pool, uint16_t length, uint64_t *cycles)
{
    struct rte_mbuf *packets[DP_MAX_BURST];
    uint64_t start;

    if (fill(pool, packets, length) != 0) {
        return -1;
    }
    start = rte_rdtsc_precise();
    dp_rtc_process_burst(&g_worker, packets, DP_MAX_BURST, 0U, start);
    *cycles += rte_rdtsc_precise() - start;
    return 0;
}

static int timed_pipe(struct dp_pipeline *pipeline, struct rte_mempool *pool, uint16_t length,
                      uint64_t *cycles)
{
    struct rte_mbuf *packets[DP_MAX_BURST];
    uint64_t start;
    uint8_t t;

    if (fill(pool, packets, length) != 0) {
        return -1;
    }
    start = rte_rdtsc_precise();
    dp_pipe_ingest(dp_pipeline_core(pipeline, 0U, 0U), packets, DP_MAX_BURST, 0U, start);
    for (t = 1U; t < pipeline->tier_count; t++) {
        (void)dp_pipe_core_poll_once(dp_pipeline_core(pipeline, t, 0U));
    }
    *cycles += rte_rdtsc_precise() - start;
    return 0;
}

static int run_round(struct rte_mempool *pool, uint16_t length, uint64_t *cycles)
{
    uint32_t b;

    cycles[0] = cycles[1] = cycles[2] = 0U;
    for (b = 0U; b < BENCH_BURSTS; b++) {
        int rc;

        /* 三者轮换先后顺序，干扰均匀分摊。 */
        switch (b % 3U) {
        case 0U:
            rc = timed_rtc(pool, length, &cycles[0]) | timed_pipe(&g_p2, pool, length, &cycles[1]) |
                 timed_pipe(&g_p3, pool, length, &cycles[2]);
            break;
        case 1U:
            rc = timed_pipe(&g_p2, pool, length, &cycles[1]) |
                 timed_pipe(&g_p3, pool, length, &cycles[2]) | timed_rtc(pool, length, &cycles[0]);
            break;
        default:
            rc = timed_pipe(&g_p3, pool, length, &cycles[2]) | timed_rtc(pool, length, &cycles[0]) |
                 timed_pipe(&g_p2, pool, length, &cycles[1]);
            break;
        }
        if (rc != 0) {
            return -1;
        }
    }
    return 0;
}

static int cmp_double(const void *a, const void *b)
{
    double x = *(const double *)a;
    double y = *(const double *)b;

    return (x > y) - (x < y);
}

static int init_pipeline(struct dp_pipeline *pipeline, enum dp_sched_mode mode)
{
    struct dp_pipeline_params params;
    char error[DP_PIPE_ERR_MAX];
    uint8_t last = mode == DP_SCHED_PIPELINE3 ? 2U : 1U;

    memset(&params, 0, sizeof(params));
    params.mode = mode;
    params.tier_cores[0] = 1U;
    params.tier_cores[1] = 1U;
    params.tier_cores[2] = 1U;
    params.stages[last] = g_count;
    params.stage_count[last] = 1U;
    params.burst = DP_MAX_BURST;
    params.ring_size = 1024U;
    params.high_watermark_pct = 80U;
    params.full_policy = DP_PIPE_FULL_DROP;
    params.socket_id = SOCKET_ID_ANY;
    params.stop = &g_stop;
    if (dp_pipeline_init(pipeline, &params, error, sizeof(error)) != 0) {
        fprintf(stderr, "pipeline init failed: %s\n", error);
        return -1;
    }
    return 0;
}

int main(int argc, char **argv)
{
    static const uint16_t lengths[] = {64U, 512U, 1500U};
    const char *lcore = getenv("PROBE_BENCH_LCORE");
    char *eal_argv[] = {argv[0], "--no-huge", "--no-pci", "--no-shconf",   "-m",
                        "128",   "-l",        "0",        "--log-level=3", NULL};
    struct rte_mempool *pool;
    uint16_t ports[1] = {0U};
    double limit = argc > 1 ? strtod(argv[1], NULL) : BENCH_LIMIT_NS;
    double worst = 0.0;
    size_t l;

    if (lcore != NULL && lcore[0] != '\0') {
        eal_argv[7] = (char *)lcore;
    }
    if (rte_eal_init((int)(sizeof(eal_argv) / sizeof(eal_argv[0])) - 1, eal_argv) < 0) {
        fprintf(stderr, "EAL init failed\n");
        return 2;
    }
    pool = rte_pktmbuf_pool_create("bench_pipe", BENCH_POOL, 0U, PKT_META_PRIV_SIZE,
                                   RTE_MBUF_DEFAULT_BUF_SIZE, SOCKET_ID_ANY);
    atomic_init(&g_stop, false);
    if (pool == NULL ||
        dp_rtc_worker_init(&g_worker, g_count, 1U, DP_MAX_BURST, ports, 1U, 0U, 0U, 0U, &g_stop,
                           0U) != 0 ||
        init_pipeline(&g_p2, DP_SCHED_PIPELINE2) != 0 ||
        init_pipeline(&g_p3, DP_SCHED_PIPELINE3) != 0) {
        fprintf(stderr, "benchmark init failed\n");
        return 2;
    }
    for (l = 0U; l < sizeof(lengths) / sizeof(lengths[0]); l++) {
        double hop2[BENCH_ROUNDS];
        double hop3[BENCH_ROUNDS];
        double packets = (double)BENCH_BURSTS * DP_MAX_BURST;
        double ns = 1e9 / (double)rte_get_tsc_hz() / packets;
        uint64_t best[3] = {UINT64_MAX, UINT64_MAX, UINT64_MAX};
        double median2;
        double median3;
        uint32_t r;
        int m;

        for (r = 0U; r < BENCH_ROUNDS; r++) {
            uint64_t cycles[3];

            if (run_round(pool, lengths[l], cycles) != 0 || cycles[0] == 0U) {
                fprintf(stderr, "mbuf allocation failed\n");
                return 2;
            }
            hop2[r] = ((double)cycles[1] - (double)cycles[0]) * ns;
            hop3[r] = ((double)cycles[2] - (double)cycles[0]) * ns / 2.0;
            for (m = 0; m < 3; m++) {
                best[m] = cycles[m] < best[m] ? cycles[m] : best[m];
            }
        }
        qsort(hop2, BENCH_ROUNDS, sizeof(hop2[0]), cmp_double);
        qsort(hop3, BENCH_ROUNDS, sizeof(hop3[0]), cmp_double);
        median2 = hop2[BENCH_ROUNDS / 2U];
        median3 = hop3[BENCH_ROUNDS / 2U];
        worst = median2 > worst ? median2 : worst;
        worst = median3 > worst ? median3 : worst;
        printf("len=%4u rtc %.2f ns/pkt  pipeline2 %.2f ns/pkt  pipeline3 %.2f ns/pkt  "
               "per-hop overhead median p2 %.2f ns (%.1f%%) p3 %.2f ns (%.1f%%)\n",
               lengths[l], (double)best[0] * ns, (double)best[1] * ns, (double)best[2] * ns,
               median2, median2 * 100.0 / ((double)best[0] * ns), median3,
               median3 * 100.0 / ((double)best[0] * ns));
    }
    printf("max per-hop overhead %.2f ns/pkt (limit %.2f ns/pkt)\n", worst, limit);
    dp_pipeline_free(&g_p2);
    dp_pipeline_free(&g_p3);
    rte_mempool_free(pool);
    (void)rte_eal_cleanup();
    return worst < limit ? 0 : 1;
}
