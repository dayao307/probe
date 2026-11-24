/*
 * RTC 调度开销微基准：同一批报文分别走
 *   基线：直接填 pkt_meta → 调用计数阶段 → 批量释放；
 *   RTC ：dp_rtc_process_burst（dp_stage_run_rtc 调度 + 统计 + 释放）。
 * 两者阶段工作量完全相同，差值即调度层开销。输出 ns/包与各轮开销中位数，
 * 中位数超过阈值返回非 0。
 */

#include <inttypes.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <rte_cycles.h>
#include <rte_eal.h>
#include <rte_mbuf.h>

#include "dp_rtc.h"
#include "pkt_meta.h"

#define BENCH_POOL 1023U
#define BENCH_BURSTS 20000U
#define BENCH_ROUNDS 9U
#define BENCH_LIMIT_PCT 3.0

static struct dp_rtc_worker g_worker;
static _Atomic bool g_stop;

static const struct dp_stage g_stages[] = {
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

static int timed_baseline(struct rte_mempool *pool, uint16_t length, uint64_t *cycles)
{
    struct rte_mbuf *packets[DP_MAX_BURST];
    uint8_t next[DP_MAX_BURST];
    uint64_t start;
    uint64_t now;
    uint16_t i;

    if (fill(pool, packets, length) != 0) {
        return -1;
    }
    start = rte_rdtsc_precise();
    now = start;
    for (i = 0U; i < DP_MAX_BURST; i++) {
        struct pkt_meta *meta = pkt_meta_from_mbuf(packets[i]);

        pkt_meta_init(meta);
        meta->timestamp_tsc = now;
        meta->port_id = 0U;
        meta->queue_id = 0U;
    }
    (void)dp_count_stage_process(&g_worker.ctx, packets, DP_MAX_BURST, next);
    dp_stats_add(&g_worker.stats, DP_STAT_PACKETS, DP_MAX_BURST);
    rte_pktmbuf_free_bulk(packets, DP_MAX_BURST);
    *cycles += rte_rdtsc_precise() - start;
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

/*
 * 一轮内按 burst 交替执行基线与 RTC（奇偶轮换先后顺序），只计处理段周期、
 * 不计构造报文的分配与填充。这样 CPU 频率漂移和共享主机的干扰同时作用于两侧，
 * 差值只剩调度层本身。
 */
static int run_round(struct rte_mempool *pool, uint16_t length, uint64_t *base, uint64_t *rtc)
{
    uint32_t b;

    *base = 0U;
    *rtc = 0U;
    for (b = 0U; b < BENCH_BURSTS; b++) {
        int rc;

        if ((b & 1U) == 0U) {
            rc = timed_baseline(pool, length, base);
            rc |= timed_rtc(pool, length, rtc);
        } else {
            rc = timed_rtc(pool, length, rtc);
            rc |= timed_baseline(pool, length, base);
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

int main(int argc, char **argv)
{
    static const uint16_t lengths[] = {64U, 512U, 1500U};
    const char *lcore = getenv("PROBE_BENCH_LCORE");
    char *eal_argv[] = {argv[0], "--no-huge", "--no-pci", "--no-shconf",   "-m",
                        "128",   "-l",        "0",        "--log-level=3", NULL};
    struct rte_mempool *pool;
    uint16_t ports[1] = {0U};
    double limit = argc > 1 ? strtod(argv[1], NULL) : BENCH_LIMIT_PCT;
    double worst = 0.0;
    size_t l;

    if (lcore != NULL && lcore[0] != '\0') {
        eal_argv[7] = (char *)lcore;
    }
    if (rte_eal_init((int)(sizeof(eal_argv) / sizeof(eal_argv[0])) - 1, eal_argv) < 0) {
        fprintf(stderr, "EAL 初始化失败\n");
        return 2;
    }
    pool = rte_pktmbuf_pool_create("bench_rtc", BENCH_POOL, 0U, PKT_META_PRIV_SIZE,
                                   RTE_MBUF_DEFAULT_BUF_SIZE, SOCKET_ID_ANY);
    atomic_init(&g_stop, false);
    if (pool == NULL || dp_rtc_worker_init(&g_worker, g_stages, 1U, DP_MAX_BURST, ports, 1U, 0U, 0U,
                                           0U, &g_stop, 0U) != 0) {
        fprintf(stderr, "基准初始化失败\n");
        return 2;
    }
    for (l = 0U; l < sizeof(lengths) / sizeof(lengths[0]); l++) {
        double ratios[BENCH_ROUNDS];
        double packets = (double)BENCH_BURSTS * DP_MAX_BURST;
        double hz = (double)rte_get_tsc_hz();
        uint64_t best_base = UINT64_MAX;
        uint64_t best_rtc = UINT64_MAX;
        double overhead;
        uint32_t r;

        for (r = 0U; r < BENCH_ROUNDS; r++) {
            uint64_t base;
            uint64_t rtc;

            if (run_round(pool, lengths[l], &base, &rtc) != 0 || base == 0U) {
                fprintf(stderr, "mbuf 分配失败\n");
                return 2;
            }
            ratios[r] = ((double)rtc - (double)base) * 100.0 / (double)base;
            best_base = base < best_base ? base : best_base;
            best_rtc = rtc < best_rtc ? rtc : best_rtc;
        }
        qsort(ratios, BENCH_ROUNDS, sizeof(ratios[0]), cmp_double);
        overhead = ratios[BENCH_ROUNDS / 2U];
        worst = overhead > worst ? overhead : worst;
        printf("len=%4u 基线 %.2f ns/包  RTC %.2f ns/包  调度开销中位数 %.2f%%（%u 轮 "
               "%.2f%%~%.2f%%）\n",
               lengths[l], (double)best_base * 1e9 / hz / packets,
               (double)best_rtc * 1e9 / hz / packets, overhead, BENCH_ROUNDS, ratios[0],
               ratios[BENCH_ROUNDS - 1U]);
    }
    printf("最大调度开销 %.2f%%（阈值 %.2f%%）\n", worst, limit);
    rte_mempool_free(pool);
    (void)rte_eal_cleanup();
    return worst < limit ? 0 : 1;
}
