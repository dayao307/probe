/* T26 热路径微基准：缓存路径与触发路径 ns/包，写盘线程 Gbps。
 * Micro-benchmark: ns/packet for cache and trigger paths, writer Gbps. */
#include <stdlib.h>
#include <time.h>

#include "test_pcap_support.h"

#define BENCH_FLOWS 1024U
#define BENCH_ROUNDS 20000U
#define BENCH_LIMIT_NS 1000.0
#define BENCH_WRITER_PACKETS 200000U

static struct dp_flow flows[BENCH_FLOWS] __rte_cache_aligned;

static double now_ns(void)
{
    struct timespec ts;

    (void)clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec * 1e9 + (double)ts.tv_nsec;
}

static double run_path(struct dp_pcap_worker *worker, struct rte_ring *ring,
                       struct rte_mbuf **burst, bool trigger)
{
    struct dp_pcap_req reqs[DP_MAX_BURST * 2U];
    double start;

    for (unsigned int i = 0U; i < DP_MAX_BURST; i++) {
        struct dp_flow *flow = ((struct pkt_meta *)rte_mbuf_to_priv(burst[i]))->flow;

        flow->cl3.pcap_policy_flags = trigger ? DP_PCAP_FLOW_ALERT : 0U;
        if (trigger) {
            ((struct pkt_meta *)rte_mbuf_to_priv(burst[i]))->flags |= PKT_META_F_PCAP_CANDIDATE;
        }
    }
    start = now_ns();
    for (unsigned int round = 0U; round < BENCH_ROUNDS; round++) {
        dp_pcap_worker_process(worker, burst, DP_MAX_BURST);
        if (trigger) {
            unsigned int n =
                rte_ring_sc_dequeue_burst_elem(ring, reqs, sizeof(reqs[0]), RTE_DIM(reqs), NULL);

            for (unsigned int i = 0U; i < n; i++) {
                rte_pktmbuf_free(reqs[i].mbuf);
            }
        }
    }
    return (now_ns() - start) / ((double)BENCH_ROUNDS * DP_MAX_BURST);
}

static double run_writer(struct rte_mempool *pool, double *pps)
{
    char dir[] = "/var/tmp/pcap-bench-XXXXXX";
    struct dp_pcap_writer writer;
    struct dp_pcap_writer_params params;
    struct dp_pcap_writer_stats stats;
    struct rte_mbuf *m = pcap_test_packet(pool, NULL, 1500U, 1U, 1U);
    double start;

    if (m == NULL || mkdtemp(dir) == NULL) {
        return 0.0;
    }
    dp_pcap_writer_params_default(&params);
    params.directory = dir;
    params.shard_bytes = UINT64_C(64) << 20;
    params.ring_size = 4096U;
    if (!dp_pcap_writer_init(&writer, &params, 1U, SOCKET_ID_ANY)) {
        return 0.0;
    }
    start = now_ns();
    for (unsigned int i = 0U; i < BENCH_WRITER_PACKETS; i++) {
        struct dp_pcap_req req = {.mbuf = m, .reason = DP_PCAP_REASON_ALERT, .snaplen = 65535U};

        rte_mbuf_refcnt_update(m, 1);
        while (rte_ring_sp_enqueue_elem(dp_pcap_writer_ring(&writer, 0U), &req, sizeof(req)) != 0) {
            (void)dp_pcap_writer_poll(&writer);
        }
    }
    dp_pcap_writer_stop(&writer);
    double elapsed = now_ns() - start;

    dp_pcap_writer_stats_read(&writer, &stats);
    dp_pcap_writer_destroy(&writer);
    rte_pktmbuf_free(m);
    {
        char command[96];

        (void)snprintf(command, sizeof(command), "rm -rf %s", dir);
        (void)!system(command);
    }
    *pps = (double)stats.packets / (elapsed / 1e9);
    return (double)stats.bytes * 8.0 / elapsed;
}

int main(void)
{
    struct dp_pcap_policy policy;
    struct dp_pcap_policy_store store;
    struct dp_pcap_worker worker;
    struct dp_pcap_worker_params params = {.sessions = 4096U,
                                           .pre_capacity = 32U,
                                           .held_budget = 1U << 20,
                                           .idle_tsc = UINT64_MAX,
                                           .sweep_budget = 64U,
                                           .socket_id = SOCKET_ID_ANY};
    struct rte_mbuf *burst[DP_MAX_BURST];
    struct rte_mempool *pool;
    struct rte_ring *ring;
    double cache_ns;
    double trigger_ns;
    double gbps;
    double pps = 0.0;

    if (pcap_test_eal("bench-pcap-store", "512") < 0 ||
        (pool = pcap_test_pool("pcap_bench_pool", 16383U)) == NULL) {
        return 1;
    }
    ring = rte_ring_create_elem("pcap_bench_ring", sizeof(struct dp_pcap_req), 4096U, SOCKET_ID_ANY,
                                RING_F_SP_ENQ | RING_F_SC_DEQ);
    dp_pcap_policy_default(&policy);
    policy.first_n = 0U;
    dp_pcap_policy_store_init(&store, &policy);
    if (ring == NULL || !dp_pcap_worker_init(&worker, "pcap_bench", &params, &store, ring)) {
        return 1;
    }
    for (unsigned int i = 0U; i < DP_MAX_BURST; i++) {
        flows[i].cl0.first_tsc = i + 1U;
        burst[i] = pcap_test_packet(pool, &flows[i], 512U, i, i);
        if (burst[i] == NULL) {
            return 1;
        }
    }
    cache_ns = run_path(&worker, ring, burst, false);
    trigger_ns = run_path(&worker, ring, burst, true);
    dp_pcap_worker_destroy(&worker);
    rte_pktmbuf_free_bulk(burst, DP_MAX_BURST);
    gbps = run_writer(pool, &pps);
    printf("pcap 缓存路径: %.1f ns/包\n", cache_ns);
    printf("pcap 触发入环路径: %.1f ns/包\n", trigger_ns);
    printf("pcap 写盘线程: %.2f Gbps, %.0f 包/秒 (1500 B)\n", gbps, pps);
    if (cache_ns > BENCH_LIMIT_NS || trigger_ns > BENCH_LIMIT_NS || gbps <= 0.0) {
        fprintf(stderr, "微基准超出阈值 %.0f ns/包\n", BENCH_LIMIT_NS);
        return 1;
    }
    return 0;
}
