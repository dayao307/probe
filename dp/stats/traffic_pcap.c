#define _GNU_SOURCE

#include <pcap/pcap.h>
#include <sched.h>
#include <string.h>

#include <rte_cycles.h>
#include <rte_eal.h>

#include "decode.h"
#include "dp_pipeline.h"
#include "traffic_stats.h"

static struct dp_pipeline pipeline;
static struct traffic_minute result;

static uint16_t decode(struct dp_stage_ctx *ctx, struct rte_mbuf **mbufs, uint16_t count,
                       uint8_t *next)
{
    (void)ctx;
    for (uint16_t i = 0; i < count; ++i) {
        struct pkt_meta *meta = pkt_meta_from_mbuf(mbufs[i]);
        enum dp_decode_drop rc = dp_decode_packet(mbufs[i], meta, NULL);

        meta->app_proto_id =
            meta->key.l4_proto == 6U ? 11U : (meta->key.l4_proto == 17U ? 12U : 0U);
        next[i] = rc == DP_DECODE_OK ? DP_NEXT_CONTINUE : DP_NEXT_DROP;
    }
    return count;
}

static const struct dp_stage front = {.name = "stats-test-decode", .process = decode};

static struct rte_mbuf *read_packet(struct rte_mempool *pool, const uint8_t *bytes, uint32_t len)
{
    struct rte_mbuf *m = rte_pktmbuf_alloc(pool);
    if (m == NULL) {
        return NULL;
    }
    void *data = len <= UINT16_MAX ? rte_pktmbuf_append(m, (uint16_t)len) : NULL;
    if (data == NULL) {
        rte_pktmbuf_free(m);
        return NULL;
    }
    memcpy(data, bytes, len);
    return m;
}

static bool bench(struct rte_mempool *pool, pcap_t *capture, struct traffic_stats_worker *worker)
{
    struct rte_mbuf *packets[DP_MAX_BURST];
    uint8_t next[DP_MAX_BURST];
    uint16_t count = 0U;
    struct pcap_pkthdr *header;
    const u_char *bytes;
    const uint32_t rounds = 200000U;
    struct dp_stage_ctx ctx = {.user_data = worker};
    int status = 0;

    while (count < DP_MAX_BURST && (status = pcap_next_ex(capture, &header, &bytes)) == 1) {
        struct rte_mbuf *m = read_packet(pool, bytes, header->caplen);
        if (m == NULL) {
            status = PCAP_ERROR;
            break;
        }
        pkt_meta_init(pkt_meta_from_mbuf(m));
        (void)decode(NULL, &m, 1U, next);
        if (next[0] == DP_NEXT_CONTINUE) {
            packets[count++] = m;
        } else {
            rte_pktmbuf_free(m);
        }
    }
    bool ok = (status == PCAP_ERROR_BREAK || count == DP_MAX_BURST) && count != 0U;
    if (ok) {
        uint64_t start = rte_get_timer_cycles();
        for (uint32_t i = 0U; i < rounds; ++i) {
            (void)traffic_stats_stage.process(&ctx, packets, count, next);
        }
        uint64_t elapsed = rte_get_timer_cycles() - start;
        printf("traffic_stats: %.2f ns/packet (%u packets/burst)\n",
               (double)elapsed * 1e9 / ((double)rte_get_timer_hz() * rounds * count), count);
        traffic_stats_tick(worker, 60U);
        ok = traffic_stats_collect(&worker, 1U, 0U, &result) &&
             result.total.packets == (uint64_t)rounds * count;
    }
    rte_pktmbuf_free_bulk(packets, count);
    return ok;
}

static bool regress(struct rte_mempool *pool, pcap_t *capture, struct traffic_stats_worker *worker,
                    bool pipelined)
{
    struct dp_stage stages[] = {front, traffic_stats_stage};
    struct dp_stage_ctx ctx = {.user_data = worker};
    _Atomic bool stop = false;
    struct dp_pipe_core *rx = NULL, *middle = NULL, *last = NULL;
    char error[128];
    bool ok = false;
    struct pcap_pkthdr *header;
    const u_char *bytes;
    uint32_t index = 0U;
    int status;

    if (pipelined) {
        const struct dp_pipeline_params params = {.mode = DP_SCHED_PIPELINE3,
                                                  .tier_cores = {1U, 1U, 1U},
                                                  .stages = {NULL, &front, &traffic_stats_stage},
                                                  .stage_count = {0U, 1U, 1U},
                                                  .burst = DP_MAX_BURST,
                                                  .ring_size = 64U,
                                                  .high_watermark_pct = 80U,
                                                  .full_policy = DP_PIPE_FULL_DROP,
                                                  .socket_id = SOCKET_ID_ANY,
                                                  .stop = &stop};
        if (dp_pipeline_init(&pipeline, &params, error, sizeof(error)) != 0) {
            fprintf(stderr, "Pipeline init: %s\n", error);
            return false;
        }
        rx = dp_pipeline_core(&pipeline, 0U, 0U);
        middle = dp_pipeline_core(&pipeline, 1U, 0U);
        last = dp_pipeline_core(&pipeline, 2U, 0U);
        last->ctx.user_data = worker;
    }
    for (index = 0U; index < 1024U; ++index) {
        status = pcap_next_ex(capture, &header, &bytes);
        if (status == PCAP_ERROR_BREAK) {
            ok = true;
            break;
        }
        if (status != 1) {
            break;
        }
        struct rte_mbuf *m = read_packet(pool, bytes, header->caplen);
        if (m == NULL) {
            break;
        }
        const uint64_t tsc = index < 8U ? 10U : 60U;
        const uint16_t port = (uint16_t)(index % 2U);
        if (pipelined) {
            dp_pipe_ingest(rx, &m, 1U, port, tsc);
            if (dp_pipe_core_poll_once(middle) != 1U) {
                break;
            }
            (void)dp_pipe_core_poll_once(last);
        } else {
            struct pkt_meta *meta = pkt_meta_from_mbuf(m);
            struct dp_stage_run_result run;

            pkt_meta_init(meta);
            meta->timestamp_tsc = tsc;
            meta->port_id = port;
            enum dp_stage_status rc = dp_stage_run_rtc(&ctx, stages, RTE_DIM(stages), &m, 1U, &run);
            rte_pktmbuf_free(m);
            if (rc != DP_STAGE_OK) {
                break;
            }
        }
    }
    traffic_stats_tick(worker, 120U);
    for (uint64_t start = 0U; ok && start < 120U; start += 60U) {
        ok = traffic_stats_collect(&worker, 1U, start, &result) &&
             traffic_stats_write(stdout, &result, TRAFFIC_TOPN_DEFAULT);
    }
    struct traffic_sketch_result *sketch = traffic_sketch_result_create(1U);
    ok = ok && sketch != NULL;
    for (uint64_t start = 0U; ok && start < 120U; start += 60U) {
        ok = traffic_stats_sketch_collect(&worker, 1U, start, sketch) &&
             traffic_stats_sketch_write(stdout, sketch, 0U);
    }
    traffic_sketch_result_destroy(sketch);
    if (pipelined) {
        dp_pipeline_free(&pipeline);
    }
    return ok && fflush(stdout) == 0;
}

int main(int argc, char **argv)
{
    char error[PCAP_ERRBUF_SIZE], cores[32];
    int cpu = sched_getcpu();
    if (argc != 3 || cpu < 0 ||
        (strcmp(argv[2], "rtc") != 0 && strcmp(argv[2], "pipeline") != 0 &&
         strcmp(argv[2], "bench") != 0)) {
        fprintf(stderr, "Usage: traffic-pcap CAPTURE rtc|pipeline|bench\n");
        return 1;
    }
    (void)snprintf(cores, sizeof(cores), "0@%d", cpu);
    char *eal[] = {"traffic-pcap", "--lcores",       cores,           "--no-huge", "--no-pci",
                   "--no-shconf",  "--no-telemetry", "--log-level=3", NULL};
    if (rte_eal_init((int)RTE_DIM(eal) - 1, eal) < 0) {
        return 1;
    }
    struct rte_mempool *pool = rte_pktmbuf_pool_create(
        "traffic_fixture", 127U, 0U, PKT_META_PRIV_SIZE, RTE_MBUF_DEFAULT_BUF_SIZE, SOCKET_ID_ANY);
    struct traffic_stats_worker *w = traffic_stats_create(SOCKET_ID_ANY, 0U, 1U, 0U, 60U);
    pcap_t *capture = pcap_open_offline(argv[1], error);
    bool ok = false;
    if (pool != NULL && w != NULL && capture != NULL && pcap_datalink(capture) == DLT_EN10MB) {
        ok = strcmp(argv[2], "bench") == 0
                 ? bench(pool, capture, w)
                 : regress(pool, capture, w, strcmp(argv[2], "pipeline") == 0);
    }
    if (capture != NULL) {
        pcap_close(capture);
    }
    traffic_stats_destroy(w);
    rte_mempool_free(pool);
    (void)rte_eal_cleanup();
    return ok ? 0 : 1;
}
