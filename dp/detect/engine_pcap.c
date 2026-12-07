/* author : devin_ai */
#define _GNU_SOURCE

#include "engine_fixture.h"

#include "decode.h"
#include "dp_pipeline.h"
#include "flow.h"
#include "pkt_meta.h"

#include <inttypes.h>
#include <pcap/pcap.h>
#include <rte_eal.h>
#include <sched.h>
#include <stdio.h>
#include <time.h>

static const struct engine_context request_context = {
    .flags = ENGINE_STATE_KNOWN | ENGINE_ESTABLISHED | ENGINE_TIME_KNOWN,
};

static uint16_t decode(struct dp_stage_ctx *ctx, struct rte_mbuf **packets, uint16_t count,
                       uint8_t *next)
{
    (void)ctx;
    for (uint16_t i = 0; i < count; i++) {
        next[i] = dp_decode_packet(packets[i], pkt_meta_from_mbuf(packets[i]), NULL) == DP_DECODE_OK
                      ? DP_NEXT_CONTINUE
                      : DP_NEXT_DROP;
    }
    return count;
}

static uint32_t buffers(void *arg, const struct rte_mbuf *packet, const struct pkt_meta *meta,
                        struct detect_buf *out, uint32_t capacity)
{
    (void)arg;
    const uint32_t available = rte_pktmbuf_data_len(packet);
    if (capacity == 0 || meta->payload_offset > available ||
        meta->payload_length > available - meta->payload_offset)
        return 0;
    return detect_buf_init(out, RULE_BUFFER_PAYLOAD,
                           rte_pktmbuf_mtod_offset(packet, const uint8_t *, meta->payload_offset),
                           meta->payload_length,
                           meta->flags & PKT_META_F_TRUNCATED ? DETECT_BUF_F_TRUNCATED : 0)
               ? 1U
               : 0U;
}

static void fixture_context(void *arg, const struct rte_mbuf *packet, const struct pkt_meta *meta,
                            struct engine_context *out)
{
    (void)arg;
    (void)packet;
    *out = request_context;
    out->time_ns = meta->timestamp_tsc;
}

static void emit(void *arg, const struct engine_alert *alert)
{
    (void)arg;
    printf("{\"sid\":%u,\"rev\":%u,\"session_id\":%" PRIu64 ",\"hits\":[", alert->sid, alert->rev,
           alert->session_id);
    for (uint8_t i = 0; i < alert->hit_count; i++) {
        const struct engine_hit *hit = &alert->hits[i];
        printf("%s{\"buffer\":%u,\"start\":%u,\"end\":%u}", i == 0 ? "" : ",", hit->buffer_id,
               hit->start, hit->end);
    }
    puts("]}");
}

static void count_hit(void *arg, const struct engine_alert *alert)
{
    (void)alert;
    uint32_t *matches = arg;
    (*matches)++;
}

static double elapsed_ns(const struct timespec *start, const struct timespec *end)
{
    return (double)(end->tv_sec - start->tv_sec) * 1e9 + (double)(end->tv_nsec - start->tv_nsec);
}

static bool benchmark(struct rte_mbuf *m, struct engine_worker *worker, struct dp_flow *flow)
{
    struct pkt_meta *meta = pkt_meta_from_mbuf(m);
    struct detect_buf buf;
    pkt_meta_init(meta);
    if (dp_decode_packet(m, meta, NULL) != DP_DECODE_OK || buffers(NULL, m, meta, &buf, 1) != 1)
        return false;
    meta->flow = flow;
    meta->direction = PKT_DIR_C2S;

    const uint32_t iterations = 1000000;
    uint32_t matches = 0;
    struct timespec t0, t1;
    if (clock_gettime(CLOCK_MONOTONIC, &t0) != 0)
        return false;
    for (uint32_t i = 0; i < iterations; i++)
        engine_scan(worker, &buf, 1, meta, &request_context, count_hit, &matches);
    if (clock_gettime(CLOCK_MONOTONIC, &t1) != 0)
        return false;
    printf("Detection: %.1f ns/packet (%u scans, %u matches)\n", elapsed_ns(&t0, &t1) / iterations,
           iterations, matches);
    return matches == 2U * iterations;
}

static uint16_t mock_flow(struct dp_stage_ctx *ctx, struct rte_mbuf **packets, uint16_t count,
                          uint8_t *next)
{
    for (uint16_t i = 0; i < count; i++) {
        struct pkt_meta *meta = pkt_meta_from_mbuf(packets[i]);
        meta->flow = ((struct engine_stage_ctx *)ctx->user_data)->arg;
        meta->direction = PKT_DIR_C2S;
        next[i] = DP_NEXT_CONTINUE;
    }
    return count;
}

static bool run(pcap_t *capture, struct rte_mempool *pool, struct engine_worker *worker,
                const char *mode)
{
    const struct dp_stage stages[] = {{.name = "detect-decode", .process = decode},
                                      {.name = "detect-fixture-flow", .process = mock_flow},
                                      dp_detect_stage};
    struct dp_flow flow;
    dp_flow_init(&flow, 0, 1);
    struct engine_stage_ctx adapter = {
        .worker = worker,
        .buffers = buffers,
        .context = fixture_context,
        .alert = emit,
        .arg = &flow,
    };
    struct dp_stage_ctx ctx = {.user_data = &adapter};
    struct dp_pipeline pipeline;
    struct dp_pipe_core *rx = NULL, *mid = NULL, *last = NULL;
    _Atomic bool stop = false;
    const bool piped = strcmp(mode, "pipeline") == 0, bench = strcmp(mode, "bench") == 0;
    if (piped) {
        const struct dp_pipeline_params params = {
            .mode = DP_SCHED_PIPELINE3,
            .tier_cores = {1, 1, 1},
            .stages = {NULL, &stages[0], &stages[2]},
            .stage_count = {0, 2, 1},
            .burst = DP_MAX_BURST,
            .ring_size = 64,
            .high_watermark_pct = 80,
            .full_policy = DP_PIPE_FULL_DROP,
            .socket_id = SOCKET_ID_ANY,
            .stop = &stop,
        };
        char error[128];
        if (dp_pipeline_init(&pipeline, &params, error, sizeof(error)) != 0) {
            fprintf(stderr, "Pipeline init: %s\n", error);
            return false;
        }
        rx = dp_pipeline_core(&pipeline, 0, 0);
        mid = dp_pipeline_core(&pipeline, 1, 0);
        last = dp_pipeline_core(&pipeline, 2, 0);
        mid->ctx.user_data = &adapter;
        last->ctx.user_data = &adapter;
    }

    bool ok = false;
    for (uint32_t i = 0; i < 4096; i++) {
        struct pcap_pkthdr *hdr;
        const u_char *bytes;
        const int status = pcap_next_ex(capture, &hdr, &bytes);
        if (status == PCAP_ERROR_BREAK) {
            ok = !bench && i != 0;
            break;
        }
        if (status != 1 || hdr->caplen != hdr->len || hdr->caplen > UINT16_MAX)
            break;
        struct rte_mbuf *m = rte_pktmbuf_alloc(pool);
        void *dst = m == NULL ? NULL : rte_pktmbuf_append(m, (uint16_t)hdr->caplen);
        if (dst == NULL) {
            rte_pktmbuf_free(m);
            break;
        }
        memcpy(dst, bytes, hdr->caplen);
        if (bench) {
            ok = benchmark(m, worker, &flow);
            rte_pktmbuf_free(m);
            break;
        }
        if (piped) {
            dp_pipe_ingest(rx, &m, 1, 0, UINT64_C(1700000000000000000) + i);
            if (dp_pipe_core_poll_once(mid) != 1 || dp_pipe_core_poll_once(last) != 1)
                break;
        } else {
            pkt_meta_init(pkt_meta_from_mbuf(m));
            pkt_meta_from_mbuf(m)->timestamp_tsc = UINT64_C(1700000000000000000) + i;
            struct dp_stage_run_result result;
            const enum dp_stage_status rc =
                dp_stage_run_rtc(&ctx, stages, RTE_DIM(stages), &m, 1, &result);
            rte_pktmbuf_free(m);
            if (rc != DP_STAGE_OK)
                break;
        }
    }
    if (piped)
        dp_pipeline_free(&pipeline);
    engine_flow_release(worker, &flow);
    return ok;
}

int main(int argc, char **argv)
{
    if (argc != 3 || (strcmp(argv[2], "rtc") != 0 && strcmp(argv[2], "pipeline") != 0 &&
                      strcmp(argv[2], "bench") != 0)) {
        fprintf(stderr, "Usage: engine-pcap capture.pcap rtc|pipeline|bench\n");
        return 1;
    }
    char core[32];
    (void)snprintf(core, sizeof(core), "0@%d", sched_getcpu());
    char *eal[] = {"engine-pcap",    "--lcores",      core, "--no-huge", "--no-pci", "--no-shconf",
                   "--no-telemetry", "--log-level=3", NULL};
    if (rte_eal_init((int)RTE_DIM(eal) - 1, eal) < 0)
        return 1;
    struct rte_mempool *pool = rte_pktmbuf_pool_create("detect-replay", 127, 0, PKT_META_PRIV_SIZE,
                                                       RTE_MBUF_DEFAULT_BUF_SIZE, SOCKET_ID_ANY);
    char error[PCAP_ERRBUF_SIZE];
    pcap_t *capture = pcap_open_offline(argv[1], error);
    if (capture == NULL)
        fprintf(stderr, "PCAP open: %s\n", error);
    struct rule *rules[ENGINE_FIXTURE_RULES] = {0};
    struct engine_db *db = engine_fixture_build(rules);
    struct engine_worker *worker = engine_worker_create(db, SOCKET_ID_ANY, true);
    const bool ok = pool != NULL && capture != NULL && pcap_datalink(capture) == DLT_EN10MB &&
                    worker != NULL && run(capture, pool, worker, argv[2]);
    engine_worker_destroy(worker);
    engine_db_destroy(db);
    engine_fixture_free(rules);
    if (capture != NULL)
        pcap_close(capture);
    rte_mempool_free(pool);
    (void)rte_eal_cleanup();
    return ok ? 0 : 1;
}
