#define _GNU_SOURCE

#include <inttypes.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include <pcap/pcap.h>
#include <rte_cycles.h>

#include "../decode/test_mbuf.h"
#include "../flow/reasm_test_eal.h"
#include "app_ndpi.h"
#include "dp_pipeline.h"
#include "flow.h"

#define FRAME_BYTES 2048U

static struct dp_flow flow;
static struct dp_pipeline pipeline;
static unsigned packet_index;

static uint16_t decode_and_bind(struct dp_stage_ctx *ctx, struct rte_mbuf **packets, uint16_t count,
                                uint8_t *next)
{
    (void)ctx;
    for (uint16_t i = 0U; i < count; i++) {
        struct pkt_meta *meta = pkt_meta_from_mbuf(packets[i]);
        if (dp_decode_packet(packets[i], meta, NULL) == DP_DECODE_OK) {
            meta->flow = &flow;
            meta->direction =
                rte_be_to_cpu_16(meta->key.src_port) == 8443U ? PKT_DIR_S2C : PKT_DIR_C2S;
            next[i] = DP_NEXT_CONTINUE;
        } else {
            next[i] = DP_NEXT_DROP;
        }
    }
    return count;
}

static uint16_t record(struct dp_stage_ctx *ctx, struct rte_mbuf **packets, uint16_t count,
                       uint8_t *next)
{
    const struct app_ndpi_stats *stats = app_ndpi_worker_stats(ctx->user_data);
    for (uint16_t i = 0U; i < count; i++) {
        const struct pkt_meta *meta = pkt_meta_from_mbuf(packets[i]);
        printf("{\"packet\":%u,\"flow_app_id\":%u,\"packet_app_id\":%u,\"state\":%u,"
               "\"submitted\":%" PRIu64 ",\"active\":%u}\n",
               ++packet_index, flow.cl2.app_id, meta->app_proto_id,
               (unsigned)app_ndpi_flow_status(&flow), stats->submitted, stats->active);
        next[i] = DP_NEXT_CONTINUE;
    }
    return count;
}

static bool replay(pcap_t *capture, struct app_ndpi_worker *worker, bool pipelined)
{
    const struct dp_stage stages[] = {
        {.name = "app-test-decode", .process = decode_and_bind, .flags = DP_STAGE_F_FLOW_WRITE},
        app_ndpi_stage,
        {.name = "app-test-record", .process = record},
    };
    struct dp_stage_ctx ctx = {.user_data = worker};
    _Atomic bool stop = false;
    struct dp_pipe_core *rx = NULL, *middle = NULL, *last = NULL;
    const struct dp_pipeline_params params = {
        .mode = DP_SCHED_PIPELINE3,
        .tier_cores = {1U, 1U, 1U},
        .stages = {NULL, stages, stages + 1},
        .stage_count = {0U, 1U, 2U},
        .burst = DP_MAX_BURST,
        .ring_size = 64U,
        .high_watermark_pct = 80U,
        .full_policy = DP_PIPE_FULL_DROP,
        .socket_id = SOCKET_ID_ANY,
        .stop = &stop,
    };
    struct rte_mempool *pool = rte_pktmbuf_pool_create("app-ndpi-pcap", 31U, 0U, PKT_META_PRIV_SIZE,
                                                       RTE_MBUF_DEFAULT_BUF_SIZE, SOCKET_ID_ANY);
    if (pool == NULL) {
        return false;
    }
    if (pipelined) {
        char error[DP_PIPE_ERR_MAX];
        if (dp_pipeline_init(&pipeline, &params, error, sizeof(error)) != 0) {
            fprintf(stderr, "Pipeline init: %s\n", error);
            rte_mempool_free(pool);
            return false;
        }
        rx = dp_pipeline_core(&pipeline, 0U, 0U);
        middle = dp_pipeline_core(&pipeline, 1U, 0U);
        last = dp_pipeline_core(&pipeline, 2U, 0U);
        last->ctx.user_data = worker;
    }
    bool ok = false;
    struct pcap_pkthdr *header;
    const u_char *bytes;
    for (uint32_t i = 0U; i < 1024U; i++) {
        int status = pcap_next_ex(capture, &header, &bytes);
        if (status == PCAP_ERROR_BREAK) {
            ok = packet_index == i && packet_index != 0U;
            break;
        }
        if (status != 1 || header->caplen > FRAME_BYTES) {
            break;
        }
        struct rte_mbuf *packet = rte_pktmbuf_alloc(pool);
        if (packet == NULL) {
            break;
        }
        void *data = rte_pktmbuf_append(packet, (uint16_t)header->caplen);
        if (data == NULL) {
            rte_pktmbuf_free(packet);
            break;
        }
        memcpy(data, bytes, header->caplen);
        uint64_t tsc = UINT64_C(1700000000000000) + 1000U * i;
        if (pipelined) {
            dp_pipe_ingest(rx, &packet, 1U, 0U, tsc);
            if (dp_pipe_core_poll_once(middle) != 1U || dp_pipe_core_poll_once(last) != 1U) {
                break;
            }
        } else {
            struct pkt_meta *meta = pkt_meta_from_mbuf(packet);
            pkt_meta_init(meta);
            meta->timestamp_tsc = tsc;
            struct dp_stage_run_result result;
            enum dp_stage_status rc =
                dp_stage_run_rtc(&ctx, stages, RTE_DIM(stages), &packet, 1U, &result);
            rte_pktmbuf_free(packet);
            if (rc != DP_STAGE_OK || result.completed != 1U) {
                break;
            }
        }
    }
    if (pipelined) {
        dp_pipeline_free(&pipeline);
    }
    rte_mempool_free(pool);
    return ok && atomic_load_explicit(&flow.cl0.inflight, memory_order_acquire) == 0U;
}

static bool bench(pcap_t *capture, struct app_ndpi_worker *worker)
{
    struct decode_test_packet frames[DP_MAX_BURST] = {0};
    uint8_t payloads[DP_MAX_BURST][FRAME_BYTES];
    struct rte_mbuf *packets[DP_MAX_BURST];
    uint8_t next[DP_MAX_BURST];
    struct dp_stage_ctx ctx = {.user_data = worker};
    struct pcap_pkthdr *header;
    const u_char *bytes;
    uint16_t count = 0U;
    const uint32_t rounds = 100000U;
    for (uint16_t i = 0U; i < DP_MAX_BURST && pcap_next_ex(capture, &header, &bytes) == 1; i++) {
        if (header->caplen > FRAME_BYTES) {
            return false;
        }
        memcpy(payloads[count], bytes, header->caplen);
        struct rte_mbuf *packet = &frames[count].mbuf;
        decode_test_mbuf(packet, payloads[count], (uint16_t)header->caplen);
        (void)decode_and_bind(NULL, &packet, 1U, next);
        if (next[0] == DP_NEXT_CONTINUE && frames[count].meta.payload_length != 0U) {
            packets[count++] = packet;
        }
    }
    if (count == 0U) {
        return false;
    }
    const double ns_per_tick = 1e9 / (double)rte_get_timer_hz();
    const double total = (double)rounds * count;
    uint64_t start = rte_get_timer_cycles();
    for (uint32_t i = 0U; i < rounds; i++) {
        flow.cl2.recognition_state = APP_NDPI_NEW;
        flow.cl2.app_id = 0U;
        (void)app_ndpi_stage.process(&ctx, packets, count, next);
        (void)app_ndpi_flow_close(worker, &flow);
    }
    uint64_t elapsed = rte_get_timer_cycles() - start;
    const uint64_t submitted = app_ndpi_worker_stats(worker)->submitted;
    printf("app_ndpi classify: %.2f ns/packet (%" PRIu64 " submitted)\n",
           (double)elapsed * ns_per_tick / total, submitted);
    start = rte_get_timer_cycles();
    for (uint32_t i = 0U; i < rounds; i++) {
        (void)app_ndpi_stage.process(&ctx, packets, count, next);
    }
    elapsed = rte_get_timer_cycles() - start;
    printf("app_ndpi complete: %.2f ns/packet\n", (double)elapsed * ns_per_tick / total);
    return app_ndpi_worker_stats(worker)->classified == rounds &&
           app_ndpi_worker_stats(worker)->submitted == submitted;
}

static struct app_ndpi_worker *create_worker(void)
{
    int out = dup(STDOUT_FILENO);
    if (out < 0) {
        return NULL;
    }
    struct app_ndpi_worker *worker = NULL;
    if (dup2(STDERR_FILENO, STDOUT_FILENO) >= 0) {
        worker = app_ndpi_worker_create(4U, 1000000U, SOCKET_ID_ANY);
        (void)fflush(stdout);
        if (dup2(out, STDOUT_FILENO) < 0) {
            (void)app_ndpi_worker_destroy(worker);
            worker = NULL;
        }
    }
    (void)close(out);
    return worker;
}

int main(int argc, char **argv)
{
    if (argc != 3 || (strcmp(argv[1], "rtc") != 0 && strcmp(argv[1], "pipeline") != 0 &&
                      strcmp(argv[1], "bench") != 0)) {
        fprintf(stderr, "Usage: app-ndpi-pcap rtc|pipeline|bench CAPTURE\n");
        return 1;
    }
    if (reasm_test_eal_init("app-ndpi-pcap") < 0 || !app_ndpi_init()) {
        return 1;
    }
    struct app_ndpi_worker *worker = create_worker();
    char error[PCAP_ERRBUF_SIZE];
    pcap_t *capture = pcap_open_offline(argv[2], error);
    bool ok = false;
    if (worker != NULL && capture != NULL && pcap_datalink(capture) == DLT_EN10MB) {
        ok = strcmp(argv[1], "bench") == 0
                 ? bench(capture, worker)
                 : replay(capture, worker, strcmp(argv[1], "pipeline") == 0);
    }
    if (capture != NULL) {
        pcap_close(capture);
    }
    if (worker != NULL) {
        ok = app_ndpi_flow_close(worker, &flow) && ok;
        ok = app_ndpi_worker_destroy(worker) && ok;
    }
    (void)rte_eal_cleanup();
    return ok ? 0 : 1;
}
