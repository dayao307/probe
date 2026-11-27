#define _GNU_SOURCE

#include <pcap/pcap.h>
#include <sched.h>
#include <string.h>

#include <rte_eal.h>

#include "dp_pipeline.h"
#include "test_fixture.h"

struct fixture_worker {
    struct dp_output_queue *queue;
    uint64_t sequence;
    bool failed;
};

/* 不依赖 T28 的末级事件生产桩。 / Final-stage event producer standing in for T28. */
static uint16_t emit(struct dp_stage_ctx *ctx, struct rte_mbuf **packets, uint16_t count,
                     uint8_t *next)
{
    struct fixture_worker *worker = ctx->user_data;
    for (uint16_t i = 0; i < count; i++) {
        uint8_t data[SAMPLE_SIZE];
        uint32_t len = sample_session(data, ++worker->sequence, rte_pktmbuf_pkt_len(packets[i]));
        if (!dp_output_submit(worker->queue, data, len)) {
            worker->failed = true;
        }
        next[i] = DP_NEXT_CONTINUE;
    }
    return count;
}

static uint16_t prepare(struct dp_stage_ctx *ctx, struct rte_mbuf **packets, uint16_t count,
                        uint8_t *next)
{
    (void)ctx;
    (void)packets;
    memset(next, DP_NEXT_CONTINUE, count);
    return count;
}

static int replay(const char *filename, const char *output_file, bool pipeline3)
{
    static struct dp_pipeline pipeline;
    char error[PCAP_ERRBUF_SIZE];
    pcap_t *pcap = pcap_open_offline(filename, error);
    if (pcap == NULL) {
        return 1;
    }
    struct rte_mempool *pool = rte_pktmbuf_pool_create("test_out", 127U, 0U, PKT_META_PRIV_SIZE,
                                                       RTE_MBUF_DEFAULT_BUF_SIZE, SOCKET_ID_ANY);
    struct rte_mbuf *packets[DP_MAX_BURST];
    struct dp_event_slot ready[64], recycle[64];
    uint8_t arena[64U * SAMPLE_SIZE];
    struct dp_output_queue queue;
    struct dp_output *out = NULL;
    uint16_t count = 0U;
    int result = 1;
    if (pool == NULL ||
        !dp_output_queue_init(&queue, ready, recycle, arena, sizeof(arena), 64U, SAMPLE_SIZE)) {
        goto done;
    }
    struct pcap_pkthdr *header;
    const u_char *payload;
    int status;
    while ((status = pcap_next_ex(pcap, &header, &payload)) == 1) {
        if (count >= DP_MAX_BURST || header->caplen > UINT16_MAX) {
            goto done;
        }
        struct rte_mbuf *packet = rte_pktmbuf_alloc(pool);
        if (packet == NULL) {
            goto done;
        }
        packets[count++] = packet;
        void *dest = rte_pktmbuf_append(packet, (uint16_t)header->caplen);
        if (dest == NULL) {
            goto done;
        }
        memcpy(dest, payload, header->caplen);
        pkt_meta_init(pkt_meta_from_mbuf(packet));
    }
    if (status != PCAP_ERROR_BREAK || count == 0U) {
        goto done;
    }
    struct dp_output_queue *queues[] = {&queue};
    const struct dp_output_config config = {
        .file_mask = DP_OUTPUT_ALL_TYPES,
        .file_path = output_file,
    };
    out = dp_output_start(&config, queues, 1U);
    if (out == NULL) {
        goto done;
    }
    struct fixture_worker worker = {.queue = &queue};
    const struct dp_stage stages[] = {{.name = "prepare", .process = prepare},
                                      {.name = "emit", .process = emit}};
    const uint16_t expected = count;
    if (pipeline3) {
        _Atomic bool stop = false;
        const struct dp_pipeline_params params = {
            .mode = DP_SCHED_PIPELINE3,
            .tier_cores = {1U, 1U, 1U},
            .stages = {NULL, &stages[0], &stages[1]},
            .stage_count = {0U, 1U, 1U},
            .burst = DP_MAX_BURST,
            .ring_size = 64U,
            .high_watermark_pct = 80U,
            .full_policy = DP_PIPE_FULL_DROP,
            .socket_id = SOCKET_ID_ANY,
            .stop = &stop,
        };
        if (dp_pipeline_init(&pipeline, &params, error, sizeof(error)) != 0) {
            goto done;
        }
        struct dp_pipe_core *last = dp_pipeline_core(&pipeline, 2U, 0U);
        last->ctx.user_data = &worker;
        dp_pipe_ingest(dp_pipeline_core(&pipeline, 0U, 0U), packets, count, 0U, 0U);
        count = 0U;
        (void)dp_pipe_core_poll_once(dp_pipeline_core(&pipeline, 1U, 0U));
        (void)dp_pipe_core_poll_once(last);
        dp_pipeline_free(&pipeline);
    } else {
        struct dp_stage_ctx ctx = {.user_data = &worker};
        struct dp_stage_run_result run;
        if (dp_stage_run_rtc(&ctx, stages, 2U, packets, count, &run) != DP_STAGE_OK) {
            goto done;
        }
    }
    struct dp_output_stats stats;
    dp_output_stop(out, &stats);
    out = NULL;
    result = worker.failed || stats.processed != expected || stats.invalid != 0U ||
             stats.file_errors != 0U;
done:
    dp_output_stop(out, NULL);
    for (uint16_t i = 0; i < count; i++) {
        rte_pktmbuf_free(packets[i]);
    }
    rte_mempool_free(pool);
    pcap_close(pcap);
    return result;
}

int main(int argc, char **argv)
{
    int cpu = sched_getcpu();
    if (argc != 4 || cpu < 0) {
        return 1;
    }
    char core[32];
    snprintf(core, sizeof(core), "0@%d", cpu);
    char *eal[] = {"test-output-pcap", "--lcores",      core,
                   "--no-huge",        "--no-pci",      "--no-shconf",
                   "--no-telemetry",   "--log-level=3", NULL};
    if (rte_eal_init((int)(sizeof(eal) / sizeof(eal[0]) - 1U), eal) < 0) {
        return 1;
    }
    int result = replay(argv[1], argv[3], strcmp(argv[2], "pipeline3") == 0);
    (void)rte_eal_cleanup();
    return result;
}
