#define _GNU_SOURCE

#include <pcap/pcap.h>

#include "../flow/test_support.h"
#include "decode.h"
#include "dp_pipeline.h"
#include "file_sink.h"
#include "xdr.h"

struct replay_sink {
    struct dp_output_queue *queue;
    uint16_t lcore;
};

static bool emit(void *arg, const struct flow_session_record *record)
{
    const struct replay_sink *sink = arg;
    const struct flow_clock clock = {.ns0 = UINT64_C(1700000000000000000), .hz = 1U};
    uint8_t event[1024];
    size_t size = flow_record_encode(record, &clock, sink->lcore, event, sizeof(event));
    return size > 0U && dp_output_submit(sink->queue, event, (uint32_t)size);
}

struct pcap_writer {
    struct dp_xdr_file_sink *file_sink;
};

static bool print_json(void *arg, enum dp_xdr_kind kind, const char *json, size_t size)
{
    struct pcap_writer *writer = arg;
    bool ok = kind == DP_XDR_SESSION && fwrite(json, 1U, size, stdout) == size &&
              fputc('\n', stdout) != EOF;
    if (ok && writer != NULL && writer->file_sink != NULL) {
        ok = dp_xdr_file_sink_write(writer->file_sink, kind, json, size);
    }
    return ok;
}

struct replay_state {
    struct dp_decode_worker decoder;
    struct flow_worker *worker;
};

static uint16_t decode_rtc(struct dp_stage_ctx *ctx, struct rte_mbuf **packets, uint16_t count,
                           uint8_t *next)
{
    struct replay_state *state = ctx->user_data;
    struct dp_stage_ctx local = *ctx;
    local.user_data = &state->decoder;
    return dp_decode_stage.process(&local, packets, count, next);
}

static uint16_t flow_rtc(struct dp_stage_ctx *ctx, struct rte_mbuf **packets, uint16_t count,
                         uint8_t *next)
{
    struct replay_state *state = ctx->user_data;
    struct dp_stage_ctx local = *ctx;
    local.user_data = state->worker;
    return flow_table_stage.process(&local, packets, count, next);
}

static bool run_packet(struct replay_state *state, struct dp_pipeline *pipeline,
                       struct rte_mbuf *packet, uint64_t ts)
{
    if (pipeline != NULL) {
        dp_pipe_ingest(dp_pipeline_core(pipeline, 0U, 0U), &packet, 1U, 0U, ts);
        uint32_t flow = dp_pipe_core_poll_once(dp_pipeline_core(pipeline, 1U, 0U));
        uint32_t done = dp_pipe_core_poll_once(dp_pipeline_core(pipeline, 2U, 0U));
        return flow == 1U && done == 1U;
    }
    const struct dp_stage stages[] = {{.name = "decode", .process = decode_rtc},
                                      {.name = "flow", .process = flow_rtc}};
    struct dp_stage_ctx ctx = {.user_data = state};
    struct dp_stage_run_result result;
    pkt_meta_from_mbuf(packet)->timestamp_tsc = ts;
    bool ok =
        dp_stage_run_rtc(&ctx, stages, RTE_DIM(stages), &packet, 1U, &result) == DP_STAGE_OK &&
        result.completed == 1U;
    rte_pktmbuf_free(packet);
    return ok;
}

static bool replay(struct replay_state *state, const char *filename, bool pipeline3)
{
    char error[PCAP_ERRBUF_SIZE];
    pcap_t *pcap = pcap_open_offline(filename, error);
    if (pcap == NULL) {
        fprintf(stderr, "%s\n", error);
        return false;
    }
    struct rte_mempool *pool = rte_pktmbuf_pool_create("xdr_replay", 63U, 0U, PKT_META_PRIV_SIZE,
                                                       RTE_MBUF_DEFAULT_BUF_SIZE, SOCKET_ID_ANY);
    static struct dp_pipeline pipeline;
    _Atomic bool stop = false;
    const struct dp_pipeline_params params = {
        .mode = DP_SCHED_PIPELINE3,
        .tier_cores = {1U, 1U, 1U},
        .stages = {&dp_decode_stage, &flow_table_stage, NULL},
        .stage_count = {1U, 1U, 0U},
        .burst = DP_MAX_BURST,
        .ring_size = 64U,
        .high_watermark_pct = 80U,
        .full_policy = DP_PIPE_FULL_DROP,
        .socket_id = SOCKET_ID_ANY,
        .stop = &stop,
    };
    bool ready = pool != NULL && pcap_datalink(pcap) == DLT_EN10MB &&
                 dp_decode_worker_init(&state->decoder, NULL, 0U, 0U, 0U, false);
    ready =
        ready && (!pipeline3 || dp_pipeline_init(&pipeline, &params, error, sizeof(error)) == 0);
    if (ready && pipeline3) {
        dp_pipeline_core(&pipeline, 0U, 0U)->ctx.user_data = &state->decoder;
        dp_pipeline_core(&pipeline, 1U, 0U)->ctx.user_data = state->worker;
    }
    bool ok = false;
    for (unsigned i = 0U; ready && i < 64U; i++) {
        struct pcap_pkthdr *header;
        const uint8_t *bytes;
        int status = pcap_next_ex(pcap, &header, &bytes);
        if (status == PCAP_ERROR_BREAK) {
            ok = i > 0U;
            break;
        }
        if (status != 1 || header->caplen != header->len ||
            header->caplen > RTE_MBUF_DEFAULT_DATAROOM) {
            break;
        }
        struct rte_mbuf *packet = rte_pktmbuf_alloc(pool);
        if (packet == NULL) {
            break;
        }
        void *payload = rte_pktmbuf_append(packet, (uint16_t)header->caplen);
        if (payload == NULL) {
            rte_pktmbuf_free(packet);
            break;
        }
        memcpy(payload, bytes, header->caplen);
        pkt_meta_init(pkt_meta_from_mbuf(packet));
        if (!run_packet(state, pipeline3 ? &pipeline : NULL, packet, (uint64_t)header->ts.tv_sec)) {
            break;
        }
    }
    if (ready && pipeline3) {
        struct dp_pipeline_totals totals;
        dp_pipeline_totals(&pipeline, &totals);
        ok = ok && totals.stage_errors == 0U && totals.drops == 0U;
        dp_pipeline_free(&pipeline);
    }
    rte_mempool_free(pool);
    pcap_close(pcap);
    return ok;
}

static bool finish_fixture(const char *filename, struct replay_sink *sink, uint64_t *ended,
                           bool pipeline3)
{
    struct flow_worker_params params = flow_test_params(16U);
    params.interim_interval = FLOW_INTERIM_DISABLED;
    params.lcore_index = (uint8_t)sink->lcore;
    params.sink = (struct flow_record_sink){.arg = sink, .emit = emit};
    struct flow_worker *worker = flow_worker_create("xdr-replay", &params);
    if (worker == NULL) {
        return false;
    }
    struct replay_state state = {.worker = worker};
    bool ok = replay(&state, filename, pipeline3);
    flow_worker_flush(worker);
    const struct flow_worker_stats *stats = flow_worker_stats(worker);
    *ended +=
        stats->expired + stats->evicted + stats->flushed + stats->closed_fin + stats->closed_rst;
    ok = ok && stats->created == 1U && stats->final_dropped == 0U;
    return flow_worker_destroy(worker) && ok;
}

int main(int argc, char **argv)
{
    if ((argc != 3 && argc != 4 && argc != 6) || flow_test_eal("64") < 0) {
        return 1;
    }
    struct dp_event_slot ready[16], recycle[16];
    uint8_t arena[16U * 1024U];
    struct dp_output_queue queue;
    bool ok = dp_output_queue_init(&queue, ready, recycle, arena, sizeof(arena), 16U, 1024U);
    const struct dp_xdr_identity id = {"pcap", "00112233445566778899aabbccddeeff"};
    const struct dp_xdr_policy policy = {
        .kinds = DP_XDR_ALL_KINDS,
        .sample_per_million = DP_XDR_SAMPLE_SCALE,
    };
    struct pcap_writer writer = {0};
    if (argc >= 4) {
        struct dp_xdr_file_sink_config fcfg = {
            .dir = argv[3],
            .device_id = "pcap",
            .format = DP_XDR_FORMAT_JSONL,
            .compression = DP_XDR_COMP_NONE,
        };
        writer.file_sink = dp_xdr_file_sink_create(&fcfg);
        ok = ok && writer.file_sink != NULL;
    }
    struct dp_xdr *xdr = dp_xdr_create(&id, &policy, NULL, 0U, print_json, &writer);
    if (!ok || xdr == NULL) {
        dp_xdr_destroy(xdr);
        dp_xdr_file_sink_destroy(writer.file_sink);
        rte_eal_cleanup();
        return 1;
    }
    struct dp_output_config config = {.prepare = dp_xdr_prepare(xdr)};
    if (argc == 6) {
        config.clickhouse.mask = DP_OUTPUT_TYPE_MASK(DP_EVENT_SESSION);
        config.clickhouse.host = "127.0.0.1";
        config.clickhouse.port = argv[4];
        config.spool.directory = argv[5];
    }
    struct dp_output_queue *queues[] = {&queue};
    struct dp_output *output = dp_output_start(&config, queues, RTE_DIM(queues));
    uint64_t ended = 0U;
    struct replay_sink sink = {.queue = &queue};
    for (uint16_t i = 0; output != NULL && ok && i < 2U; i++) {
        sink.lcore = i;
        ok = finish_fixture(argv[1], &sink, &ended, strcmp(argv[2], "pipeline3") == 0);
    }
    struct dp_output_stats stats = {0};
    if (output != NULL) {
        dp_output_stop(output, &stats);
    }
    if (writer.file_sink != NULL) {
        ok = ok && dp_xdr_file_sink_flush(writer.file_sink);
    }
    ok = ok && ended == 2U && dp_xdr_final_count(xdr) == ended && stats.invalid == 0U &&
         stats.prepare_errors == 0U &&
         (argc != 6 || (stats.clickhouse_delivered == ended && stats.clickhouse_errors == 0U));
    dp_xdr_destroy(xdr);
    dp_xdr_file_sink_destroy(writer.file_sink);
    return rte_eal_cleanup() != 0 || !ok;
}
