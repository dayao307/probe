/* author : devin_ai */
#define _GNU_SOURCE
#include "basic_test.h"

#include <string.h>
#include <pcap/pcap.h>

#include "basic.h"
#include "decode.h"
#include "dp_pipeline.h"
#include "output.h"

struct replay {
    struct basic_worker *worker;
    bool failed;
};

static void emit(void *arg, const struct basic_record *r)
{
    struct replay *replay = arg;
    struct dp_output_json json;
    uint8_t event[4096];
    const size_t n = basic_record_event(r, r->tsc, 0U, event, sizeof(event));
    if (n == 0U || !dp_output_serialize(event, n, &json)) {
        replay->failed = true;
        return;
    }
    replay->failed |= puts(json.data) < 0;
    dp_output_json_clear(&json);
}

static uint16_t decode(struct dp_stage_ctx *ctx, struct rte_mbuf **packets, uint16_t count,
                       uint8_t *next)
{
    (void)ctx;
    for (uint16_t i = 0U; i < count; ++i) {
        struct pkt_meta *meta = pkt_meta_from_mbuf(packets[i]);
        next[i] = dp_decode_packet(packets[i], meta, NULL) == DP_DECODE_OK ? DP_NEXT_CONTINUE
                                                                           : DP_NEXT_DROP;
    }
    return count;
}

static bool run(pcap_t *capture, struct rte_mempool *pool, struct basic_worker *worker, bool piped)
{
    const struct dp_stage stages[] = {{.name = "basic-decode", .process = decode}, basic_stage};
    struct dp_stage_ctx ctx = {.user_data = worker};
    struct dp_pipeline pipeline;
    struct dp_pipe_core *rx = NULL, *mid = NULL, *last = NULL;
    _Atomic bool stop = false;
    if (piped) {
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
        char error[128];
        if (dp_pipeline_init(&pipeline, &params, error, sizeof(error)) != 0) {
            fprintf(stderr, "Pipeline init: %s\n", error);
            return false;
        }
        rx = dp_pipeline_core(&pipeline, 0U, 0U);
        mid = dp_pipeline_core(&pipeline, 1U, 0U);
        last = dp_pipeline_core(&pipeline, 2U, 0U);
        last->ctx.user_data = worker;
    }
    bool ok = false;
    for (unsigned i = 0U; i < 4096U; ++i) {
        struct pcap_pkthdr *hdr;
        const u_char *bytes;
        const int status = pcap_next_ex(capture, &hdr, &bytes);
        if (status == PCAP_ERROR_BREAK) {
            ok = true;
            break;
        }
        if (status != 1 || hdr->caplen > UINT16_MAX) {
            break;
        }
        struct rte_mbuf *m = rte_pktmbuf_alloc(pool);
        void *dst = m == NULL ? NULL : rte_pktmbuf_append(m, (uint16_t)hdr->caplen);
        if (dst == NULL) {
            rte_pktmbuf_free(m);
            break;
        }
        memcpy(dst, bytes, hdr->caplen);
        const uint64_t now = UINT64_C(1700000000000000000) + i * UINT64_C(1000000);
        if (piped) {
            dp_pipe_ingest(rx, &m, 1U, 0U, now);
            if (dp_pipe_core_poll_once(mid) != 1U) {
                break;
            }
            (void)dp_pipe_core_poll_once(last);
        } else {
            struct pkt_meta *meta = pkt_meta_from_mbuf(m);
            struct dp_stage_run_result result;
            pkt_meta_init(meta);
            meta->timestamp_tsc = now;
            const enum dp_stage_status rc =
                dp_stage_run_rtc(&ctx, stages, RTE_DIM(stages), &m, 1U, &result);
            rte_pktmbuf_free(m);
            if (rc != DP_STAGE_OK) {
                break;
            }
        }
    }
    if (piped) {
        dp_pipeline_free(&pipeline);
    }
    return ok;
}

int main(int argc, char **argv)
{
    if (argc != 3 || (strcmp(argv[2], "rtc") != 0 && strcmp(argv[2], "pipeline") != 0) ||
        basic_test_eal() < 0) {
        return 1;
    }
    struct replay replay = {0};
    struct basic_config cfg;
    (void)basic_config_default(&cfg, UINT64_C(1000000000));
    cfg.emit = emit;
    cfg.arg = &replay;
    replay.worker = basic_worker_create(&cfg);
    struct rte_mempool *pool = rte_pktmbuf_pool_create(
        "basic_fixture", 255U, 0U, PKT_META_PRIV_SIZE, RTE_MBUF_DEFAULT_BUF_SIZE, SOCKET_ID_ANY);
    char error[PCAP_ERRBUF_SIZE];
    pcap_t *capture = pcap_open_offline(argv[1], error);
    const bool ok = replay.worker != NULL && pool != NULL && capture != NULL &&
                    pcap_datalink(capture) == DLT_EN10MB &&
                    run(capture, pool, replay.worker, strcmp(argv[2], "pipeline") == 0) &&
                    !replay.failed;
    if (capture != NULL) {
        pcap_close(capture);
    }
    rte_mempool_free(pool);
    basic_worker_destroy(replay.worker);
    (void)rte_eal_cleanup();
    return ok ? 0 : 1;
}
