/* author : devin_ai */
#define _GNU_SOURCE
#include <pcap/pcap.h>
#include <sched.h>
#include <stdio.h>
#include <string.h>

#include "decode.h"
#include "dp_pipeline.h"
#include "event.h"
#include "http2.h"
#include "output.h"

struct replay {
    struct http2_session session;
    struct http2_stage_ctx adapter;
    uint32_t seq[2];
    uint8_t seen, fin;
    bool failed;
};

static void emit(void *arg, const struct http2_txn *t)
{
    struct replay *r = arg;
    uint8_t event[DP_EVENT_MAX_BYTES];
    uint32_t n;
    struct dp_output_json json;
    if (!http2_encode(t, t->http.req_tsc, event, sizeof(event), &n) ||
        !dp_output_serialize(event, n, &json)) {
        r->failed = true;
        return;
    }
    r->failed |= puts(json.data) < 0;
    dp_output_json_clear(&json);
}

static uint16_t decode(struct dp_stage_ctx *ctx, struct rte_mbuf **m, uint16_t n, uint8_t *next)
{
    (void)ctx;
    for (uint16_t i = 0U; i < n; ++i) {
        struct pkt_meta *meta = pkt_meta_from_mbuf(m[i]);
        next[i] = DP_NEXT_CONTINUE;
        if (dp_decode_packet(m[i], meta, NULL) != DP_DECODE_OK || meta->key.l4_proto != 6U ||
            meta->payload_offset < 20U || meta->payload_offset > m[i]->data_len ||
            meta->offsets.outer_l4 + 20U > meta->payload_offset) {
            next[i] = DP_NEXT_DROP;
            continue;
        }
        meta->direction =
            rte_be_to_cpu_16(meta->key.src_port) == 41000U ? PKT_DIR_C2S : PKT_DIR_S2C;
        meta->app_proto_id = HTTP2_APP_PROTO_ID;
    }
    return n;
}

static struct http2_session *ordered(void *arg, const struct pkt_meta *meta)
{
    (void)meta;
    return &((struct replay *)arg)->session;
}

static uint16_t process(struct dp_stage_ctx *ctx, struct rte_mbuf **m, uint16_t n, uint8_t *next)
{
    struct replay *r = ctx->user_data;
    for (uint16_t i = 0U; i < n; ++i) {
        struct pkt_meta *meta = pkt_meta_from_mbuf(m[i]);
        const uint8_t *tcp = rte_pktmbuf_mtod_offset(m[i], const uint8_t *, meta->offsets.outer_l4);
        const uint8_t d = meta->direction;
        const uint32_t seq =
            (uint32_t)tcp[4] << 24U | (uint32_t)tcp[5] << 16U | (uint32_t)tcp[6] << 8U | tcp[7];
        const unsigned bit = 1U << d;
        if ((r->seen & bit) != 0U && seq != r->seq[d]) {
            http2_gap(&r->session, seq - r->seq[d]);
        }
        r->seen |= (uint8_t)bit;
        r->seq[d] = seq + meta->payload_length + ((tcp[13] & 3U) != 0U);
        if ((tcp[13] & 1U) != 0U) {
            r->fin |= (uint8_t)bit;
        }
        struct dp_stage_ctx adapter_ctx = {.user_data = &r->adapter};
        if (http2_stage.process(&adapter_ctx, m + i, 1U, next + i) != 1U) {
            return i;
        }
        if (r->fin == 3U) {
            http2_end(&r->session, HTTP_TXN_INCOMPLETE);
        }
    }
    return n;
}

static bool run(pcap_t *capture, struct rte_mempool *pool, struct replay *r, bool piped)
{
    const struct dp_stage stages[] = {{.name = "http2-decode", .process = decode},
                                      {.name = "http2-ordered", .process = process}};
    struct dp_pipeline pipeline;
    struct dp_pipe_core *rx = NULL, *mid = NULL, *last = NULL;
    _Atomic bool stop = false;
    if (piped) {
        const struct dp_pipeline_params params = {
            .mode = DP_SCHED_PIPELINE3,
            .tier_cores = {1U, 1U, 1U},
            .stages = {NULL, stages, stages + 1U},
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
        last->ctx.user_data = r;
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
            if (dp_pipe_core_poll_once(mid) != 1U || dp_pipe_core_poll_once(last) != 1U) {
                break;
            }
        } else {
            struct pkt_meta *meta = pkt_meta_from_mbuf(m);
            struct dp_stage_run_result result;
            struct dp_stage_ctx ctx = {.user_data = r};
            pkt_meta_init(meta);
            meta->timestamp_tsc = now;
            const enum dp_stage_status rc = dp_stage_run_rtc(&ctx, stages, 2U, &m, 1U, &result);
            rte_pktmbuf_free(m);
            if (rc != DP_STAGE_OK || result.completed != 1U) {
                break;
            }
        }
    }
    if (piped) {
        dp_pipeline_free(&pipeline);
    }
    http2_end(&r->session, HTTP_TXN_INCOMPLETE);
    return ok;
}

int main(int argc, char **argv)
{
    if (argc != 3 || (strcmp(argv[2], "rtc") != 0 && strcmp(argv[2], "pipeline") != 0)) {
        return 1;
    }
    char core[32];
    (void)snprintf(core, sizeof(core), "0@%d", sched_getcpu());
    char *eal[] = {"http2-test",     "--lcores",      core, "--no-huge", "--no-pci", "--no-shconf",
                   "--no-telemetry", "--log-level=3", NULL};
    if (rte_eal_init((int)RTE_DIM(eal) - 1, eal) < 0) {
        return 1;
    }
    struct replay r = {0};
    r.adapter = (struct http2_stage_ctx){.lookup = ordered, .arg = &r};
    const struct http2_config cfg = {
        .emit = emit, .arg = &r, .header_max = 4096U, .request_body_max = 32U};
    http2_init(&r.session, &cfg, 1U);
    struct rte_mempool *pool = rte_pktmbuf_pool_create(
        "http2_fixture", 255U, 0U, PKT_META_PRIV_SIZE, RTE_MBUF_DEFAULT_BUF_SIZE, SOCKET_ID_ANY);
    char error[PCAP_ERRBUF_SIZE];
    pcap_t *capture = pcap_open_offline(argv[1], error);
    const bool ok = capture != NULL && pool != NULL && pcap_datalink(capture) == DLT_EN10MB &&
                    run(capture, pool, &r, strcmp(argv[2], "pipeline") == 0) && !r.failed;
    if (capture != NULL) {
        pcap_close(capture);
    }
    rte_mempool_free(pool);
    (void)rte_eal_cleanup();
    return ok ? 0 : 1;
}
