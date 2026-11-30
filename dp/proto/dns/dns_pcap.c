#define _GNU_SOURCE

#include "dns.h"
#include "test_support.h"

#include <pcap/pcap.h>
#include <string.h>

#include "decode.h"
#include "dp_pipeline.h"
#include "output.h"
#include "tcp_reasm.h"

struct replay {
    struct dns_worker *dns;
    struct tcp_reasm_worker *tcp;
    struct dp_flow flow[2];
    uint64_t tsc;
    bool failed;
    uint8_t event[DP_EVENT_MAX_BYTES], scratch[DP_EVENT_MAX_BYTES];
};

static bool emit(void *arg, const struct dns_record *record)
{
    struct replay *r = arg;
    size_t size = dns_record_event(record, record->tsc, 0U, r->event, sizeof(r->event), r->scratch,
                                   sizeof(r->scratch));
    struct dp_output_json json;
    if (!dp_output_serialize(r->event, size, &json)) {
        r->failed = true;
        return false;
    }
    bool ok = puts(json.data) >= 0;
    dp_output_json_clear(&json);
    r->failed |= !ok;
    return ok;
}

static void stream(void *arg, struct dp_flow *flow, uint8_t dir, const uint8_t *data,
                   uint32_t length, enum tcp_reasm_delivery mode)
{
    struct replay *r = arg;
    if (mode == TCP_REASM_STREAM) {
        (void)dns_tcp_stream(r->dns, flow, data, length, dir, r->tsc);
    } else {
        dns_tcp_gap(r->dns, flow, r->tsc);
    }
}

static void gap(void *arg, struct dp_flow *flow, uint8_t dir, uint32_t seq, uint32_t length)
{
    (void)dir;
    (void)seq;
    (void)length;
    struct replay *r = arg;
    dns_tcp_gap(r->dns, flow, r->tsc);
}

static uint16_t decode(struct dp_stage_ctx *ctx, struct rte_mbuf **packets, uint16_t count,
                       uint8_t *next)
{
    (void)ctx;
    for (uint16_t i = 0U; i < count; i++) {
        struct pkt_meta *meta = pkt_meta_from_mbuf(packets[i]);
        next[i] = dp_decode_packet(packets[i], meta, NULL) == DP_DECODE_OK ? DP_NEXT_CONTINUE
                                                                           : DP_NEXT_DROP;
    }
    return count;
}

static uint16_t parse(struct dp_stage_ctx *ctx, struct rte_mbuf **packets, uint16_t count,
                      uint8_t *next)
{
    struct replay *r = ctx->user_data;
    struct dp_stage_ctx udp = {.user_data = r->dns};
    for (uint16_t i = 0U; i < count; i++) {
        struct pkt_meta *meta = pkt_meta_from_mbuf(packets[i]);
        next[i] = DP_NEXT_CONTINUE;
        r->tsc = meta->timestamp_tsc;
        meta->direction = meta->key.src_port == rte_cpu_to_be_16(53U) ? 1U : 0U;
        if (meta->key.l4_proto == DNS_UDP) {
            meta->flow = &r->flow[0];
            (void)dp_dns_stage.process(&udp, &packets[i], 1U, &next[i]);
        } else if (meta->key.l4_proto == DNS_TCP) {
            uint8_t copy[14];
            const uint8_t *tcp =
                rte_pktmbuf_read(packets[i], meta->offsets.outer_l4, sizeof(copy), copy);
            if (tcp == NULL) {
                r->failed = true;
                continue;
            }
            uint32_t seq =
                (uint32_t)tcp[4] << 24U | (uint32_t)tcp[5] << 16U | (uint32_t)tcp[6] << 8U | tcp[7];
            r->failed |= tcp_reasm_push_ts(r->tcp, &r->flow[1], meta->direction, packets[i], seq,
                                           (tcp[13] & 2U) != 0U, meta->payload_offset,
                                           meta->payload_length, r->tsc) == TCP_REASM_INVALID;
        }
    }
    return count;
}

static bool run(pcap_t *capture, struct rte_mempool *pool, struct replay *r, bool use_pipeline)
{
    const struct dp_stage stages[] = {
        {.name = "dns-test-decode", .process = decode},
        {.name = "dns-test-parse", .process = parse},
    };
    struct dp_stage_ctx ctx = {.user_data = r};
    struct dp_pipeline pipeline;
    struct dp_pipe_core *rx = NULL, *middle = NULL, *last = NULL;
    _Atomic bool stop = false;
    if (use_pipeline) {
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
        middle = dp_pipeline_core(&pipeline, 1U, 0U);
        last = dp_pipeline_core(&pipeline, 2U, 0U);
        last->ctx.user_data = r;
    }
    bool ok = false;
    for (unsigned i = 0U; i < 1024U; i++) {
        struct pcap_pkthdr *header;
        const u_char *data;
        int status = pcap_next_ex(capture, &header, &data);
        if (status == PCAP_ERROR_BREAK) {
            ok = true;
            break;
        }
        if (status != 1 || header->caplen > UINT16_MAX) {
            break;
        }
        struct rte_mbuf *packet = rte_pktmbuf_alloc(pool);
        void *payload = packet == NULL ? NULL : rte_pktmbuf_append(packet, header->caplen);
        if (payload == NULL) {
            rte_pktmbuf_free(packet);
            break;
        }
        memcpy(payload, data, header->caplen);
        const uint64_t tsc = UINT64_C(1700000000000000000) + i * UINT64_C(1000000);
        if (use_pipeline) {
            dp_pipe_ingest(rx, &packet, 1U, 0U, tsc);
            if (dp_pipe_core_poll_once(middle) != 1U || dp_pipe_core_poll_once(last) != 1U) {
                break;
            }
        } else {
            struct pkt_meta *meta = pkt_meta_from_mbuf(packet);
            struct dp_stage_run_result result;
            pkt_meta_init(meta);
            meta->timestamp_tsc = tsc;
            enum dp_stage_status status_rtc =
                dp_stage_run_rtc(&ctx, stages, RTE_DIM(stages), &packet, 1U, &result);
            rte_pktmbuf_free(packet);
            if (status_rtc != DP_STAGE_OK || result.completed != 1U) {
                break;
            }
        }
    }
    if (use_pipeline) {
        dp_pipeline_free(&pipeline);
    }
    dns_flow_close(r->dns, &r->flow[0], r->tsc);
    dns_flow_close(r->dns, &r->flow[1], r->tsc);
    return ok && !r->failed;
}

int main(int argc, char **argv)
{
    if (argc != 3 || (strcmp(argv[2], "rtc") != 0 && strcmp(argv[2], "pipeline") != 0) ||
        dns_test_eal() < 0) {
        return 1;
    }
    static struct replay r;
    dp_flow_init(&r.flow[0], 0U, 1U);
    dp_flow_init(&r.flow[1], 0U, 2U);
    struct dns_config cfg;
    dns_config_default(&cfg, UINT64_C(1000000000));
    cfg.udp_sessions = cfg.tcp_sessions = 1U;
    cfg.emit = emit;
    cfg.arg = &r;
    r.dns = dns_worker_create(&cfg);
    struct tcp_reasm_config reasm;
    tcp_reasm_config_default(&reasm, cfg.tsc_hz);
    reasm.state_capacity = 2U;
    reasm.segment_capacity = 16U;
    const struct tcp_reasm_output output = {.deliver = stream, .gap = gap, .opaque = &r};
    r.tcp = tcp_reasm_worker_create(&reasm, &output);
    struct rte_mempool *pool = rte_pktmbuf_pool_create("dns_fixture", 127U, 0U, PKT_META_PRIV_SIZE,
                                                       RTE_MBUF_DEFAULT_BUF_SIZE, SOCKET_ID_ANY);
    char error[PCAP_ERRBUF_SIZE];
    pcap_t *capture = pcap_open_offline(argv[1], error);
    bool ok = r.dns != NULL && r.tcp != NULL && pool != NULL && capture != NULL &&
              pcap_datalink(capture) == DLT_EN10MB &&
              run(capture, pool, &r, strcmp(argv[2], "pipeline") == 0);
    if (capture != NULL) {
        pcap_close(capture);
    }
    if (r.tcp != NULL) {
        (void)tcp_reasm_release(r.tcp, &r.flow[1]);
        (void)tcp_reasm_worker_destroy(r.tcp);
    }
    dns_worker_destroy(r.dns, r.tsc);
    rte_mempool_free(pool);
    (void)rte_eal_cleanup();
    return ok ? 0 : 1;
}
