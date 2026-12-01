/* 邮件 PCAP 回放：同一 PCAP 分别走 RTC 与三级 pipeline，输出 JSONL 话单。author : devin_ai */
#define _GNU_SOURCE

#include "mail.h"
#include "mail_test.h"

#include <pcap/pcap.h>
#include <string.h>

#include "decode.h"
#include "dp_pipeline.h"
#include "output.h"
#include "tcp_reasm.h"

#define FLOWS 4U

struct replay {
    struct mail_worker *mail;
    struct tcp_reasm_worker *tcp;
    struct dp_flow flow[FLOWS];
    uint16_t port[FLOWS], app[FLOWS];
    unsigned flows;
    uint64_t tsc;
    uint64_t next_file_id;
    uint64_t active_file_id;
    uint64_t active_file_off;
    bool failed;
    uint8_t event[DP_EVENT_MAX_BYTES], scratch[DP_EVENT_MAX_BYTES];
};

static bool print(struct replay *r, size_t size)
{
    struct dp_output_json json;
    if (size == 0U || !dp_output_serialize(r->event, size, &json)) {
        r->failed = true;
        return false;
    }
    bool ok = puts(json.data) >= 0;
    dp_output_json_clear(&json);
    r->failed |= !ok;
    return ok;
}

static bool emit(void *arg, const struct mail_record *record)
{
    struct replay *r = arg;
    return print(r, mail_record_event(record, record->tsc, 0U, r->event, sizeof(r->event),
                                      r->scratch, sizeof(r->scratch)));
}

static bool emit_auth(void *arg, const struct mail_auth_record *record)
{
    struct replay *r = arg;
    return print(r, mail_auth_event(record, record->tsc, 0U, r->event, sizeof(r->event), r->scratch,
                                    sizeof(r->scratch)));
}

static uint64_t on_file(void *arg, const struct mail_file_event *ev)
{
    struct replay *r = arg;
    if (ev->type == MAIL_FILE_BEGIN) {
        r->active_file_id = ++r->next_file_id;
        r->active_file_off = 0U;
        return r->active_file_id;
    }
    if (ev->file_id != r->active_file_id) {
        r->failed = true;
        return 0U;
    }
    if (ev->type == MAIL_FILE_DATA) {
        if (ev->offset != r->active_file_off) {
            r->failed = true;
        }
        r->active_file_off += ev->length;
    } else if (ev->type == MAIL_FILE_END) {
        if (ev->size != r->active_file_off) {
            r->failed = true;
        }
        r->active_file_id = 0U;
        r->active_file_off = 0U;
    }
    return 0U;
}

static unsigned flow_index(const struct replay *r, const struct dp_flow *flow)
{
    return (unsigned)(flow - r->flow);
}

static void stream(void *arg, struct dp_flow *flow, uint8_t dir, const uint8_t *data,
                   uint32_t length, enum tcp_reasm_delivery mode)
{
    struct replay *r = arg;
    const unsigned i = flow_index(r, flow);
    if (mode == TCP_REASM_STREAM) {
        (void)mail_tcp_stream(r->mail, flow, r->app[i], data, length, dir, r->tsc);
    } else {
        mail_tcp_gap(r->mail, flow, dir, length, r->tsc);
    }
}

static void gap(void *arg, struct dp_flow *flow, uint8_t dir, uint32_t seq, uint32_t length)
{
    (void)seq;
    struct replay *r = arg;
    mail_tcp_gap(r->mail, flow, dir, length, r->tsc);
}

static uint16_t app_of(uint16_t port)
{
    switch (port) {
    case 25U:
    case 465U:
    case 587U:
        return MAIL_SMTP_APP_ID;
    case 110U:
        return MAIL_POP3_APP_ID;
    case 143U:
        return MAIL_IMAP_APP_ID;
    default:
        return 0U;
    }
}

static struct dp_flow *lookup(struct replay *r, uint16_t client, uint16_t app)
{
    for (unsigned i = 0U; i < r->flows; i++) {
        if (r->port[i] == client) {
            return &r->flow[i];
        }
    }
    if (r->flows == FLOWS) {
        return NULL;
    }
    r->port[r->flows] = client;
    r->app[r->flows] = app;
    return &r->flow[r->flows++];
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
    for (uint16_t i = 0U; i < count; i++) {
        struct pkt_meta *meta = pkt_meta_from_mbuf(packets[i]);
        next[i] = DP_NEXT_CONTINUE;
        r->tsc = meta->timestamp_tsc;
        const uint16_t src = rte_be_to_cpu_16(meta->key.src_port);
        const uint16_t dst = rte_be_to_cpu_16(meta->key.dst_port);
        const uint16_t app = app_of(dst) != 0U ? app_of(dst) : app_of(src);
        if (meta->key.l4_proto != 6U || app == 0U) {
            continue;
        }
        meta->direction = app_of(dst) != 0U ? 0U : 1U;
        struct dp_flow *flow = lookup(r, meta->direction == 0U ? src : dst, app);
        uint8_t copy[14];
        const uint8_t *tcp =
            rte_pktmbuf_read(packets[i], meta->offsets.outer_l4, sizeof(copy), copy);
        if (tcp == NULL || flow == NULL) {
            r->failed = true;
            continue;
        }
        const uint32_t seq =
            (uint32_t)tcp[4] << 24U | (uint32_t)tcp[5] << 16U | (uint32_t)tcp[6] << 8U | tcp[7];
        r->failed |= tcp_reasm_push_ts(r->tcp, flow, meta->direction, packets[i], seq,
                                       (tcp[13] & 2U) != 0U, meta->payload_offset,
                                       meta->payload_length, r->tsc) == TCP_REASM_INVALID;
    }
    return count;
}

static bool run(pcap_t *capture, struct rte_mempool *pool, struct replay *r, bool use_pipeline)
{
    const struct dp_stage stages[] = {
        {.name = "mail-test-decode", .process = decode},
        {.name = "mail-test-parse", .process = parse},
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
    for (unsigned i = 0U; i < 4096U; i++) {
        struct pcap_pkthdr *header;
        const u_char *data;
        const int status = pcap_next_ex(capture, &header, &data);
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
            const enum dp_stage_status rtc =
                dp_stage_run_rtc(&ctx, stages, RTE_DIM(stages), &packet, 1U, &result);
            rte_pktmbuf_free(packet);
            if (rtc != DP_STAGE_OK || result.completed != 1U) {
                break;
            }
        }
    }
    if (use_pipeline) {
        dp_pipeline_free(&pipeline);
    }
    for (unsigned i = 0U; i < r->flows; i++) {
        (void)tcp_reasm_release(r->tcp, &r->flow[i]);
        mail_flow_close(r->mail, &r->flow[i], r->tsc);
    }
    return ok && !r->failed;
}

int main(int argc, char **argv)
{
    if (argc != 3 || (strcmp(argv[2], "rtc") != 0 && strcmp(argv[2], "pipeline") != 0) ||
        mail_test_eal() < 0) {
        return 1;
    }
    static struct replay r;
    for (unsigned i = 0U; i < FLOWS; i++) {
        dp_flow_init(&r.flow[i], 0U, i + 1U);
    }
    struct mail_config cfg;
    mail_config_default(&cfg, UINT64_C(1000000000));
    cfg.sessions = FLOWS;
    cfg.emit = emit;
    cfg.emit_auth = emit_auth;
    cfg.file = on_file;
    cfg.arg = &r;
    r.mail = mail_worker_create(&cfg);
    struct tcp_reasm_config reasm;
    tcp_reasm_config_default(&reasm, cfg.tsc_hz);
    reasm.state_capacity = FLOWS;
    reasm.segment_capacity = 64U;
    const struct tcp_reasm_output output = {.deliver = stream, .gap = gap, .opaque = &r};
    r.tcp = tcp_reasm_worker_create(&reasm, &output);
    struct rte_mempool *pool = rte_pktmbuf_pool_create("mail_fixture", 255U, 0U, PKT_META_PRIV_SIZE,
                                                       RTE_MBUF_DEFAULT_BUF_SIZE, SOCKET_ID_ANY);
    char error[PCAP_ERRBUF_SIZE];
    pcap_t *capture = pcap_open_offline(argv[1], error);
    const bool ok = r.mail != NULL && r.tcp != NULL && pool != NULL && capture != NULL &&
                    pcap_datalink(capture) == DLT_EN10MB &&
                    run(capture, pool, &r, strcmp(argv[2], "pipeline") == 0);
    if (capture != NULL) {
        pcap_close(capture);
    }
    if (r.tcp != NULL) {
        (void)tcp_reasm_worker_destroy(r.tcp);
    }
    mail_worker_destroy(r.mail, r.tsc);
    rte_mempool_free(pool);
    (void)rte_eal_cleanup();
    return ok ? 0 : 1;
}
