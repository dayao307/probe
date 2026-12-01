#include "ftp_test.h"

#include <pcap/pcap.h>

#include "decode.h"
#include "dp_pipeline.h"
#include "event.h"
#include "output.h"
#include "tcp_reasm.h"

#define FLOWS 32U

struct flow_entry {
    struct dp_flow flow;
    struct pkt_flow_key key;
    uint8_t fin;
    bool closed;
};

struct replay {
    struct ftp_worker *worker[2];
    struct tcp_reasm_worker *tcp;
    struct flow_entry entries[FLOWS];
    unsigned count;
    uint64_t tsc;
    uint8_t bytes[UINT16_MAX];
    bool failed;
};

static bool emit(void *arg, const struct ftp_record *record)
{
    struct replay *r = arg;
    struct dp_output_json json;
    uint8_t event[4096];
    const size_t len = ftp_record_event(record, record->tsc, 0U, event, sizeof(event));
    if (len == 0U || !dp_output_serialize(event, len, &json)) {
        r->failed = true;
        return false;
    }
    const bool ok = puts(json.data) >= 0;
    dp_output_json_clear(&json);
    r->failed |= !ok;
    return ok;
}

static void stream(void *arg, struct dp_flow *flow, uint8_t dir, const uint8_t *data, uint32_t len,
                   enum tcp_reasm_delivery mode)
{
    const struct replay *r = arg;
    if (mode == TCP_REASM_STREAM) {
        struct pkt_meta meta = {.timestamp_tsc = r->tsc};
        struct proto_parse_ctx ctx = {
            .flow = flow, .meta = &meta, .session_state = flow->cl2.parser_state};
        (void)proto_parser_run(ftp_parser_registry[0].parser, &ctx, data, len, dir);
    } else {
        ftp_gap(flow->cl2.parser_state, r->tsc);
    }
}

static void gap(void *arg, struct dp_flow *flow, uint8_t dir, uint32_t seq, uint32_t length)
{
    (void)dir;
    (void)seq;
    (void)length;
    const struct replay *r = arg;
    ftp_gap(flow->cl2.parser_state, r->tsc);
}

static const void *address(const struct pkt_flow_key *k, bool source)
{
    if (k->ip_version == 4U) {
        return source ? &k->address.ipv4.src : &k->address.ipv4.dst;
    }
    return source ? k->address.ipv6.src : k->address.ipv6.dst;
}

static bool same(const struct pkt_flow_key *a, const struct pkt_flow_key *b, bool forward)
{
    const size_t size = a->ip_version == 4U ? 4U : 16U;
    return a->ip_version == b->ip_version && a->l4_proto == b->l4_proto &&
           a->src_port == (forward ? b->src_port : b->dst_port) &&
           a->dst_port == (forward ? b->dst_port : b->src_port) &&
           memcmp(address(a, true), address(b, forward), size) == 0 &&
           memcmp(address(a, false), address(b, !forward), size) == 0;
}

static struct flow_entry *lookup(struct replay *r, const struct pkt_flow_key *key)
{
    for (unsigned i = 0U; i < r->count; ++i) {
        if (same(key, &r->entries[i].key, true) || same(key, &r->entries[i].key, false)) {
            return &r->entries[i];
        }
    }
    if (r->count == FLOWS) {
        return NULL;
    }
    struct flow_entry *e = &r->entries[r->count++];
    e->key = *key;
    dp_flow_init(&e->flow, 0U, r->count);
    return e;
}

static void close_flow(struct replay *r, struct flow_entry *e, enum ftp_state state)
{
    if (!e->closed) {
        (void)tcp_reasm_release(r->tcp, &e->flow);
        ftp_session_free(e->flow.cl2.parser_state, state, r->tsc);
        e->closed = true;
    }
}

static void packet(struct replay *r, struct rte_mbuf *m)
{
    struct pkt_meta *meta = pkt_meta_from_mbuf(m);
    if ((meta->key.l4_proto != 6U && meta->key.l4_proto != 17U) ||
        (meta->key.ip_version != 4U && meta->key.ip_version != 6U)) {
        return;
    }
    struct flow_entry *e = lookup(r, &meta->key);
    if (e == NULL || e->closed) {
        r->failed |= e == NULL;
        return;
    }
    r->tsc = meta->timestamp_tsc;
    meta->flow = &e->flow;
    const bool tcp = meta->key.l4_proto == 6U;
    const uint16_t well_known = tcp ? 21U : 69U;
    const bool root = rte_be_to_cpu_16(meta->key.dst_port) == well_known ||
                      rte_be_to_cpu_16(meta->key.src_port) == well_known;
    const uint32_t len = tcp ? 0U : meta->payload_length;
    const uint8_t *bytes =
        len <= sizeof(r->bytes) ? rte_pktmbuf_read(m, meta->payload_offset, len, r->bytes) : NULL;
    if ((!tcp && bytes == NULL) || ftp_attach_packet(r->worker[!root], meta, bytes, len) == NULL ||
        !tcp) {
        return;
    }
    uint8_t copy[14];
    const uint8_t *hdr = rte_pktmbuf_read(m, meta->offsets.outer_l4, sizeof(copy), copy);
    if (hdr == NULL) {
        r->failed = true;
        return;
    }
    const uint32_t seq =
        (uint32_t)hdr[4] << 24U | (uint32_t)hdr[5] << 16U | (uint32_t)hdr[6] << 8U | hdr[7];
    const enum tcp_reasm_result ret =
        tcp_reasm_push_ts(r->tcp, &e->flow, meta->direction, m, seq, (hdr[13] & 2U) != 0U,
                          meta->payload_offset, meta->payload_length, r->tsc);
    r->failed |= ret == TCP_REASM_INVALID;
    if ((hdr[13] & 4U) != 0U) {
        close_flow(r, e, FTP_INCOMPLETE);
    } else if ((hdr[13] & 1U) != 0U) {
        e->fin |= (uint8_t)(1U << meta->direction);
        if (e->fin == 3U) {
            close_flow(r, e, FTP_COMPLETE);
        }
    }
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

static uint16_t parse(struct dp_stage_ctx *ctx, struct rte_mbuf **packets, uint16_t count,
                      uint8_t *next)
{
    for (uint16_t i = 0U; i < count; ++i) {
        packet(ctx->user_data, packets[i]);
        next[i] = DP_NEXT_CONTINUE;
    }
    return count;
}

static bool run(pcap_t *capture, struct rte_mempool *pool, struct replay *r, bool piped)
{
    const struct dp_stage stages[] = {
        {.name = "ftp-decode", .process = decode},
        {.name = "ftp-parse", .process = parse},
    };
    struct dp_stage_ctx ctx = {.user_data = r};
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
            pkt_meta_init(meta);
            meta->timestamp_tsc = now;
            const enum dp_stage_status rc =
                dp_stage_run_rtc(&ctx, stages, RTE_DIM(stages), &m, 1U, &result);
            rte_pktmbuf_free(m);
            if (rc != DP_STAGE_OK || result.completed != 1U) {
                break;
            }
        }
    }
    if (piped) {
        dp_pipeline_free(&pipeline);
    }
    for (unsigned i = r->count; i > 0U; --i) {
        close_flow(r, &r->entries[i - 1U], FTP_INCOMPLETE);
    }
    ftp_expect_tick(r->worker[0], UINT64_MAX, 64U);
    return ok && !r->failed;
}

int main(int argc, char **argv)
{
    if (argc != 3 || (strcmp(argv[2], "rtc") != 0 && strcmp(argv[2], "pipeline") != 0) ||
        ftp_test_eal() < 0) {
        return 1;
    }
    static struct replay r;
    struct ftp_config cfg;
    ftp_config_default(&cfg, UINT64_C(1000000000));
    cfg.sessions = FLOWS;
    cfg.emit = emit;
    cfg.arg = &r;
    struct ftp_expect_table *table = ftp_expect_create(64U);
    r.worker[0] = ftp_worker_create(&cfg, table);
    r.worker[1] = ftp_worker_create(&cfg, table);
    struct tcp_reasm_config reasm;
    tcp_reasm_config_default(&reasm, cfg.tsc_hz);
    reasm.state_capacity = FLOWS;
    reasm.segment_capacity = 128U;
    const struct tcp_reasm_output cb = {.deliver = stream, .gap = gap, .opaque = &r};
    r.tcp = tcp_reasm_worker_create(&reasm, &cb);
    struct rte_mempool *pool = rte_pktmbuf_pool_create("ftp_fixture", 255U, 0U, PKT_META_PRIV_SIZE,
                                                       RTE_MBUF_DEFAULT_BUF_SIZE, SOCKET_ID_ANY);
    char error[PCAP_ERRBUF_SIZE];
    pcap_t *capture = pcap_open_offline(argv[1], error);
    const bool ok = table != NULL && r.worker[0] != NULL && r.worker[1] != NULL && r.tcp != NULL &&
                    pool != NULL && capture != NULL && pcap_datalink(capture) == DLT_EN10MB &&
                    run(capture, pool, &r, strcmp(argv[2], "pipeline") == 0);
    if (capture != NULL) {
        pcap_close(capture);
    }
    if (r.tcp != NULL) {
        (void)tcp_reasm_worker_destroy(r.tcp);
    }
    ftp_worker_destroy(r.worker[0]);
    ftp_worker_destroy(r.worker[1]);
    ftp_expect_destroy(table);
    rte_mempool_free(pool);
    (void)rte_eal_cleanup();
    return ok ? 0 : 1;
}
