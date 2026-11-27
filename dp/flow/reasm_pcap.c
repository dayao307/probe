#define _GNU_SOURCE

#include <inttypes.h>
#include <netinet/in.h>
#include <pcap/pcap.h>
#include <string.h>

#include "decode.h"
#include "dp_pipeline.h"
#include "reasm_test_eal.h"
#include "tcp_reasm_stage.h"

#define REASM_PCAP_MAX_FLOWS 32U
#define REASM_PCAP_MAX_PACKETS 4096U
#define REASM_PCAP_MAX_STREAM 256U

#define PART2_FLOW_MAX_BYTES 12U
#define PART2_GLOBAL_MAX_BYTES 24U
#define PART2_GAP_TIMEOUT_US UINT64_C(2000000)
#define PART2_INSPECT_DEPTH 16U

static const char *const policies[] = {"first", "last", "bsd", "linux", "windows"};

struct stream {
    uint32_t length;
    uint32_t pkt_length;
    uint16_t retransmits;
    uint16_t out_of_order;
    uint32_t alerts;
    uint32_t gaps;
    uint64_t gap_bytes;
    uint8_t data[REASM_PCAP_MAX_STREAM];
    uint8_t pkt_data[REASM_PCAP_MAX_STREAM];
};

struct summary {
    struct stream streams[REASM_PCAP_MAX_FLOWS][2];
    uint32_t flows;
    uint32_t packets;
    uint64_t fin;
    uint64_t rst;
    uint64_t invalid;
    struct tcp_reasm_stats stats;
};

struct tuple {
    uint8_t src[16];
    uint8_t dst[16];
    uint16_t src_port;
    uint16_t dst_port;
    uint8_t version;
    uint8_t protocol;
};

struct run {
    struct dp_flow flows[REASM_PCAP_MAX_FLOWS];
    struct tuple keys[REASM_PCAP_MAX_FLOWS];
    struct dp_decode_worker decode;
    struct tcp_reasm_stage_state reasm;
    struct summary *summary;
    bool part2;
    bool failed;
};

static struct dp_pipeline pipeline;

static bool tuple_from_meta(struct tuple *tuple, const struct pkt_meta *meta)
{
    const struct pkt_flow_key *key = &meta->key;
    if (key->l4_proto != IPPROTO_TCP || (meta->flags & PKT_META_F_FRAGMENT) != 0U) {
        return false;
    }
    if (key->ip_version == 4U) {
        memcpy(tuple->src, &key->address.ipv4.src, 4U);
        memcpy(tuple->dst, &key->address.ipv4.dst, 4U);
    } else if (key->ip_version == 6U) {
        memcpy(tuple->src, key->address.ipv6.src, 16U);
        memcpy(tuple->dst, key->address.ipv6.dst, 16U);
    } else {
        return false;
    }
    tuple->src_port = key->src_port;
    tuple->dst_port = key->dst_port;
    tuple->version = key->ip_version;
    tuple->protocol = key->l4_proto;
    return true;
}

static bool tuple_match(const struct tuple *a, const struct tuple *b, bool reverse)
{
    return a->version == b->version && a->protocol == b->protocol &&
           a->src_port == (reverse ? b->dst_port : b->src_port) &&
           a->dst_port == (reverse ? b->src_port : b->dst_port) &&
           memcmp(a->src, reverse ? b->dst : b->src, sizeof(a->src)) == 0 &&
           memcmp(a->dst, reverse ? b->src : b->dst, sizeof(a->dst)) == 0;
}

static void bind_flow(struct run *run, struct pkt_meta *meta)
{
    struct tuple key = {0};
    if (!tuple_from_meta(&key, meta)) {
        return;
    }
    for (uint32_t i = 0; i < run->summary->flows; ++i) {
        if (tuple_match(&key, &run->keys[i], false)) {
            meta->flow = &run->flows[i];
            meta->direction = PKT_DIR_C2S;
            return;
        }
        if (tuple_match(&key, &run->keys[i], true)) {
            meta->flow = &run->flows[i];
            meta->direction = PKT_DIR_S2C;
            return;
        }
    }
    if (run->summary->flows == REASM_PCAP_MAX_FLOWS) {
        run->failed = true;
        return;
    }
    uint32_t i = run->summary->flows++;
    run->keys[i] = key;
    dp_flow_init(&run->flows[i], i, i + 1U);
    meta->flow = &run->flows[i];
    meta->direction = PKT_DIR_C2S;
}

static uint16_t bind_process(struct dp_stage_ctx *ctx, struct rte_mbuf **packets, uint16_t count,
                             uint8_t *next)
{
    for (uint16_t i = 0; i < count; ++i) {
        bind_flow(ctx->user_data, pkt_meta_from_mbuf(packets[i]));
        next[i] = DP_NEXT_CONTINUE;
    }
    return count;
}

static uint16_t rtc_decode(struct dp_stage_ctx *ctx, struct rte_mbuf **packets, uint16_t count,
                           uint8_t *next)
{
    struct run *run = ctx->user_data;
    struct dp_stage_ctx local = *ctx;
    local.user_data = &run->decode;
    return dp_decode_stage.process(&local, packets, count, next);
}

static uint16_t rtc_reasm(struct dp_stage_ctx *ctx, struct rte_mbuf **packets, uint16_t count,
                          uint8_t *next)
{
    struct run *run = ctx->user_data;
    struct dp_stage_ctx local = *ctx;
    local.user_data = &run->reasm;
    return dp_tcp_reasm_stage.process(&local, packets, count, next);
}

static struct stream *select_stream(struct run *run, const struct dp_flow *flow, uint8_t dir)
{
    if (dir >= 2U || flow->cl0.session_id == 0U || flow->cl0.session_id > REASM_PCAP_MAX_FLOWS) {
        run->failed = true;
        return NULL;
    }
    return &run->summary->streams[flow->cl0.session_id - 1U][dir];
}

static void deliver(void *opaque, struct dp_flow *flow, uint8_t dir, const uint8_t *data,
                    uint32_t len, enum tcp_reasm_delivery mode)
{
    struct run *run = opaque;
    struct stream *stream = select_stream(run, flow, dir);
    struct detect_buf buf;
    if (stream == NULL || !tcp_reasm_detect_buf(&buf, 1U, data, len)) {
        run->failed = true;
        return;
    }
    if (mode == TCP_REASM_STREAM) {
        if (len > sizeof(stream->data) - stream->length) {
            run->failed = true;
            return;
        }
        memcpy(stream->data + stream->length, buf.data, buf.length);
        stream->length += buf.length;
    } else if (run->part2) {
        if (len > sizeof(stream->pkt_data) - stream->pkt_length) {
            run->failed = true;
            return;
        }
        memcpy(stream->pkt_data + stream->pkt_length, buf.data, buf.length);
        stream->pkt_length += buf.length;
    } else {
        run->failed = true;
    }
}

static void inconsistent(void *opaque, struct dp_flow *flow, uint8_t dir, uint32_t seq,
                         uint32_t len)
{
    (void)seq;
    (void)len;
    struct stream *stream = select_stream(opaque, flow, dir);
    if (stream != NULL) {
        ++stream->alerts;
    }
}

static void on_gap(void *opaque, struct dp_flow *flow, uint8_t dir, uint32_t seq, uint32_t len)
{
    (void)seq;
    struct stream *stream = select_stream(opaque, flow, dir);
    if (stream != NULL) {
        ++stream->gaps;
        stream->gap_bytes += len;
    }
}

static bool run_rtc(struct run *run, struct rte_mbuf *packet, uint64_t ts_us)
{
    static const struct dp_stage stages[] = {
        {.name = "decode", .process = rtc_decode},
        {.name = "flow_stub", .process = bind_process, .flags = DP_STAGE_F_FLOW_WRITE},
        {.name = "tcp_reasm", .process = rtc_reasm, .flags = DP_STAGE_F_FLOW_WRITE},
    };
    struct dp_stage_ctx ctx = {.user_data = run};
    struct dp_stage_run_result result;
    const bool ok =
        dp_stage_run_rtc(&ctx, stages, RTE_DIM(stages), &packet, 1U, &result) == DP_STAGE_OK &&
        result.completed == 1U;
    rte_pktmbuf_free(packet);
    if (ok && run->part2) {
        struct dp_stage_ctx tctx = {.user_data = &run->reasm};
        dp_tcp_reasm_stage.timer(&tctx, ts_us);
    }
    return ok;
}

static bool setup_pipeline(struct run *run, _Atomic bool *stop)
{
    static const struct dp_stage bind = {
        .name = "flow_stub", .process = bind_process, .flags = DP_STAGE_F_FLOW_WRITE};
    const struct dp_pipeline_params params = {
        .mode = DP_SCHED_PIPELINE3,
        .tier_cores = {1U, 1U, 1U},
        .stages = {&dp_decode_stage, &bind, &dp_tcp_reasm_stage},
        .stage_count = {1U, 1U, 1U},
        .burst = DP_MAX_BURST,
        .ring_size = 64U,
        .high_watermark_pct = 80U,
        .full_policy = DP_PIPE_FULL_DROP,
        .socket_id = SOCKET_ID_ANY,
        .stop = stop,
    };
    char error[128];
    if (dp_pipeline_init(&pipeline, &params, error, sizeof(error)) != 0) {
        fprintf(stderr, "Pipeline setup failed: %s\n", error);
        return false;
    }
    dp_pipeline_core(&pipeline, 0U, 0U)->ctx.user_data = &run->decode;
    dp_pipeline_core(&pipeline, 1U, 0U)->ctx.user_data = run;
    dp_pipeline_core(&pipeline, 2U, 0U)->ctx.user_data = &run->reasm;
    return true;
}

static bool run_pipeline(struct run *run, struct rte_mbuf *packet, uint64_t ts_us)
{
    dp_pipe_ingest(dp_pipeline_core(&pipeline, 0U, 0U), &packet, 1U, 0U, ts_us);
    const uint32_t bound = dp_pipe_core_poll_once(dp_pipeline_core(&pipeline, 1U, 0U));
    const uint32_t assembled = dp_pipe_core_poll_once(dp_pipeline_core(&pipeline, 2U, 0U));
    if (bound == 1U && assembled == 1U && run->part2) {
        dp_tcp_reasm_stage.timer(&dp_pipeline_core(&pipeline, 2U, 0U)->ctx, ts_us);
    }
    return bound == 1U && assembled == 1U;
}

static bool read_capture(const char *path, enum tcp_reasm_policy policy, bool use_pipeline,
                         bool part2, struct summary *summary)
{
    struct run run = {.summary = summary, .part2 = part2};
    struct tcp_reasm_config config = {
        .segment_capacity = 128U,
        .state_capacity = REASM_PCAP_MAX_FLOWS,
        .policy = policy,
        .socket_id = SOCKET_ID_ANY,
    };
    if (part2) {
        config.flow_max_bytes = PART2_FLOW_MAX_BYTES;
        config.global_max_bytes = PART2_GLOBAL_MAX_BYTES;
        config.gap_timeout_tsc = PART2_GAP_TIMEOUT_US;
        config.inspect_depth_bytes = PART2_INSPECT_DEPTH;
    }
    const struct tcp_reasm_output output = {
        .deliver = deliver,
        .inconsistent = inconsistent,
        .opaque = &run,
        .gap = part2 ? on_gap : NULL,
    };
    char error[PCAP_ERRBUF_SIZE];
    pcap_t *capture = pcap_open_offline(path, error);
    if (capture == NULL) {
        fprintf(stderr, "Capture open failed: %s\n", error);
        return false;
    }
    if (pcap_datalink(capture) != DLT_EN10MB) {
        pcap_close(capture);
        return false;
    }
    struct rte_mempool *pool = rte_pktmbuf_pool_create("reasm_pcap", 255U, 0U, PKT_META_PRIV_SIZE,
                                                       RTE_MBUF_DEFAULT_BUF_SIZE, SOCKET_ID_ANY);
    run.reasm.worker = tcp_reasm_worker_create(&config, &output);
    _Atomic bool stop = false;
    bool ok = pool != NULL && run.reasm.worker != NULL &&
              dp_decode_worker_init(&run.decode, NULL, 0U, 0U, 0U, false) &&
              (!use_pipeline || setup_pipeline(&run, &stop));
    const bool pipeline_ready = use_pipeline && ok;
    if (ok) {
        struct pcap_pkthdr *header;
        const u_char *data;
        int status = 0;
        for (uint32_t i = 0; i <= REASM_PCAP_MAX_PACKETS; ++i) {
            status = pcap_next_ex(capture, &header, &data);
            if (status != 1 || i == REASM_PCAP_MAX_PACKETS ||
                header->caplen > RTE_MBUF_DEFAULT_DATAROOM || header->caplen != header->len) {
                break;
            }
            struct rte_mbuf *packet = rte_pktmbuf_alloc(pool);
            if (packet == NULL) {
                break;
            }
            void *dst = rte_pktmbuf_append(packet, (uint16_t)header->caplen);
            if (dst == NULL) {
                rte_pktmbuf_free(packet);
                break;
            }
            memcpy(dst, data, header->caplen);
            struct pkt_meta *meta = pkt_meta_from_mbuf(packet);
            pkt_meta_init(meta);
            const uint64_t ts_us =
                (uint64_t)header->ts.tv_sec * UINT64_C(1000000) + (uint64_t)header->ts.tv_usec;
            meta->timestamp_tsc = ts_us;
            ++summary->packets;
            if (!(use_pipeline ? run_pipeline(&run, packet, ts_us)
                               : run_rtc(&run, packet, ts_us)) ||
                run.failed) {
                break;
            }
        }
        ok = status == PCAP_ERROR_BREAK;
    }
    pcap_close(capture);
    if (pipeline_ready) {
        struct dp_pipeline_totals totals;
        dp_pipeline_totals(&pipeline, &totals);
        ok = ok && totals.stage_errors == 0U && totals.drops == 0U && totals.flow_closed == 0U;
        dp_pipeline_free(&pipeline);
    }
    for (uint32_t i = 0; i < summary->flows; ++i) {
        struct dp_flow *flow = &run.flows[i];
        for (uint8_t dir = 0; dir < 2U; ++dir) {
            summary->streams[i][dir].retransmits = flow->cl1.retransmits[dir];
            summary->streams[i][dir].out_of_order = flow->cl1.out_of_order[dir];
        }
        if (dp_flow_inflight_count(flow) != 0U || !tcp_reasm_release(run.reasm.worker, flow)) {
            ok = false;
        }
    }
    if (run.reasm.worker != NULL) {
        summary->stats = *tcp_reasm_worker_stats(run.reasm.worker);
        ok = tcp_reasm_worker_destroy(run.reasm.worker) && ok;
    }
    if (pool != NULL) {
        ok = rte_mempool_full(pool) && ok;
        rte_mempool_free(pool);
    }
    summary->fin = run.reasm.fin;
    summary->rst = run.reasm.rst;
    summary->invalid = run.reasm.invalid;
    return ok;
}

static void print_hex(const uint8_t *data, uint32_t len)
{
    for (uint32_t n = 0; n < len; ++n) {
        printf("%02x", data[n]);
    }
}

static void print_summary(const struct summary *summary, bool part2)
{
    for (uint32_t i = 0; i < summary->flows; ++i) {
        for (uint8_t dir = 0; dir < 2U; ++dir) {
            const struct stream *s = &summary->streams[i][dir];
            printf("{\"flow\":%u,\"dir\":%u,\"length\":%u,\"hex\":\"", i + 1U, dir, s->length);
            print_hex(s->data, s->length);
            if (part2) {
                printf("\",\"pkt_length\":%u,\"pkt_hex\":\"", s->pkt_length);
                print_hex(s->pkt_data, s->pkt_length);
                printf("\",\"retransmits\":%u,\"out_of_order\":%u,\"alerts\":%u,\"gaps\":%u,"
                       "\"gap_bytes\":%" PRIu64 "}\n",
                       s->retransmits, s->out_of_order, s->alerts, s->gaps, s->gap_bytes);
            } else {
                printf("\",\"retransmits\":%u,\"out_of_order\":%u,\"alerts\":%u}\n", s->retransmits,
                       s->out_of_order, s->alerts);
            }
        }
    }
    const struct tcp_reasm_stats *s = &summary->stats;
    printf("{\"packets\":%u,\"flows\":%u,\"fin\":%" PRIu64 ",\"rst\":%" PRIu64
           ",\"invalid\":%" PRIu64 ",\"segments\":%" PRIu64 ",\"in_order_fast\":%" PRIu64
           ",\"ooo_queued\":%" PRIu64 ",\"retransmit\":%" PRIu64 ",\"overlap\":%" PRIu64
           ",\"overlap_inconsistent\":%" PRIu64 ",\"seg_pool_exhausted\":%" PRIu64
           ",\"state_pool_exhausted\":%" PRIu64 ",\"direction_limit\":%" PRIu64
           ",\"ref_limit\":%" PRIu64 ",\"delivered_bytes\":%" PRIu64,
           summary->packets, summary->flows, summary->fin, summary->rst, summary->invalid,
           s->segments, s->in_order_fast, s->ooo_queued, s->retransmit, s->overlap,
           s->overlap_inconsistent, s->seg_pool_exhausted, s->state_pool_exhausted,
           s->direction_limit, s->ref_limit, s->delivered_bytes);
    if (part2) {
        printf(",\"flow_mem_limit\":%" PRIu64 ",\"global_mem_limit\":%" PRIu64
               ",\"degraded_flows\":%" PRIu64 ",\"bypass_packets\":%" PRIu64 ",\"gaps\":%" PRIu64
               ",\"gap_bytes\":%" PRIu64 ",\"depth_reached\":%" PRIu64 ",\"depth_skipped\":%" PRIu64
               "}\n",
               s->flow_mem_limit, s->global_mem_limit, s->degraded_flows, s->bypass_packets,
               s->gaps, s->gap_bytes, s->depth_reached, s->depth_skipped);
    } else {
        printf("}\n");
    }
}

int main(int argc, char **argv)
{
    if (argc < 3 || argc > 4) {
        fprintf(stderr,
                "Usage: %s <ethernet.pcap> <policy> [rtc|pipeline3|compare|part2|part2-compare]\n",
                argv[0]);
        return 1;
    }
    unsigned policy = 0U;
    for (; policy < RTE_DIM(policies); ++policy) {
        if (strcmp(argv[2], policies[policy]) == 0) {
            break;
        }
    }
    const char *mode = argc == 4 ? argv[3] : "rtc";
    const bool part2 = strcmp(mode, "part2") == 0 || strcmp(mode, "part2-compare") == 0;
    const bool compare = strcmp(mode, "compare") == 0 || strcmp(mode, "part2-compare") == 0;
    const bool use_pipeline = strcmp(mode, "pipeline3") == 0;
    if (policy == RTE_DIM(policies) ||
        (!part2 && !compare && !use_pipeline && strcmp(mode, "rtc") != 0) ||
        reasm_test_eal_init(argv[0]) < 0) {
        return 1;
    }
    struct summary summary;
    memset(&summary, 0, sizeof(summary));
    bool ok = read_capture(argv[1], (enum tcp_reasm_policy)policy, use_pipeline, part2, &summary);
    if (ok && compare) {
        struct summary other;
        memset(&other, 0, sizeof(other));
        ok = read_capture(argv[1], (enum tcp_reasm_policy)policy, true, part2, &other) &&
             memcmp(&summary, &other, sizeof(summary)) == 0;
    }
    if (ok) {
        print_summary(&summary, part2);
    } else {
        fprintf(stderr, "Reassembly capture failed or schedule results differ\n");
    }
    (void)rte_eal_cleanup();
    return ok ? 0 : 1;
}
