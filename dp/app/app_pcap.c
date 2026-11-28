#define _GNU_SOURCE

#include <inttypes.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include <pcap/pcap.h>
#include <rte_byteorder.h>
#include <rte_cycles.h>

#include "../decode/test_mbuf.h"
#include "../flow/reasm_test_eal.h"
#include "app_ndpi.h"
#include "app_sig.h"
#include "dp_pipeline.h"
#include "flow.h"

#define FRAME_BYTES 2048U
#define SIG_FLOW_COUNT 3U

static struct dp_flow flow;
static struct dp_flow sig_flows[SIG_FLOW_COUNT];
static struct dp_pipeline pipeline;
static unsigned packet_index;
static bool sig_mode;

static struct dp_flow *select_sig_flow(const struct pkt_meta *meta)
{
    uint16_t dport = rte_be_to_cpu_16(meta->key.dst_port);
    if (dport == 443U) {
        return &sig_flows[0];
    }
    if (dport == 9443U) {
        return &sig_flows[1];
    }
    return &sig_flows[2];
}

static uint16_t decode_and_bind(struct dp_stage_ctx *ctx, struct rte_mbuf **packets, uint16_t count,
                                uint8_t *next)
{
    (void)ctx;
    for (uint16_t i = 0U; i < count; i++) {
        struct pkt_meta *meta = pkt_meta_from_mbuf(packets[i]);
        if (dp_decode_packet(packets[i], meta, NULL) == DP_DECODE_OK) {
            meta->flow = sig_mode ? select_sig_flow(meta) : &flow;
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
    const struct app_ndpi_worker *worker = ctx->user_data;
    const struct app_ndpi_stats *stats = app_ndpi_worker_stats(worker);
    for (uint16_t i = 0U; i < count; i++) {
        const struct pkt_meta *meta = pkt_meta_from_mbuf(packets[i]);
        const struct dp_flow *f = meta->flow;
        if (sig_mode) {
            char name[APP_SIG_MAX_NAME] = "Unknown";
            if (f->cl2.app_id != APP_ID_UNKNOWN) {
                (void)app_ndpi_resolve_app(worker, (uint16_t)f->cl2.app_id, name, sizeof(name),
                                           NULL, 0U);
            }
            printf("{\"packet\":%u,\"flow_app_id\":%u,\"packet_app_id\":%u,\"state\":%u,"
                   "\"app_name\":\"%s\",\"sni\":%" PRIu64 ",\"custom\":%" PRIu64 ",\"ip\":%" PRIu64
                   ",\"active\":%u}\n",
                   ++packet_index, f->cl2.app_id, meta->app_proto_id,
                   (unsigned)app_ndpi_flow_status(f), name, stats->sni_matched,
                   stats->custom_matched, stats->ip_matched, stats->active);
        } else {
            printf("{\"packet\":%u,\"flow_app_id\":%u,\"packet_app_id\":%u,\"state\":%u,"
                   "\"submitted\":%" PRIu64 ",\"active\":%u}\n",
                   ++packet_index, f->cl2.app_id, meta->app_proto_id,
                   (unsigned)app_ndpi_flow_status(f), stats->submitted, stats->active);
        }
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

static bool sig_bench(pcap_t *capture, struct app_ndpi_worker *worker, struct app_sig_manager *mgr)
{
    struct decode_test_packet frames[DP_MAX_BURST] = {0};
    uint8_t payloads[DP_MAX_BURST][FRAME_BYTES];
    struct rte_mbuf *packets[DP_MAX_BURST];
    uint8_t next[DP_MAX_BURST];
    struct dp_stage_ctx ctx = {.user_data = worker};
    struct pcap_pkthdr *header;
    const u_char *bytes;
    uint16_t count = 0U;
    for (uint16_t i = 0U; i < DP_MAX_BURST && pcap_next_ex(capture, &header, &bytes) == 1; i++) {
        if (header->caplen > FRAME_BYTES) {
            return false;
        }
        memcpy(payloads[count], bytes, header->caplen);
        struct rte_mbuf *packet = &frames[count].mbuf;
        decode_test_mbuf(packet, payloads[count], (uint16_t)header->caplen);
        (void)decode_and_bind(NULL, &packet, 1U, next);
        if (next[0] == DP_NEXT_CONTINUE) {
            packets[count++] = packet;
        }
    }
    if (count < 5U) {
        return false;
    }

    const uint32_t rounds = 200000U;
    const double ns_per_tick = 1e9 / (double)rte_get_timer_hz();

    /* 1. TLS SNI + RCU 识别微基准。 / TLS SNI + RCU hot-path benchmark. */
    uint64_t start = rte_get_timer_cycles();
    for (uint32_t i = 0U; i < rounds; i++) {
        sig_flows[0].cl2.recognition_state = APP_NDPI_NEW;
        sig_flows[0].cl2.app_id = 0U;
        (void)app_ndpi_stage.process(&ctx, &packets[0], 1U, next);
    }
    uint64_t elapsed = rte_get_timer_cycles() - start;
    printf("app_sig sni+rcu: %.2f ns/packet\n", (double)elapsed * ns_per_tick / (double)rounds);

    /* 2. 自定义应用 + RCU 识别微基准。 / Custom app + RCU hot-path benchmark. */
    start = rte_get_timer_cycles();
    for (uint32_t i = 0U; i < rounds; i++) {
        sig_flows[1].cl2.recognition_state = APP_NDPI_NEW;
        sig_flows[1].cl2.app_id = 0U;
        (void)app_ndpi_stage.process(&ctx, &packets[2], 1U, next);
    }
    elapsed = rte_get_timer_cycles() - start;
    printf("app_sig custom+rcu: %.2f ns/packet\n", (double)elapsed * ns_per_tick / (double)rounds);

    /* 3. IP 前缀 LPM + RCU 查找微基准。 / IP prefix LPM + RCU lookup benchmark. */
    struct dp_rcu_reader reader;
    dp_rcu_reader_init(&reader);
    struct app_sig_match hit = {0};
    uint64_t ip_hits = 0U;
    start = rte_get_timer_cycles();
    for (uint32_t i = 0U; i < rounds; i++) {
        const struct app_sig_snapshot *snap = app_sig_manager_acquire(mgr, &reader, 0U);
        if (app_sig_match_ip(snap, &frames[4].meta.key, &hit)) {
            ip_hits++;
        }
        app_sig_manager_release(mgr, &reader);
    }
    elapsed = rte_get_timer_cycles() - start;
    printf("app_sig ip_lpm+rcu: %.2f ns/packet\n", (double)elapsed * ns_per_tick / (double)rounds);

    const struct app_ndpi_stats *st = app_ndpi_worker_stats(worker);
    return st->sni_matched == rounds && st->custom_matched == rounds && ip_hits == rounds;
}

static bool load_sig_fixture(struct app_sig_manager *mgr)
{
    static const char sig_json[] =
        "{"
        "\"version\": 1,"
        "\"apps\": ["
        "  {\"id\": 32768, \"name\": \"WeChat\", \"category\": \"IM\"},"
        "  {\"id\": 32770, \"name\": \"DingTalk\", \"category\": \"Collaboration\"}"
        "],"
        "\"domains\": ["
        "  {\"domain\": \"*.weixin.qq.com\", \"app_id\": 32768},"
        "  {\"domain\": \"*.dingtalk.com\", \"app_id\": 32770}"
        "],"
        "\"ip_prefixes\": ["
        "  {\"cidr\": \"101.226.129.0/24\", \"app_id\": 32768, \"side\": \"dst\"}"
        "],"
        "\"custom_apps\": ["
        "  {"
        "    \"rule_id\": 1,"
        "    \"app_id\": 49152,"
        "    \"name\": \"CorpERP\","
        "    \"category\": \"Custom\","
        "    \"proto\": \"tcp\","
        "    \"cidr\": \"10.20.0.0/16\","
        "    \"port\": 9443,"
        "    \"payload\": \"CORP-ERP-V1\""
        "  }"
        "]"
        "}";
    char err[APP_SIG_ERR_MAX] = {0};
    return app_sig_manager_init(mgr, 2U) &&
           app_sig_manager_reload_json(mgr, sig_json, sizeof(sig_json) - 1U, NULL, err,
                                       sizeof(err)) == APP_SIG_OK;
}

static struct app_ndpi_worker *create_worker(void)
{
    int out = dup(STDOUT_FILENO);
    if (out < 0) {
        return NULL;
    }
    struct app_ndpi_worker *worker = NULL;
    if (dup2(STDERR_FILENO, STDOUT_FILENO) >= 0) {
        worker = app_ndpi_worker_create(8U, 1000000U, SOCKET_ID_ANY);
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
                      strcmp(argv[1], "bench") != 0 && strcmp(argv[1], "sig-rtc") != 0 &&
                      strcmp(argv[1], "sig-pipeline") != 0 && strcmp(argv[1], "sig-bench") != 0)) {
        fprintf(stderr,
                "Usage: app-ndpi-pcap rtc|pipeline|bench|sig-rtc|sig-pipeline|sig-bench CAPTURE\n");
        return 1;
    }
    sig_mode = strncmp(argv[1], "sig-", 4U) == 0;
    if (reasm_test_eal_init("app-ndpi-pcap") < 0 || !app_ndpi_init()) {
        return 1;
    }
    struct app_ndpi_worker *worker = create_worker();
    struct app_sig_manager mgr;
    bool mgr_ready = false;
    if (sig_mode && worker != NULL) {
        mgr_ready = load_sig_fixture(&mgr) && app_ndpi_worker_attach_sig(worker, &mgr, 0U);
    }
    char error[PCAP_ERRBUF_SIZE];
    pcap_t *capture = pcap_open_offline(argv[2], error);
    bool ok = false;
    if (worker != NULL && (!sig_mode || mgr_ready) && capture != NULL &&
        pcap_datalink(capture) == DLT_EN10MB) {
        if (strcmp(argv[1], "bench") == 0) {
            ok = bench(capture, worker);
        } else if (strcmp(argv[1], "sig-bench") == 0) {
            ok = sig_bench(capture, worker, &mgr);
        } else {
            bool pipelined =
                strcmp(argv[1], "pipeline") == 0 || strcmp(argv[1], "sig-pipeline") == 0;
            ok = replay(capture, worker, pipelined);
        }
    }
    if (capture != NULL) {
        pcap_close(capture);
    }
    if (worker != NULL) {
        if (sig_mode) {
            for (size_t i = 0U; i < SIG_FLOW_COUNT; i++) {
                ok = app_ndpi_flow_close(worker, &sig_flows[i]) && ok;
            }
            app_ndpi_worker_detach_sig(worker);
        } else {
            ok = app_ndpi_flow_close(worker, &flow) && ok;
        }
        ok = app_ndpi_worker_destroy(worker) && ok;
    }
    if (mgr_ready) {
        app_sig_manager_destroy(&mgr);
    }
    (void)rte_eal_cleanup();
    return ok ? 0 : 1;
}
