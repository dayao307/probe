/* author : devin_ai */
#define _GNU_SOURCE

#include "engine_fixture.h"

#include "decode.h"
#include "dp_pcap.h"
#include "dp_pipeline.h"
#include "flow.h"
#include "pkt_meta.h"
#include "rule_file.h"

#include <inttypes.h>
#include <pcap/pcap.h>
#include <rte_eal.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>

static const struct engine_context request_context = {
    .flags = ENGINE_STATE_KNOWN | ENGINE_ESTABLISHED | ENGINE_TIME_KNOWN,
};

struct replay_ctx {
    struct dp_flow *flow;
    struct dp_pcap_worker *pcap;
};

struct replay_rules {
    struct rule *rules[ENGINE_MAX_RULES];
    size_t count;
    bool failed;
};

static void store_rule(const struct rule_record *record, void *arg)
{
    struct replay_rules *set = arg;
    if (set->failed)
        return;
    if (record->status != RULE_OK || record->rule->tier == RULE_T3 ||
        set->count == RTE_DIM(set->rules) ||
        rule_parse(record->text, record->length, &set->rules[set->count], NULL) != RULE_OK) {
        fprintf(stderr, "Invalid or unsupported replay rule on line %zu\n", record->first_line);
        set->failed = true;
        return;
    }
    set->count++;
}

static struct engine_db *compile_rules(const char *path, struct replay_rules *set)
{
    FILE *stream = fopen(path, "rb");
    if (stream == NULL) {
        perror(path);
        return NULL;
    }
    struct rule_file parser = {0};
    uint8_t chunk[4096];
    size_t size;
    while (!set->failed && (size = fread(chunk, 1, sizeof(chunk), stream)) != 0)
        rule_file_feed(&parser, chunk, size, store_rule, set);
    rule_file_finish(&parser, store_rule, set);
    const bool failed = ferror(stream) || set->failed;
    fclose(stream);
    const struct rule **refs = malloc(set->count * sizeof(*refs));
    if (failed || refs == NULL) {
        free(refs);
        return NULL;
    }
    for (size_t i = 0; i < set->count; i++)
        refs[i] = set->rules[i];
    struct engine_error error = {0};
    struct engine_db *db = engine_compile(refs, set->count, &error);
    if (db == NULL)
        fprintf(stderr, "Replay rule compilation, index %zu: %s\n", error.rule_index,
                error.reason == NULL ? "Unknown error" : error.reason);
    free(refs);
    return db;
}

static uint16_t decode(struct dp_stage_ctx *ctx, struct rte_mbuf **packets, uint16_t count,
                       uint8_t *next)
{
    (void)ctx;
    for (uint16_t i = 0; i < count; i++) {
        next[i] = dp_decode_packet(packets[i], pkt_meta_from_mbuf(packets[i]), NULL) == DP_DECODE_OK
                      ? DP_NEXT_CONTINUE
                      : DP_NEXT_DROP;
    }
    return count;
}

static uint32_t buffers(void *arg, const struct rte_mbuf *packet, const struct pkt_meta *meta,
                        struct detect_buf *out, uint32_t capacity)
{
    (void)arg;
    const uint32_t available = rte_pktmbuf_data_len(packet);
    if (capacity == 0 || meta->payload_offset > available ||
        meta->payload_length > available - meta->payload_offset)
        return 0;
    return detect_buf_init(out, RULE_BUFFER_PAYLOAD,
                           rte_pktmbuf_mtod_offset(packet, const uint8_t *, meta->payload_offset),
                           meta->payload_length,
                           meta->flags & PKT_META_F_TRUNCATED ? DETECT_BUF_F_TRUNCATED : 0)
               ? 1U
               : 0U;
}

static void fixture_context(void *arg, const struct rte_mbuf *packet, const struct pkt_meta *meta,
                            struct engine_context *out)
{
    (void)arg;
    (void)packet;
    *out = request_context;
    out->time_ns = meta->timestamp_tsc;
}

static void emit(void *arg, const struct engine_alert *alert)
{
    (void)arg;
    printf("{\"sid\":%u,\"rev\":%u,\"session_id\":%" PRIu64 ",\"hits\":[", alert->sid, alert->rev,
           alert->session_id);
    for (uint8_t i = 0; i < alert->hit_count; i++) {
        const struct engine_hit *hit = &alert->hits[i];
        printf("%s{\"buffer\":%u,\"start\":%u,\"end\":%u}", i == 0 ? "" : ",", hit->buffer_id,
               hit->start, hit->end);
    }
    puts("]}");
}

static void count_hit(void *arg, const struct engine_alert *alert)
{
    (void)alert;
    uint32_t *matches = arg;
    (*matches)++;
}

static double elapsed_ns(const struct timespec *start, const struct timespec *end)
{
    return (double)(end->tv_sec - start->tv_sec) * 1e9 + (double)(end->tv_nsec - start->tv_nsec);
}

static double bench_pass(struct engine_worker *worker, const struct detect_buf *buf,
                         const struct pkt_meta *meta, uint32_t iterations)
{
    uint32_t matches = 0;
    struct timespec start, end;
    if (clock_gettime(CLOCK_THREAD_CPUTIME_ID, &start) != 0)
        return -1;
    for (uint32_t i = 0; i < iterations; i++)
        engine_scan(worker, buf, 1, meta, &request_context, count_hit, &matches);
    if (clock_gettime(CLOCK_THREAD_CPUTIME_ID, &end) != 0 || matches != 2U * iterations)
        return -1;
    return elapsed_ns(&start, &end) / iterations;
}

static int compare_double(const void *a, const void *b)
{
    const double x = *(const double *)a, y = *(const double *)b;
    return (x > y) - (x < y);
}

static bool benchmark(struct rte_mbuf *m, struct engine_worker *worker, struct dp_flow *flow)
{
    struct pkt_meta *meta = pkt_meta_from_mbuf(m);
    struct detect_buf buf;
    pkt_meta_init(meta);
    if (dp_decode_packet(m, meta, NULL) != DP_DECODE_OK || buffers(NULL, m, meta, &buf, 1) != 1)
        return false;
    meta->flow = flow;
    meta->direction = PKT_DIR_C2S;

    if (bench_pass(worker, &buf, meta, 10000) <= 0)
        return false;
    double cost[2] = {0}, overhead[11];
    for (size_t pair = 0; pair < RTE_DIM(overhead); pair++) {
        double ns[2];
        for (uint32_t pass = 0; pass < 2; pass++) {
            const uint32_t enabled = (pass + pair) & 1U;
            if (!engine_worker_set_profiling(worker, enabled, SOCKET_ID_ANY))
                return false;
            ns[enabled] = bench_pass(worker, &buf, meta, 250000);
            if (ns[enabled] <= 0)
                return false;
            cost[enabled] += ns[enabled];
        }
        overhead[pair] = (ns[1] / ns[0] - 1.0) * 100.0;
    }
    qsort(overhead, RTE_DIM(overhead), sizeof(*overhead), compare_double);
    const double median = overhead[RTE_DIM(overhead) / 2U];
    struct engine_rule_profile profile;
    if (!engine_worker_rule_profile(worker, 1, &profile) || profile.checks == 0 ||
        profile.checks != profile.matches || profile.cycles == 0)
        return false;
    printf("Detection profiling: off %.2f ns/packet, on %.2f ns/packet, "
           "paired median overhead %.2f%% (< 2%%)\n",
           cost[0] / RTE_DIM(overhead), cost[1] / RTE_DIM(overhead), median);
    return median < 2.0;
}

static uint16_t mock_flow(struct dp_stage_ctx *ctx, struct rte_mbuf **packets, uint16_t count,
                          uint8_t *next)
{
    for (uint16_t i = 0; i < count; i++) {
        struct pkt_meta *meta = pkt_meta_from_mbuf(packets[i]);
        const struct replay_ctx *replay = ((struct engine_stage_ctx *)ctx->user_data)->arg;
        meta->flow = replay->flow;
        meta->direction = PKT_DIR_C2S;
        next[i] = DP_NEXT_CONTINUE;
    }
    return count;
}

static uint16_t capture_stage(struct dp_stage_ctx *ctx, struct rte_mbuf **packets, uint16_t count,
                              uint8_t *next)
{
    const struct replay_ctx *replay = ((struct engine_stage_ctx *)ctx->user_data)->arg;
    if (replay->pcap != NULL)
        dp_pcap_worker_process(replay->pcap, packets, count);
    for (uint16_t i = 0; i < count; i++)
        next[i] = DP_NEXT_CONTINUE;
    return count;
}

static bool run(pcap_t *capture, struct rte_mempool *pool, struct engine_worker *worker,
                const char *mode, struct dp_pcap_worker *pcap, bool capture_time)
{
    const struct dp_stage stages[] = {{.name = "detect-decode", .process = decode},
                                      {.name = "detect-fixture-flow", .process = mock_flow},
                                      dp_detect_stage,
                                      {.name = "detect-pcap", .process = capture_stage}};
    struct dp_flow flow;
    dp_flow_init(&flow, 0, 1);
    struct replay_ctx replay = {.flow = &flow, .pcap = pcap};
    struct engine_stage_ctx adapter = {
        .worker = worker,
        .buffers = buffers,
        .context = fixture_context,
        .alert = emit,
        .arg = &replay,
    };
    struct dp_stage_ctx ctx = {.user_data = &adapter};
    struct dp_pipeline pipeline;
    struct dp_pipe_core *rx = NULL, *mid = NULL, *last = NULL;
    _Atomic bool stop = false;
    const bool piped = strcmp(mode, "pipeline") == 0, bench = strcmp(mode, "bench") == 0;
    if (piped) {
        const struct dp_pipeline_params params = {
            .mode = DP_SCHED_PIPELINE3,
            .tier_cores = {1, 1, 1},
            .stages = {NULL, &stages[0], &stages[2]},
            .stage_count = {0, 2, pcap == NULL ? 1 : 2},
            .burst = DP_MAX_BURST,
            .ring_size = 64,
            .high_watermark_pct = 80,
            .full_policy = DP_PIPE_FULL_DROP,
            .socket_id = SOCKET_ID_ANY,
            .stop = &stop,
        };
        char error[128];
        if (dp_pipeline_init(&pipeline, &params, error, sizeof(error)) != 0) {
            fprintf(stderr, "Pipeline init: %s\n", error);
            return false;
        }
        rx = dp_pipeline_core(&pipeline, 0, 0);
        mid = dp_pipeline_core(&pipeline, 1, 0);
        last = dp_pipeline_core(&pipeline, 2, 0);
        mid->ctx.user_data = &adapter;
        last->ctx.user_data = &adapter;
    }

    bool ok = false;
    for (uint32_t i = 0; i < 4096; i++) {
        struct pcap_pkthdr *hdr;
        const u_char *bytes;
        const int status = pcap_next_ex(capture, &hdr, &bytes);
        if (status == PCAP_ERROR_BREAK) {
            ok = !bench && i != 0;
            break;
        }
        if (status != 1 || hdr->caplen != hdr->len || hdr->caplen > UINT16_MAX)
            break;
        uint64_t time_ns = UINT64_C(1700000000000000000) + i;
        if (capture_time) {
            if (hdr->ts.tv_sec < 0 || hdr->ts.tv_usec < 0 || hdr->ts.tv_usec >= 1000000 ||
                (uint64_t)hdr->ts.tv_sec >
                    (UINT64_MAX - UINT64_C(999999999)) / UINT64_C(1000000000))
                break;
            time_ns = (uint64_t)hdr->ts.tv_sec * UINT64_C(1000000000) +
                      (uint64_t)hdr->ts.tv_usec * UINT64_C(1000);
        }
        struct rte_mbuf *m = rte_pktmbuf_alloc(pool);
        void *dst = m == NULL ? NULL : rte_pktmbuf_append(m, (uint16_t)hdr->caplen);
        if (dst == NULL) {
            rte_pktmbuf_free(m);
            break;
        }
        memcpy(dst, bytes, hdr->caplen);
        if (bench) {
            ok = benchmark(m, worker, &flow);
            rte_pktmbuf_free(m);
            break;
        }
        if (piped) {
            dp_pipe_ingest(rx, &m, 1, 0, time_ns);
            if (dp_pipe_core_poll_once(mid) != 1 || dp_pipe_core_poll_once(last) != 1)
                break;
        } else {
            pkt_meta_init(pkt_meta_from_mbuf(m));
            pkt_meta_from_mbuf(m)->timestamp_tsc = time_ns;
            struct dp_stage_run_result result;
            const enum dp_stage_status rc =
                dp_stage_run_rtc(&ctx, stages, pcap == NULL ? 3 : 4, &m, 1, &result);
            rte_pktmbuf_free(m);
            if (rc != DP_STAGE_OK)
                break;
        }
    }
    if (piped)
        dp_pipeline_free(&pipeline);
    engine_flow_release(worker, &flow);
    return ok;
}

static bool run_store(pcap_t *capture, struct rte_mempool *pool, struct engine_worker *worker,
                      const char *mode)
{
    struct dp_pcap_policy policy;
    dp_pcap_policy_default(&policy);
    policy.enable_mask = 1U << DP_PCAP_REASON_ALERT;
    policy.pre_packets = 2;
    policy.post_packets = 1;
    struct dp_pcap_policy_store store;
    dp_pcap_policy_store_init(&store, &policy);
    const struct dp_pcap_worker_params params = {
        .sessions = 16,
        .pre_capacity = 2,
        .held_budget = 32,
        .sweep_budget = 16,
        .socket_id = SOCKET_ID_ANY,
    };
    struct rte_ring *ring = rte_ring_create_elem("detect-writer", sizeof(struct dp_pcap_req), 64,
                                                 SOCKET_ID_ANY, RING_F_SP_ENQ | RING_F_SC_DEQ);
    if (ring == NULL)
        return false;
    struct dp_pcap_worker pcap;
    const bool ready = dp_pcap_worker_init(&pcap, "detect-store", &params, &store, ring);
    const bool ok = ready && run(capture, pool, worker, mode, &pcap, false);
    struct dp_pcap_req req;
    while (rte_ring_sc_dequeue_elem(ring, &req, sizeof(req)) == 0) {
        const struct pkt_meta *meta = pkt_meta_from_mbuf_const(req.mbuf);
        printf("{\"pcap_reason\":%u,\"timestamp\":%" PRIu64 ",\"session_id\":%" PRIu64 "}\n",
               req.reason, meta->timestamp_tsc, req.session_id);
        rte_pktmbuf_free(req.mbuf);
    }
    if (ready)
        dp_pcap_worker_destroy(&pcap);
    rte_ring_free(ring);
    return ok;
}

int main(int argc, char **argv)
{
    if ((argc != 3 && argc != 4) ||
        (strcmp(argv[2], "rtc") != 0 && strcmp(argv[2], "pipeline") != 0 &&
         strcmp(argv[2], "bench") != 0) ||
        (argc == 4 && strcmp(argv[2], "bench") == 0)) {
        fprintf(stderr,
                "Usage: engine-pcap capture.pcap rtc|pipeline|bench [--store|rules-file]\n");
        return 1;
    }
    char core[32];
    (void)snprintf(core, sizeof(core), "0@%d", sched_getcpu());
    char *eal[] = {"engine-pcap",    "--lcores",      core, "--no-huge", "--no-pci", "--no-shconf",
                   "--no-telemetry", "--log-level=3", NULL};
    if (rte_eal_init((int)RTE_DIM(eal) - 1, eal) < 0)
        return 1;
    struct rte_mempool *pool = rte_pktmbuf_pool_create("detect-replay", 127, 0, PKT_META_PRIV_SIZE,
                                                       RTE_MBUF_DEFAULT_BUF_SIZE, SOCKET_ID_ANY);
    char error[PCAP_ERRBUF_SIZE];
    pcap_t *capture = pcap_open_offline(argv[1], error);
    if (capture == NULL)
        fprintf(stderr, "PCAP open: %s\n", error);
    struct rule *rules[ENGINE_FIXTURE_RULES] = {0};
    const bool store = argc == 4 && strcmp(argv[3], "--store") == 0;
    struct replay_rules *custom = argc == 4 && !store ? calloc(1, sizeof(*custom)) : NULL;
    struct engine_db *db = argc == 3 || store ? engine_fixture_build(rules)
                           : custom != NULL   ? compile_rules(argv[3], custom)
                                              : NULL;
    struct engine_worker *worker = engine_worker_create(db, SOCKET_ID_ANY, true);
    const bool ok = pool != NULL && capture != NULL && pcap_datalink(capture) == DLT_EN10MB &&
                    worker != NULL &&
                    (store ? run_store(capture, pool, worker, argv[2])
                           : run(capture, pool, worker, argv[2], NULL, custom != NULL));
    engine_worker_destroy(worker);
    engine_db_destroy(db);
    engine_fixture_free(rules);
    if (custom != NULL) {
        for (size_t i = 0; i < custom->count; i++)
            rule_free(custom->rules[i]);
        free(custom);
    }
    if (capture != NULL)
        pcap_close(capture);
    rte_mempool_free(pool);
    (void)rte_eal_cleanup();
    return ok ? 0 : 1;
}
