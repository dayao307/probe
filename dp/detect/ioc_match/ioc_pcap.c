/* author : devin_ai */
#include <inttypes.h>
#include <stdio.h>
#include <string.h>

#include <pcap/pcap.h>
#include <rte_cycles.h>

#include "decode.h"
#include "dp_pipeline.h"
#include "ioc.h"
#include "ioc_test_eal.h"

static struct dp_pipeline pipeline;

struct ioc_row {
    uint32_t ids[3];
};

static void feed_fixture(void *user, const struct pkt_meta *meta, struct ioc_inputs *out)
{
    (void)user;
    out->new_flow = meta->timestamp_tsc != 2U;
}

static void feed_bench(void *user, const struct pkt_meta *meta, struct ioc_inputs *out)
{
    static const uint8_t domain[] = "api.example.test.";
    static const uint8_t url[] = "http://Example.test/a/../path?id=7";
    feed_fixture(user, meta, out);
    out->keys[0] = (struct ioc_key){domain, sizeof(domain) - 1U, IOC_DOMAIN};
    out->keys[1] = (struct ioc_key){url, sizeof(url) - 1U, IOC_URL};
    out->count = 2U;
}

static void save_hit(void *user, const struct pkt_meta *meta, enum ioc_hit_site site,
                     enum ioc_kind kind, uint32_t id)
{
    (void)meta;
    (void)kind;
    struct ioc_row *row = user;
    if ((unsigned int)site < RTE_DIM(row->ids)) {
        row->ids[site] = id;
    }
}

static uint16_t decode(struct dp_stage_ctx *ctx, struct rte_mbuf **packets, uint16_t count,
                       uint8_t *next)
{
    (void)ctx;
    for (uint16_t i = 0U; i < count; i++) {
        struct pkt_meta *meta = pkt_meta_from_mbuf(packets[i]);
        const enum dp_decode_drop result = dp_decode_packet(packets[i], meta, NULL);
        next[i] = result == DP_DECODE_OK ? DP_NEXT_CONTINUE : DP_NEXT_DROP;
    }
    return count;
}

static struct ioc_table *make_table(void)
{
    const struct ioc_limits limits = {.ipv4_rules = 2U,
                                      .ipv4_tbl8 = 1U,
                                      .ipv6_rules = 1U,
                                      .ipv6_tbl8 = 8U,
                                      .text_rules = 2U,
                                      .text_bytes = 128U};
    const uint8_t v4_src[] = {192U, 0U, 2U, 1U};
    const uint8_t v4_dst[] = {198U, 51U, 100U, 0U};
    const uint8_t v6[] = {0x20U, 1U, 0x0dU, 0xb8U, 0U, 1U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U};
    const uint8_t domain[] = "example.test";
    const uint8_t url[] = "http://example.test/path?id=7";
    const struct ioc_key keys[] = {
        {v4_src, sizeof(v4_src), IOC_IPV4}, {v4_dst, sizeof(v4_dst), IOC_IPV4},
        {v6, sizeof(v6), IOC_IPV6},         {domain, sizeof(domain) - 1U, IOC_DOMAIN_SUFFIX},
        {url, sizeof(url) - 1U, IOC_URL},
    };
    const uint8_t depths[] = {32U, 24U, 48U, 0U, 0U};
    struct ioc_table *table = ioc_create(&limits, SOCKET_ID_ANY);
    for (uint32_t i = 0U; i < RTE_DIM(keys); i++) {
        if (ioc_add(table, &keys[i], depths[i], i + 1U) != 0) {
            ioc_destroy(table);
            return NULL;
        }
    }
    ioc_seal(table);
    return table;
}

static bool replay(struct ioc_worker *worker, struct rte_mbuf **packets, uint16_t count,
                   bool pipelined)
{
    const struct dp_stage stages[] = {{.name = "ioc-test-decode", .process = decode}, ioc_stage};
    struct dp_stage_ctx ctx = {.user_data = worker};
    _Atomic bool stop = false;
    const struct dp_pipeline_params params = {
        .mode = DP_SCHED_PIPELINE3,
        .tier_cores = {1U, 1U, 1U},
        .stages = {NULL, stages, stages + 1},
        .stage_count = {0U, 1U, 1U},
        .burst = DP_MAX_BURST,
        .ring_size = 64U,
        .high_watermark_pct = 80U,
        .full_policy = DP_PIPE_FULL_DROP,
        .socket_id = SOCKET_ID_ANY,
        .stop = &stop,
    };
    if (pipelined) {
        char error[DP_PIPE_ERR_MAX];
        if (dp_pipeline_init(&pipeline, &params, error, sizeof(error)) != 0) {
            fprintf(stderr, "Pipeline init: %s\n", error);
            return false;
        }
        dp_pipeline_core(&pipeline, 2U, 0U)->ctx.user_data = worker;
    }
    bool ok = true;
    for (uint16_t i = 0U; ok && i < count; i++) {
        struct ioc_row row = {0};
        worker->user = &row;
        if (pipelined) {
            dp_pipe_ingest(dp_pipeline_core(&pipeline, 0U, 0U), &packets[i], 1U, 0U, i + 1U);
            packets[i] = NULL;
            ok = dp_pipe_core_poll_once(dp_pipeline_core(&pipeline, 1U, 0U)) == 1U &&
                 dp_pipe_core_poll_once(dp_pipeline_core(&pipeline, 2U, 0U)) == 1U;
        } else {
            struct dp_stage_run_result result;
            ok = dp_stage_run_rtc(&ctx, stages, RTE_DIM(stages), &packets[i], 1U, &result) ==
                     DP_STAGE_OK &&
                 result.completed == 1U;
        }
        if (ok) {
            printf("{\"src_ioc\":%" PRIu32 ",\"dst_ioc\":%" PRIu32 "}\n", row.ids[IOC_HIT_SRC_IP],
                   row.ids[IOC_HIT_DST_IP]);
        }
    }
    worker->user = NULL;
    if (pipelined) {
        dp_pipeline_free(&pipeline);
    }
    return ok;
}

static bool bench(struct ioc_worker *worker, struct rte_mbuf **packets, uint16_t count)
{
    struct dp_stage_ctx ctx = {.user_data = worker};
    uint8_t next[DP_MAX_BURST];
    worker->hit = NULL;
    worker->inputs = feed_bench;
    decode(&ctx, packets, count, next);
    for (uint16_t i = 0U; i < count; i++) {
        if (next[i] != DP_NEXT_CONTINUE) {
            return false;
        }
    }
    const uint32_t repeats = 1000000U;
    const uint64_t hz = rte_get_tsc_hz();
    const uint64_t start = rte_get_tsc_cycles();
    for (uint32_t i = 0U; i < repeats; i++) {
        ioc_stage.process(&ctx, packets, count, next);
    }
    const uint64_t elapsed = rte_get_tsc_cycles() - start;
    printf("IOC IP/domain/URL stage: %.2f ns/packet, %" PRIu64 " hits\n",
           (double)PKT_TSC_TO_NS(elapsed, hz) / ((double)count * repeats), worker->hits);
    return worker->hits != 0U;
}

static bool read_capture(const char *path, struct rte_mempool *pool, struct rte_mbuf **packets,
                         uint16_t *count)
{
    char error[PCAP_ERRBUF_SIZE];
    pcap_t *capture = pcap_open_offline(path, error);
    if (capture == NULL) {
        fprintf(stderr, "PCAP: %s\n", error);
        return false;
    }
    bool ok = false;
    if (pcap_datalink(capture) == DLT_EN10MB) {
        for (uint16_t i = 0U; i <= DP_MAX_BURST; i++) {
            struct pcap_pkthdr *header;
            const u_char *bytes;
            const int status = pcap_next_ex(capture, &header, &bytes);
            if (status == PCAP_ERROR_BREAK) {
                ok = i != 0U;
                break;
            }
            if (status != 1 || i == DP_MAX_BURST || header->caplen > UINT16_MAX) {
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
            memcpy(dst, bytes, header->caplen);
            struct pkt_meta *meta = pkt_meta_from_mbuf(packet);
            pkt_meta_init(meta);
            meta->timestamp_tsc = i + 1U;
            packets[(*count)++] = packet;
        }
    }
    pcap_close(capture);
    return ok;
}

int main(int argc, char **argv)
{
    if (argc != 3 ||
        (strcmp(argv[1], "rtc") != 0 && strcmp(argv[1], "pipeline") != 0 &&
         strcmp(argv[1], "bench") != 0) ||
        ioc_test_eal_init(argv[0]) < 0) {
        return 1;
    }
    struct ioc_table *table = make_table();
    struct ioc_worker worker = {.table = table, .inputs = feed_fixture, .hit = save_hit};
    struct rte_mempool *pool = rte_pktmbuf_pool_create("ioc-pcap", 63U, 0U, PKT_META_PRIV_SIZE,
                                                       RTE_MBUF_DEFAULT_BUF_SIZE, SOCKET_ID_ANY);
    struct rte_mbuf *packets[DP_MAX_BURST] = {0};
    uint16_t count = 0U;
    bool ok = table != NULL && pool != NULL && read_capture(argv[2], pool, packets, &count);
    if (ok) {
        ok = strcmp(argv[1], "bench") == 0
                 ? bench(&worker, packets, count)
                 : replay(&worker, packets, count, strcmp(argv[1], "pipeline") == 0);
    }
    for (uint16_t i = 0U; i < count; i++) {
        rte_pktmbuf_free(packets[i]);
    }
    rte_mempool_free(pool);
    ioc_destroy(table);
    (void)rte_eal_cleanup();
    return ok ? 0 : 1;
}
