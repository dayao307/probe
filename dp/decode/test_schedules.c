#define _GNU_SOURCE

#include <pcap/pcap.h>
#include <sched.h>
#include <setjmp.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>

#include <cmocka.h>
#include <rte_eal.h>

#include "decode.h"
#include "dp_pipeline.h"

/* 末级收集跨级 ring 传递的元数据。 / Collect metadata after ownership crosses rings. */
struct schedule_result {
    struct pkt_meta metas[DP_MAX_BURST];
    uint16_t count;
} __rte_cache_aligned;

static struct dp_pipeline pipeline;

static uint16_t observe(struct dp_stage_ctx *ctx, struct rte_mbuf **packets, uint16_t count,
                        uint8_t *next)
{
    struct schedule_result *result = ctx->user_data;
    assert_true(result->count + count <= DP_MAX_BURST);
    for (uint16_t i = 0; i < count; ++i) {
        result->metas[result->count++] = *pkt_meta_from_mbuf(packets[i]);
        next[i] = DP_NEXT_CONTINUE;
    }
    return count;
}

static void compare_meta(const struct pkt_meta *a, const struct pkt_meta *b)
{
    assert_memory_equal(&a->key, &b->key, sizeof(a->key));
    assert_memory_equal(&a->offsets, &b->offsets, sizeof(a->offsets));
    assert_int_equal(a->flags, b->flags);
    assert_int_equal(a->payload_offset, b->payload_offset);
    assert_int_equal(a->payload_length, b->payload_length);
    assert_int_equal(a->symmetric_hash, b->symmetric_hash);
    assert_int_equal(a->timestamp_tsc, b->timestamp_tsc);
    assert_int_equal(a->drop_reason, b->drop_reason);
    assert_null(b->flow);
}

static struct rte_mbuf *copy_packet(struct rte_mempool *pool, const uint8_t *data, uint32_t size)
{
    assert_true(size <= UINT16_MAX);
    struct rte_mbuf *packet = rte_pktmbuf_alloc(pool);
    assert_non_null(packet);
    void *dst = rte_pktmbuf_append(packet, (uint16_t)size);
    assert_non_null(dst);
    memcpy(dst, data, size);
    struct pkt_meta *meta = pkt_meta_from_mbuf(packet);
    pkt_meta_init(meta);
    meta->timestamp_tsc = 10U;
    return packet;
}

static void test_schedules(void **state)
{
    char error[PCAP_ERRBUF_SIZE];
    pcap_t *capture = pcap_open_offline(*state, error);
    assert_non_null(capture);
    assert_int_equal(pcap_datalink(capture), DLT_EN10MB);
    struct rte_mempool *pool = rte_pktmbuf_pool_create("test_decode", 127U, 0U, PKT_META_PRIV_SIZE,
                                                       RTE_MBUF_DEFAULT_BUF_SIZE, SOCKET_ID_ANY);
    assert_non_null(pool);
    struct rte_mbuf *rtc[DP_MAX_BURST], *pipe[DP_MAX_BURST];
    struct rte_mbuf *rtc_duplicate = NULL, *pipe_duplicate = NULL;
    struct pcap_pkthdr *header;
    const u_char *data;
    uint16_t count = 0U;
    int status;
    while ((status = pcap_next_ex(capture, &header, &data)) == 1) {
        assert_true(count < DP_MAX_BURST - 1U);
        if (count == 0U) {
            rtc_duplicate = copy_packet(pool, data, header->caplen);
            pipe_duplicate = copy_packet(pool, data, header->caplen);
        }
        rtc[count] = copy_packet(pool, data, header->caplen);
        pipe[count] = copy_packet(pool, data, header->caplen);
        ++count;
    }
    assert_int_equal(status, PCAP_ERROR_BREAK);
    pcap_close(capture);
    assert_true(count > 0U && count < DP_MAX_BURST);
    rtc[count] = rtc_duplicate;
    pipe[count] = pipe_duplicate;
    ++count;

    struct dp_decode_worker rtc_worker, pipe_worker;
    struct dp_decode_dedup_entry rtc_entries[256], pipe_entries[256];
    assert_true(dp_decode_worker_init(&rtc_worker, rtc_entries, 256U, 10U, 1000U, false));
    assert_true(dp_decode_worker_init(&pipe_worker, pipe_entries, 256U, 10U, 1000U, false));
    struct dp_stage_ctx rtc_ctx = {.user_data = &rtc_worker};
    struct dp_stage_run_result rtc_result;
    assert_int_equal(dp_stage_run_rtc(&rtc_ctx, &dp_decode_stage, 1U, rtc, count, &rtc_result),
                     DP_STAGE_OK);

    _Atomic bool stop = false;
    const struct dp_stage sink = {.name = "observe", .process = observe};
    const struct dp_pipeline_params params = {
        .mode = DP_SCHED_PIPELINE3,
        .tier_cores = {1U, 1U, 1U},
        .stages = {NULL, &dp_decode_stage, &sink},
        .stage_count = {0U, 1U, 1U},
        .burst = DP_MAX_BURST,
        .ring_size = 64U,
        .high_watermark_pct = 80U,
        .full_policy = DP_PIPE_FULL_DROP,
        .socket_id = SOCKET_ID_ANY,
        .stop = &stop,
    };
    assert_int_equal(dp_pipeline_init(&pipeline, &params, error, sizeof(error)), 0);
    struct dp_pipe_core *decode = dp_pipeline_core(&pipeline, 1U, 0U);
    struct dp_pipe_core *last = dp_pipeline_core(&pipeline, 2U, 0U);
    struct schedule_result observed = {0};
    decode->ctx.user_data = &pipe_worker;
    last->ctx.user_data = &observed;
    dp_pipe_ingest(dp_pipeline_core(&pipeline, 0U, 0U), pipe, count, 0U, 10U);
    assert_int_equal(dp_pipe_core_poll_once(decode), count);
    assert_int_equal(dp_pipe_core_poll_once(last), rtc_result.completed);
    assert_int_equal(observed.count, rtc_result.completed);
    assert_int_equal(rte_pktmbuf_priv_size(pool), PKT_META_PRIV_SIZE);
    assert_int_equal(rtc_worker.counters.dropped[DP_DECODE_DROP_DUPLICATE], 1U);
    for (unsigned i = 0U; i < DP_DECODE_DROP_COUNT; ++i) {
        assert_int_equal(rtc_worker.counters.dropped[i], pipe_worker.counters.dropped[i]);
    }
    for (uint16_t i = 0U, j = 0U; i < count; ++i) {
        struct pkt_meta *meta = pkt_meta_from_mbuf(rtc[i]);
        if (meta->drop_reason == DP_DECODE_OK) {
            assert_true(j < observed.count);
            compare_meta(meta, &observed.metas[j++]);
        }
        rte_pktmbuf_free(rtc[i]);
    }
    dp_pipeline_free(&pipeline);
    assert_int_equal(rte_mempool_avail_count(pool), 127U);
    rte_mempool_free(pool);
}

int main(int argc, char **argv)
{
    int cpu = sched_getcpu();
    if (argc != 2 || cpu < 0) {
        return 1;
    }
    char cores[32];
    (void)snprintf(cores, sizeof(cores), "0@%d", cpu);
    char *eal[] = {
        "test-decode-schedules", "--lcores",       cores,           "--no-huge", "--no-pci",
        "--no-shconf",           "--no-telemetry", "--log-level=3", NULL};
    if (rte_eal_init((int)(sizeof(eal) / sizeof(eal[0]) - 1U), eal) < 0) {
        return 1;
    }
    const struct CMUnitTest tests[] = {
        cmocka_unit_test_prestate(test_schedules, argv[1]),
    };
    int result = cmocka_run_group_tests(tests, NULL, NULL);
    (void)rte_eal_cleanup();
    return result;
}
