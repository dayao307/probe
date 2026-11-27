#define _GNU_SOURCE

#include <pcap/pcap.h>
#include <sched.h>
#include <setjmp.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <cmocka.h>
#include <rte_eal.h>

#include "decode.h"
#include "dp_pipeline.h"
#include "filter.h"

static struct dp_pipeline g_pipeline;
static const char *g_pcap_path = NULL;
static const char *g_rules_path = NULL;

static char *read_text_file(const char *path, size_t *len_out)
{
    FILE *fp = fopen(path, "rb");
    assert_non_null(fp);
    assert_int_equal(fseek(fp, 0, SEEK_END), 0);
    long sz = ftell(fp);
    assert_true(sz >= 0 && sz <= 1024 * 1024);
    rewind(fp);
    char *buf = malloc((size_t)sz + 1U);
    assert_non_null(buf);
    size_t n = fread(buf, 1U, (size_t)sz, fp);
    fclose(fp);
    assert_int_equal(n, (size_t)sz);
    buf[n] = '\0';
    *len_out = n;
    return buf;
}

static struct rte_mbuf *copy_pkt(struct rte_mempool *pool, const uint8_t *data, uint32_t size)
{
    struct rte_mbuf *m = rte_pktmbuf_alloc(pool);
    assert_non_null(m);
    void *dst = rte_pktmbuf_append(m, (uint16_t)size);
    assert_non_null(dst);
    memcpy(dst, data, size);
    struct pkt_meta *meta = pkt_meta_from_mbuf(m);
    pkt_meta_init(meta);
    meta->timestamp_tsc = 100U;
    return m;
}

static void test_filter_rtc_vs_pipeline3(void **state)
{
    (void)state;
    size_t text_len = 0U;
    char *text = read_text_file(g_rules_path, &text_len);
    struct dp_filter_rule acl_buf[64];
    struct dp_filter_bpf_rule bpf_buf[DP_FILTER_MAX_BPF_RULES];
    struct dp_filter_parsed_rules parsed;
    dp_filter_parsed_rules_init(&parsed, acl_buf, 64U, bpf_buf, DP_FILTER_MAX_BPF_RULES);

    char err[160] = {0};
    assert_true(dp_filter_parse_text(text, text_len, &parsed, err, sizeof(err)));
    free(text);

    struct dp_filter_ruleset_spec spec = {
        .acl_rules = parsed.acl_rules,
        .acl_rule_count = parsed.acl_count,
        .bpf_rules = parsed.bpf_rules,
        .bpf_rule_count = parsed.bpf_count,
        .default_action = parsed.default_action,
        .elephant_bytes_threshold = parsed.elephant_bytes_threshold,
        .socket_id = SOCKET_ID_ANY,
    };
    struct dp_filter_ruleset *rs = dp_filter_ruleset_build(&spec, 1U, err, sizeof(err));
    assert_non_null(rs);

    struct dp_filter_manager mgr;
    assert_true(dp_filter_manager_init(&mgr, 4U));
    assert_true(dp_filter_manager_swap(&mgr, rs, NULL, err, sizeof(err)));

    struct rte_mempool *pool = rte_pktmbuf_pool_create(
        "test_flt_sched", 127U, 0U, PKT_META_PRIV_SIZE, RTE_MBUF_DEFAULT_BUF_SIZE, SOCKET_ID_ANY);
    assert_non_null(pool);

    char pcap_err[PCAP_ERRBUF_SIZE];
    pcap_t *cap = pcap_open_offline(g_pcap_path, pcap_err);
    assert_non_null(cap);

    struct rte_mbuf *rtc_pkts[DP_MAX_BURST];
    struct rte_mbuf *pipe_pkts[DP_MAX_BURST];
    uint16_t count = 0U;
    struct pcap_pkthdr *hdr = NULL;
    const u_char *data = NULL;
    while (pcap_next_ex(cap, &hdr, &data) == 1 && count < DP_MAX_BURST) {
        rtc_pkts[count] = copy_pkt(pool, data, hdr->caplen);
        pipe_pkts[count] = copy_pkt(pool, data, hdr->caplen);
        count++;
    }
    pcap_close(cap);
    assert_true(count > 0U);

    /* RTC 模式：单核依次执行 decode → filter。 */
    struct dp_decode_worker rtc_dec;
    assert_true(dp_decode_worker_init(&rtc_dec, NULL, 0U, 0U, 0U, false));
    struct dp_filter_worker rtc_flt;
    assert_true(dp_filter_worker_init(&rtc_flt, &mgr, 0U, DP_FILTER_STAGE_NONE, NULL));

    struct dp_stage_ctx dec_ctx = {.user_data = &rtc_dec};
    struct dp_stage_ctx flt_ctx = {.user_data = &rtc_flt};
    uint8_t next[DP_MAX_BURST];

    assert_int_equal(dp_decode_stage.process(&dec_ctx, rtc_pkts, count, next), count);
    struct rte_mbuf *after_dec[DP_MAX_BURST];
    uint16_t n_after_dec = 0U;
    for (uint16_t i = 0U; i < count; ++i) {
        if (next[i] == DP_NEXT_CONTINUE) {
            after_dec[n_after_dec++] = rtc_pkts[i];
        } else {
            rte_pktmbuf_free(rtc_pkts[i]);
        }
    }
    assert_int_equal(dp_filter_stage.process(&flt_ctx, after_dec, n_after_dec, next), n_after_dec);
    for (uint16_t i = 0U; i < n_after_dec; ++i) {
        rte_pktmbuf_free(after_dec[i]);
    }

    /* Pipeline3 模式：Tier 0 分发 → Tier 1 decode → Tier 2 filter。 */
    _Atomic bool stop = false;
    const struct dp_pipeline_params params = {
        .mode = DP_SCHED_PIPELINE3,
        .tier_cores = {1U, 1U, 1U},
        .stages = {NULL, &dp_decode_stage, &dp_filter_stage},
        .stage_count = {0U, 1U, 1U},
        .burst = DP_MAX_BURST,
        .ring_size = 64U,
        .high_watermark_pct = 80U,
        .full_policy = DP_PIPE_FULL_DROP,
        .socket_id = SOCKET_ID_ANY,
        .stop = &stop,
    };
    assert_int_equal(dp_pipeline_init(&g_pipeline, &params, err, sizeof(err)), 0);

    struct dp_decode_worker pipe_dec;
    assert_true(dp_decode_worker_init(&pipe_dec, NULL, 0U, 0U, 0U, false));
    struct dp_filter_worker pipe_flt;
    assert_true(dp_filter_worker_init(&pipe_flt, &mgr, 1U, DP_FILTER_STAGE_NONE, NULL));

    struct dp_pipe_core *c0 = dp_pipeline_core(&g_pipeline, 0U, 0U);
    struct dp_pipe_core *c1 = dp_pipeline_core(&g_pipeline, 1U, 0U);
    struct dp_pipe_core *c2 = dp_pipeline_core(&g_pipeline, 2U, 0U);
    c1->ctx.user_data = &pipe_dec;
    c2->ctx.user_data = &pipe_flt;

    dp_pipe_ingest(c0, pipe_pkts, count, 0U, 100U);
    assert_int_equal(dp_pipe_core_poll_once(c1), count);
    assert_int_equal(dp_pipe_core_poll_once(c2), n_after_dec);

    /* 比较 RTC 与 Pipeline3 两种调度模式下的过滤统计完全一致。 */
    assert_int_equal(pipe_flt.counters.packets, rtc_flt.counters.packets);
    for (unsigned int a = 0U; a < DP_FILTER_ACT_COUNT; ++a) {
        assert_int_equal(pipe_flt.counters.action_counts[a], rtc_flt.counters.action_counts[a]);
    }
    assert_int_equal(pipe_flt.counters.acl_v4_hits, rtc_flt.counters.acl_v4_hits);
    assert_int_equal(pipe_flt.counters.acl_v6_hits, rtc_flt.counters.acl_v6_hits);
    assert_int_equal(pipe_flt.counters.bpf_hits, rtc_flt.counters.bpf_hits);
    assert_int_equal(pipe_flt.counters.default_hits, rtc_flt.counters.default_hits);
    assert_int_equal(pipe_flt.counters.whitelist_bypasses, rtc_flt.counters.whitelist_bypasses);

    dp_pipeline_free(&g_pipeline);
    assert_int_equal(rte_mempool_avail_count(pool), 127U);
    rte_mempool_free(pool);
    dp_filter_manager_destroy(&mgr);
}

int main(int argc, char **argv)
{
    int cpu = sched_getcpu();
    if (argc != 3 || cpu < 0) {
        fprintf(stderr, "usage: %s <pcap> <rules>\n", argv[0]);
        return 2;
    }
    g_pcap_path = argv[1];
    g_rules_path = argv[2];

    char cores[32];
    (void)snprintf(cores, sizeof(cores), "0@%d", cpu);
    char arg0[] = "test-filter-schedules";
    char arg1[] = "--lcores";
    char arg3[] = "--no-huge";
    char arg4[] = "--no-pci";
    char arg5[] = "--no-shconf";
    char arg6[] = "--no-telemetry";
    char arg7[] = "--log-level=lib.eal:error";
    char *eal_argv[] = {arg0, arg1, cores, arg3, arg4, arg5, arg6, arg7};
    if (rte_eal_init(8, eal_argv) < 0) {
        fprintf(stderr, "rte_eal_init failed\n");
        return 1;
    }

    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_filter_rtc_vs_pipeline3),
    };
    int rc = cmocka_run_group_tests(tests, NULL, NULL);
    rte_eal_cleanup();
    return rc;
}
