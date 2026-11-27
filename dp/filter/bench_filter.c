#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE
#endif

#include <pcap/pcap.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include <rte_eal.h>
#include <rte_mbuf.h>

#include "decode.h"
#include "filter.h"

static uint64_t now_ns(void)
{
    struct timespec ts;
    (void)clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * UINT64_C(1000000000) + (uint64_t)ts.tv_nsec;
}

int main(int argc, char **argv)
{
    if (argc != 2) {
        fprintf(stderr, "usage: %s <pcap>\n", argv[0]);
        return 2;
    }

    char arg0[] = "bench-filter";
    char arg1[] = "--no-huge";
    char arg2[] = "-m";
    char arg3[] = "256";
    char arg4[] = "--no-pci";
    char arg5[] = "--no-shconf";
    char arg6[] = "--no-telemetry";
    char arg7[] = "--log-level=lib.eal:error";
    char *eal_argv[] = {arg0, arg1, arg2, arg3, arg4, arg5, arg6, arg7};
    if (rte_eal_init(8, eal_argv) < 0) {
        fprintf(stderr, "rte_eal_init failed\n");
        return 1;
    }

    const uint32_t rule_count = 64000U;
    struct dp_filter_rule *rules = calloc(rule_count, sizeof(*rules));
    if (rules == NULL) {
        rte_eal_cleanup();
        return 1;
    }
    for (uint32_t i = 0U; i < rule_count; ++i) {
        dp_filter_rule_init(&rules[i]);
        rules[i].rule_id = i + 1U;
        rules[i].priority = (i % 1000U) + 1U;
        rules[i].action = (enum dp_filter_action)(i % DP_FILTER_ACT_COUNT);
        rules[i].proto = IPPROTO_TCP;
        rules[i].proto_mask = 0xFFU;
        rules[i].addr.ipv4.src_ip = 0x0A000000U | i;
        rules[i].addr.ipv4.src_prefix = 32U;
        rules[i].dst_port_min = (uint16_t)(1000U + (i % 50000U));
        rules[i].dst_port_max = rules[i].dst_port_min;
    }
    /* 让 part1.pcap 的首个包命中一条高优先级规则。 */
    rules[0].priority = 10000U;
    rules[0].addr.ipv4.src_ip = 0xC0000201U; /* 192.0.2.1 */
    rules[0].addr.ipv4.src_prefix = 24U;
    rules[0].dst_port_min = 80U;
    rules[0].dst_port_max = 80U;

    struct dp_filter_ruleset_spec spec = {
        .acl_rules = rules,
        .acl_rule_count = rule_count,
        .default_action = DP_FILTER_ACT_DETECT,
        .elephant_bytes_threshold = DP_FILTER_ELEPHANT_DEFAULT_BYTES,
        .socket_id = SOCKET_ID_ANY,
    };
    char err[128] = {0};
    uint64_t b0 = now_ns();
    struct dp_filter_ruleset *rs = dp_filter_ruleset_build(&spec, 1U, err, sizeof(err));
    uint64_t b1 = now_ns();
    free(rules);
    if (rs == NULL) {
        fprintf(stderr, "ruleset build failed: %s\n", err);
        rte_eal_cleanup();
        return 1;
    }

    struct dp_filter_manager mgr;
    if (!dp_filter_manager_init(&mgr, 1U) ||
        !dp_filter_manager_swap(&mgr, rs, NULL, err, sizeof(err))) {
        dp_filter_ruleset_destroy(rs);
        rte_eal_cleanup();
        return 1;
    }

    struct rte_mempool *pool = rte_pktmbuf_pool_create(
        "bench_flt_pool", 127U, 0U, PKT_META_PRIV_SIZE, RTE_MBUF_DEFAULT_BUF_SIZE, SOCKET_ID_ANY);
    if (pool == NULL) {
        dp_filter_manager_destroy(&mgr);
        rte_eal_cleanup();
        return 1;
    }

    char pcap_err[PCAP_ERRBUF_SIZE];
    pcap_t *cap = pcap_open_offline(argv[1], pcap_err);
    if (cap == NULL) {
        dp_filter_manager_destroy(&mgr);
        rte_eal_cleanup();
        return 1;
    }

    struct rte_mbuf *burst[DP_MAX_BURST];
    uint16_t n_pkts = 0U;
    struct pcap_pkthdr *hdr = NULL;
    const u_char *data = NULL;
    while (pcap_next_ex(cap, &hdr, &data) == 1 && n_pkts < DP_MAX_BURST) {
        struct rte_mbuf *m = rte_pktmbuf_alloc(pool);
        if (m == NULL) {
            break;
        }
        void *dst = rte_pktmbuf_append(m, (uint16_t)hdr->caplen);
        if (dst == NULL) {
            rte_pktmbuf_free(m);
            break;
        }
        memcpy(dst, data, hdr->caplen);
        struct pkt_meta *meta = pkt_meta_from_mbuf(m);
        pkt_meta_init(meta);
        if (dp_decode_packet(m, meta, NULL) == DP_DECODE_OK) {
            burst[n_pkts++] = m;
        } else {
            rte_pktmbuf_free(m);
        }
    }
    pcap_close(cap);
    if (n_pkts == 0U) {
        fprintf(stderr, "no decodable packets in pcap\n");
        dp_filter_manager_destroy(&mgr);
        rte_eal_cleanup();
        return 1;
    }

    struct dp_filter_worker worker;
    (void)dp_filter_worker_init(&worker, &mgr, 0U, DP_FILTER_STAGE_NONE, NULL);
    struct dp_stage_ctx ctx = {.user_data = &worker};
    uint8_t next[DP_MAX_BURST];

    const uint32_t iters = 100000U;
    for (uint32_t i = 0U; i < 1000U; ++i) {
        (void)dp_filter_stage.process(&ctx, burst, n_pkts, next);
    }

    uint64_t t0 = now_ns();
    for (uint32_t i = 0U; i < iters; ++i) {
        (void)dp_filter_stage.process(&ctx, burst, n_pkts, next);
    }
    uint64_t t1 = now_ns();

    double total_pkts = (double)iters * (double)n_pkts;
    double ns_per_pkt = (double)(t1 - t0) / total_pkts;
    double mpps = 1000.0 / ns_per_pkt;
    printf("filter bench (64K ACL): build=%.2f ms, %.2f ns/pkt (%.2f Mpps)\n",
           (double)(b1 - b0) / 1e6, ns_per_pkt, mpps);

    for (uint16_t i = 0U; i < n_pkts; ++i) {
        rte_pktmbuf_free(burst[i]);
    }
    dp_filter_manager_destroy(&mgr);
    rte_eal_cleanup();
    return 0;
}
