#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE
#endif

#include <arpa/inet.h>
#include <pthread.h>
#include <setjmp.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include <cmocka.h>
#include <rte_byteorder.h>
#include <rte_eal.h>
#include <rte_ether.h>
#include <rte_ip.h>
#include <rte_mbuf.h>
#include <rte_tcp.h>
#include <rte_udp.h>

#include "decode.h"
#include "filter.h"

static struct rte_mempool *g_pool = NULL;

static uint64_t now_ns(void)
{
    struct timespec ts;
    assert_int_equal(clock_gettime(CLOCK_MONOTONIC, &ts), 0);
    return (uint64_t)ts.tv_sec * UINT64_C(1000000000) + (uint64_t)ts.tv_nsec;
}

static struct rte_mbuf *make_ipv4_pkt(uint32_t src_ip_host, uint32_t dst_ip_host, uint8_t proto,
                                      uint16_t sport, uint16_t dport, uint16_t vlan_id,
                                      uint8_t tcp_flags, uint16_t port_id, const uint8_t *src_mac,
                                      const uint8_t *dst_mac)
{
    struct rte_mbuf *m = rte_pktmbuf_alloc(g_pool);
    assert_non_null(m);

    uint16_t l2_len = vlan_id != 0U ? 18U : 14U;
    uint16_t l3_len = 20U;
    uint16_t l4_len = (proto == IPPROTO_TCP) ? 20U : 8U;
    uint16_t total_len = (uint16_t)(l2_len + l3_len + l4_len + 4U);
    uint8_t *buf = (uint8_t *)rte_pktmbuf_append(m, total_len);
    if (buf == NULL) {
        rte_pktmbuf_free(m);
        assert_non_null(buf);
        return NULL;
    }
    memset(buf, 0, total_len);

    if (dst_mac != NULL) {
        memcpy(buf, dst_mac, 6U);
    } else {
        buf[0] = 0x02U;
        buf[5] = 0x01U;
    }
    if (src_mac != NULL) {
        memcpy(buf + 6U, src_mac, 6U);
    } else {
        buf[6] = 0x02U;
        buf[11] = 0x02U;
    }

    uint16_t off = 12U;
    if (vlan_id != 0U) {
        uint16_t tpid = rte_cpu_to_be_16(RTE_ETHER_TYPE_VLAN);
        uint16_t tci = rte_cpu_to_be_16(vlan_id & 0x0FFFU);
        memcpy(buf + off, &tpid, 2U);
        memcpy(buf + off + 2U, &tci, 2U);
        off += 4U;
    }
    uint16_t etype = rte_cpu_to_be_16(RTE_ETHER_TYPE_IPV4);
    memcpy(buf + off, &etype, 2U);
    off += 2U;

    struct rte_ipv4_hdr *ip = (struct rte_ipv4_hdr *)(buf + off);
    ip->version_ihl = 0x45U;
    ip->total_length = rte_cpu_to_be_16((uint16_t)(l3_len + l4_len + 4U));
    ip->time_to_live = 64U;
    ip->next_proto_id = proto;
    ip->src_addr = rte_cpu_to_be_32(src_ip_host);
    ip->dst_addr = rte_cpu_to_be_32(dst_ip_host);
    off += l3_len;

    if (proto == IPPROTO_TCP) {
        struct rte_tcp_hdr *tcp = (struct rte_tcp_hdr *)(buf + off);
        tcp->src_port = rte_cpu_to_be_16(sport);
        tcp->dst_port = rte_cpu_to_be_16(dport);
        tcp->data_off = 0x50U;
        tcp->tcp_flags = tcp_flags;
    } else if (proto == IPPROTO_UDP) {
        struct rte_udp_hdr *udp = (struct rte_udp_hdr *)(buf + off);
        udp->src_port = rte_cpu_to_be_16(sport);
        udp->dst_port = rte_cpu_to_be_16(dport);
        udp->dgram_len = rte_cpu_to_be_16((uint16_t)(l4_len + 4U));
    }

    struct pkt_meta *meta = pkt_meta_from_mbuf(m);
    pkt_meta_init(meta);
    meta->port_id = port_id;
    assert_int_equal(dp_decode_packet(m, meta, NULL), DP_DECODE_OK);
    return m;
}

static struct rte_mbuf *make_ipv6_pkt(const uint8_t src_ip[16], const uint8_t dst_ip[16],
                                      uint8_t proto, uint16_t sport, uint16_t dport,
                                      uint8_t tcp_flags)
{
    struct rte_mbuf *m = rte_pktmbuf_alloc(g_pool);
    assert_non_null(m);

    uint16_t l2_len = 14U;
    uint16_t l3_len = 40U;
    uint16_t l4_len = (proto == IPPROTO_TCP) ? 20U : 8U;
    uint16_t total_len = (uint16_t)(l2_len + l3_len + l4_len + 4U);
    uint8_t *buf = (uint8_t *)rte_pktmbuf_append(m, total_len);
    if (buf == NULL) {
        rte_pktmbuf_free(m);
        assert_non_null(buf);
        return NULL;
    }
    memset(buf, 0, total_len);

    buf[0] = 0x02U;
    buf[5] = 0x11U;
    buf[6] = 0x02U;
    buf[11] = 0x22U;
    uint16_t etype = rte_cpu_to_be_16(RTE_ETHER_TYPE_IPV6);
    memcpy(buf + 12U, &etype, 2U);

    struct rte_ipv6_hdr *ip6 = (struct rte_ipv6_hdr *)(buf + l2_len);
    ip6->vtc_flow = rte_cpu_to_be_32(6U << 28);
    ip6->payload_len = rte_cpu_to_be_16((uint16_t)(l4_len + 4U));
    ip6->proto = proto;
    ip6->hop_limits = 64U;
    memcpy(ip6->src_addr.a, src_ip, 16U);
    memcpy(ip6->dst_addr.a, dst_ip, 16U);

    uint8_t *l4 = buf + l2_len + l3_len;
    if (proto == IPPROTO_TCP) {
        struct rte_tcp_hdr *tcp = (struct rte_tcp_hdr *)l4;
        tcp->src_port = rte_cpu_to_be_16(sport);
        tcp->dst_port = rte_cpu_to_be_16(dport);
        tcp->data_off = 0x50U;
        tcp->tcp_flags = tcp_flags;
    } else if (proto == IPPROTO_UDP) {
        struct rte_udp_hdr *udp = (struct rte_udp_hdr *)l4;
        udp->src_port = rte_cpu_to_be_16(sport);
        udp->dst_port = rte_cpu_to_be_16(dport);
        udp->dgram_len = rte_cpu_to_be_16((uint16_t)(l4_len + 4U));
    }

    struct pkt_meta *meta = pkt_meta_from_mbuf(m);
    pkt_meta_init(meta);
    assert_int_equal(dp_decode_packet(m, meta, NULL), DP_DECODE_OK);
    return m;
}

static void test_acl_ipv4_ipv6_fields(void **state)
{
    (void)state;
    struct dp_filter_rule rules[6];
    for (unsigned int i = 0U; i < 6U; ++i) {
        dp_filter_rule_init(&rules[i]);
    }

    /* 规则 1：IPv4 CIDR + 端口范围 + VLAN + TCP SYN 丢弃。 */
    rules[0].rule_id = 101U;
    rules[0].priority = 200U;
    rules[0].action = DP_FILTER_ACT_DROP;
    rules[0].proto = IPPROTO_TCP;
    rules[0].proto_mask = 0xFFU;
    rules[0].addr.ipv4.src_ip = 0x0A010000U;
    rules[0].addr.ipv4.src_prefix = 16U;
    rules[0].addr.ipv4.dst_ip = 0xC0A80100U;
    rules[0].addr.ipv4.dst_prefix = 24U;
    rules[0].src_port_min = 1024U;
    rules[0].src_port_max = 65535U;
    rules[0].dst_port_min = 80U;
    rules[0].dst_port_max = 443U;
    rules[0].vlan_id = 100U;
    rules[0].vlan_mask = 0x0FFFU;
    rules[0].tcp_flags = 0x02U;
    rules[0].tcp_flags_mask = 0x02U;

    /* 规则 2：同网段低优先级检测并存储，验证高优先级规则 1 胜出。 */
    rules[1].rule_id = 102U;
    rules[1].priority = 100U;
    rules[1].action = DP_FILTER_ACT_DETECT_STORE;
    rules[1].proto = IPPROTO_TCP;
    rules[1].proto_mask = 0xFFU;
    rules[1].addr.ipv4.src_ip = 0x0A010000U;
    rules[1].addr.ipv4.src_prefix = 16U;

    /* 规则 3：白名单仅统计（按端口 ID + UDP 53）。 */
    rules[2].rule_id = 103U;
    rules[2].priority = 150U;
    rules[2].action = DP_FILTER_ACT_STATS_ONLY;
    rules[2].proto = IPPROTO_UDP;
    rules[2].proto_mask = 0xFFU;
    rules[2].dst_port_min = 53U;
    rules[2].dst_port_max = 53U;
    rules[2].port_id = 2U;
    rules[2].port_mask = 0xFFU;

    /* 规则 4：MAC 掩码过滤。 */
    rules[3].rule_id = 104U;
    rules[3].priority = 180U;
    rules[3].action = DP_FILTER_ACT_DROP;
    rules[3].proto = IPPROTO_UDP;
    rules[3].proto_mask = 0xFFU;
    rules[3].dst_port_min = 9999U;
    rules[3].dst_port_max = 9999U;
    rules[3].has_src_mac = true;
    const uint8_t target_mac[6] = {0xAAU, 0xBBU, 0xCCU, 0xDDU, 0xEEU, 0xFFU};
    memcpy(rules[3].src_mac, target_mac, 6U);
    memset(rules[3].src_mac_mask, 0xFF, 6U);

    /* 规则 5：IPv6 前缀 + 端口范围检测并存储。 */
    rules[4].rule_id = 201U;
    rules[4].priority = 120U;
    rules[4].action = DP_FILTER_ACT_DETECT_STORE;
    rules[4].ip_version = 6U;
    rules[4].proto = IPPROTO_TCP;
    rules[4].proto_mask = 0xFFU;
    assert_int_equal(inet_pton(AF_INET6, "2001:db8:1::", rules[4].addr.ipv6.src_ip), 1);
    rules[4].addr.ipv6.src_prefix = 48U;
    rules[4].dst_port_min = 8000U;
    rules[4].dst_port_max = 8080U;

    /* 规则 6：IPv6 丢弃。 */
    rules[5].rule_id = 202U;
    rules[5].priority = 250U;
    rules[5].action = DP_FILTER_ACT_DROP;
    rules[5].ip_version = 6U;
    rules[5].proto = IPPROTO_UDP;
    rules[5].proto_mask = 0xFFU;
    assert_int_equal(inet_pton(AF_INET6, "2001:db8:2::1", rules[5].addr.ipv6.dst_ip), 1);
    rules[5].addr.ipv6.dst_prefix = 128U;

    struct dp_filter_ruleset_spec spec = {
        .acl_rules = rules,
        .acl_rule_count = 6U,
        .default_action = DP_FILTER_ACT_DETECT,
        .elephant_bytes_threshold = DP_FILTER_ELEPHANT_DEFAULT_BYTES,
        .socket_id = SOCKET_ID_ANY,
    };
    char err[128] = {0};
    struct dp_filter_ruleset *rs = dp_filter_ruleset_build(&spec, 1U, err, sizeof(err));
    assert_non_null(rs);

    struct dp_filter_manager mgr;
    assert_true(dp_filter_manager_init(&mgr, 4U));
    assert_true(dp_filter_manager_swap(&mgr, rs, NULL, err, sizeof(err)));

    struct dp_filter_worker worker;
    assert_true(dp_filter_worker_init(&worker, &mgr, 0U, DP_FILTER_STAGE_NONE, NULL));
    struct dp_stage_ctx ctx = {.user_data = &worker};

    uint8_t v6_src[16], v6_dst1[16], v6_dst2[16];
    assert_int_equal(inet_pton(AF_INET6, "2001:db8:1::42", v6_src), 1);
    assert_int_equal(inet_pton(AF_INET6, "2001:db8:9::1", v6_dst1), 1);
    assert_int_equal(inet_pton(AF_INET6, "2001:db8:2::1", v6_dst2), 1);
    const uint8_t other_mac[6] = {0x00U, 0x11U, 0x22U, 0x33U, 0x44U, 0x55U};

    struct rte_mbuf *pkts[7];
    pkts[0] = make_ipv4_pkt(0x0A010203U, 0xC0A8010AU, IPPROTO_TCP, 12345U, 443U, 100U, 0x02U, 0U,
                            NULL, NULL);
    pkts[1] = make_ipv4_pkt(0x0A010203U, 0xC0A8010AU, IPPROTO_TCP, 12345U, 443U, 100U, 0x10U, 0U,
                            NULL, NULL);
    pkts[2] =
        make_ipv4_pkt(0x0B000001U, 0x08080808U, IPPROTO_UDP, 5555U, 53U, 0U, 0U, 2U, NULL, NULL);
    pkts[3] = make_ipv4_pkt(0x0B000001U, 0x08080808U, IPPROTO_UDP, 5555U, 9999U, 0U, 0U, 0U,
                            target_mac, NULL);
    pkts[4] = make_ipv4_pkt(0x0B000001U, 0x08080808U, IPPROTO_UDP, 5555U, 9999U, 0U, 0U, 0U,
                            other_mac, NULL);
    pkts[5] = make_ipv6_pkt(v6_src, v6_dst1, IPPROTO_TCP, 40000U, 8042U, 0x02U);
    pkts[6] = make_ipv6_pkt(v6_src, v6_dst2, IPPROTO_UDP, 40000U, 53U, 0U);

    uint8_t next[7];
    assert_int_equal(dp_filter_stage.process(&ctx, pkts, 7U, next), 7U);

    struct dp_filter_pkt_decision dec;
    /* pkt 0: 命中规则 101 DROP */
    assert_int_equal(next[0], DP_NEXT_DROP);
    dp_filter_meta_get(pkt_meta_from_mbuf(pkts[0]), &dec);
    assert_int_equal(dec.matched_rule_id, 101U);
    assert_int_equal(dec.action, DP_FILTER_ACT_DROP);
    assert_int_equal(pkt_meta_from_mbuf(pkts[0])->drop_reason, DP_FILTER_DROP_REASON_ACL);

    /* pkt 1: 非 SYN，命中低优先级规则 102 DETECT_STORE 并置 PCAP_CANDIDATE */
    assert_int_equal(next[1], DP_NEXT_CONTINUE);
    dp_filter_meta_get(pkt_meta_from_mbuf(pkts[1]), &dec);
    assert_int_equal(dec.matched_rule_id, 102U);
    assert_int_equal(dec.action, DP_FILTER_ACT_DETECT_STORE);
    assert_true((pkt_meta_from_mbuf(pkts[1])->flags & PKT_META_F_PCAP_CANDIDATE) != 0U);

    /* pkt 2: 命中规则 103 STATS_ONLY */
    assert_int_equal(next[2], DP_NEXT_CONTINUE);
    dp_filter_meta_get(pkt_meta_from_mbuf(pkts[2]), &dec);
    assert_int_equal(dec.matched_rule_id, 103U);
    assert_int_equal(dec.action, DP_FILTER_ACT_STATS_ONLY);

    /* pkt 3: 命中规则 104 MAC 匹配 DROP */
    assert_int_equal(next[3], DP_NEXT_DROP);
    dp_filter_meta_get(pkt_meta_from_mbuf(pkts[3]), &dec);
    assert_int_equal(dec.matched_rule_id, 104U);

    /* pkt 4: MAC 不匹配，走默认 DETECT */
    assert_int_equal(next[4], DP_NEXT_CONTINUE);
    dp_filter_meta_get(pkt_meta_from_mbuf(pkts[4]), &dec);
    assert_int_equal(dec.match_source, DP_FILTER_SRC_DEFAULT);
    assert_int_equal(dec.action, DP_FILTER_ACT_DETECT);

    /* pkt 5: 命中 IPv6 规则 201 DETECT_STORE */
    assert_int_equal(next[5], DP_NEXT_CONTINUE);
    dp_filter_meta_get(pkt_meta_from_mbuf(pkts[5]), &dec);
    assert_int_equal(dec.matched_rule_id, 201U);
    assert_int_equal(dec.action, DP_FILTER_ACT_DETECT_STORE);

    /* pkt 6: 命中 IPv6 规则 202 DROP */
    assert_int_equal(next[6], DP_NEXT_DROP);
    dp_filter_meta_get(pkt_meta_from_mbuf(pkts[6]), &dec);
    assert_int_equal(dec.matched_rule_id, 202U);

    for (unsigned int i = 0U; i < 7U; ++i) {
        rte_pktmbuf_free(pkts[i]);
    }
    dp_filter_manager_destroy(&mgr);
}

static void test_acl_64k_and_hot_reload(void **state)
{
    (void)state;
    const uint32_t total = 64000U;
    const uint32_t v4_num = 48000U;
    struct dp_filter_rule *rules = calloc(total, sizeof(*rules));
    assert_non_null(rules);

    for (uint32_t i = 0U; i < total; ++i) {
        dp_filter_rule_init(&rules[i]);
        rules[i].rule_id = i + 1U;
        rules[i].priority = (i % 1000U) + 1U;
        rules[i].action = (enum dp_filter_action)(i % DP_FILTER_ACT_COUNT);
        rules[i].proto = (i % 2U == 0U) ? IPPROTO_TCP : IPPROTO_UDP;
        rules[i].proto_mask = 0xFFU;
        if (i < v4_num) {
            rules[i].ip_version = 4U;
            rules[i].addr.ipv4.src_ip = 0x0A000000U | i;
            rules[i].addr.ipv4.src_prefix = 32U;
            rules[i].addr.ipv4.dst_ip = 0xC0A80000U | (i & 0xFFFFU);
            rules[i].addr.ipv4.dst_prefix = 32U;
            rules[i].dst_port_min = (uint16_t)(1000U + (i % 50000U));
            rules[i].dst_port_max = rules[i].dst_port_min;
        } else {
            uint32_t k = i - v4_num;
            rules[i].ip_version = 6U;
            rules[i].addr.ipv6.src_ip[0] = 0x20U;
            rules[i].addr.ipv6.src_ip[1] = 0x01U;
            rules[i].addr.ipv6.src_ip[14] = (uint8_t)((k >> 8) & 0xFFU);
            rules[i].addr.ipv6.src_ip[15] = (uint8_t)(k & 0xFFU);
            rules[i].addr.ipv6.src_prefix = 128U;
            rules[i].addr.ipv6.dst_ip[0] = 0x20U;
            rules[i].addr.ipv6.dst_ip[1] = 0x02U;
            rules[i].addr.ipv6.dst_ip[14] = (uint8_t)((k >> 8) & 0xFFU);
            rules[i].addr.ipv6.dst_ip[15] = (uint8_t)(k & 0xFFU);
            rules[i].addr.ipv6.dst_prefix = 128U;
        }
    }

    struct dp_filter_ruleset_spec spec = {
        .acl_rules = rules,
        .acl_rule_count = total,
        .default_action = DP_FILTER_ACT_DETECT,
        .elephant_bytes_threshold = 0U,
        .socket_id = SOCKET_ID_ANY,
    };

    char err[128] = {0};
    uint64_t t0 = now_ns();
    struct dp_filter_ruleset *rs1 = dp_filter_ruleset_build(&spec, 1U, err, sizeof(err));
    uint64_t t1 = now_ns();
    assert_non_null(rs1);
    assert_int_equal(rs1->v4_count, v4_num);
    assert_int_equal(rs1->v6_count, total - v4_num);

    struct dp_filter_manager mgr;
    assert_true(dp_filter_manager_init(&mgr, 2U));
    uint64_t swap1_ns = 0U;
    assert_true(dp_filter_manager_swap(&mgr, rs1, &swap1_ns, err, sizeof(err)));

    struct dp_filter_worker worker;
    assert_true(dp_filter_worker_init(&worker, &mgr, 0U, DP_FILTER_STAGE_NONE, NULL));
    struct dp_stage_ctx ctx = {.user_data = &worker};

    /* 抽样验证首、中、尾 IPv4 与 IPv6 规则匹配正确。 */
    const uint32_t sample_v4[4] = {0U, 12345U, 33333U, v4_num - 1U};
    for (unsigned int s = 0U; s < 4U; ++s) {
        uint32_t idx = sample_v4[s];
        struct rte_mbuf *m = make_ipv4_pkt(rules[idx].addr.ipv4.src_ip, rules[idx].addr.ipv4.dst_ip,
                                           rules[idx].proto, 20000U, rules[idx].dst_port_min, 0U,
                                           0U, 0U, NULL, NULL);
        uint8_t next = 0U;
        assert_int_equal(dp_filter_stage.process(&ctx, &m, 1U, &next), 1U);
        struct dp_filter_pkt_decision dec;
        dp_filter_meta_get(pkt_meta_from_mbuf(m), &dec);
        assert_int_equal(dec.matched_rule_id, rules[idx].rule_id);
        assert_int_equal(dec.action, (uint8_t)rules[idx].action);
        rte_pktmbuf_free(m);
    }
    const uint32_t sample_v6[3] = {v4_num, v4_num + 7777U, total - 1U};
    for (unsigned int s = 0U; s < 3U; ++s) {
        uint32_t idx = sample_v6[s];
        struct rte_mbuf *m = make_ipv6_pkt(rules[idx].addr.ipv6.src_ip, rules[idx].addr.ipv6.dst_ip,
                                           rules[idx].proto, 1234U, 5678U, 0U);
        uint8_t next = 0U;
        assert_int_equal(dp_filter_stage.process(&ctx, &m, 1U, &next), 1U);
        struct dp_filter_pkt_decision dec;
        dp_filter_meta_get(pkt_meta_from_mbuf(m), &dec);
        assert_int_equal(dec.matched_rule_id, rules[idx].rule_id);
        assert_int_equal(dec.action, (uint8_t)rules[idx].action);
        rte_pktmbuf_free(m);
    }

    /* 热更新第 2 版 64K 规则：翻转动作，验证构建 + 切换总耗时 <= 5 秒（DP-FLT-07）。 */
    for (uint32_t i = 0U; i < total; ++i) {
        rules[i].action =
            (rules[i].action == DP_FILTER_ACT_DROP) ? DP_FILTER_ACT_STATS_ONLY : DP_FILTER_ACT_DROP;
    }
    uint64_t reload_t0 = now_ns();
    struct dp_filter_ruleset *rs2 = dp_filter_ruleset_build(&spec, 2U, err, sizeof(err));
    assert_non_null(rs2);
    uint64_t swap2_ns = 0U;
    assert_true(dp_filter_manager_swap(&mgr, rs2, &swap2_ns, err, sizeof(err)));
    uint64_t reload_elapsed_ns = now_ns() - reload_t0;

    printf("64K ACL build=%.2f ms, hot-reload(build+swap)=%.2f ms, swap=%.3f ms\n",
           (double)(t1 - t0) / 1e6, (double)reload_elapsed_ns / 1e6, (double)swap2_ns / 1e6);
#if !defined(__SANITIZE_ADDRESS__)
    assert_true(reload_elapsed_ns <= UINT64_C(5000000000));
#endif

    /* 验证新规则已生效且旧规则已回收。 */
    assert_int_equal(mgr.reclaimed_count, 1U);
    struct rte_mbuf *m2 =
        make_ipv4_pkt(rules[0].addr.ipv4.src_ip, rules[0].addr.ipv4.dst_ip, rules[0].proto, 20000U,
                      rules[0].dst_port_min, 0U, 0U, 0U, NULL, NULL);
    uint8_t next2 = 0U;
    assert_int_equal(dp_filter_stage.process(&ctx, &m2, 1U, &next2), 1U);
    struct dp_filter_pkt_decision dec2;
    dp_filter_meta_get(pkt_meta_from_mbuf(m2), &dec2);
    assert_int_equal(dec2.action, (uint8_t)rules[0].action);
    rte_pktmbuf_free(m2);

    dp_filter_manager_destroy(&mgr);
    free(rules);
}

struct rcu_reader_arg {
    struct dp_filter_manager *mgr;
    uint16_t slot;
    _Atomic bool *stop;
    uint64_t processed;
};

static void *rcu_reader_thread(void *arg)
{
    struct rcu_reader_arg *a = arg;
    struct dp_filter_worker worker;
    if (!dp_filter_worker_init(&worker, a->mgr, a->slot, DP_FILTER_STAGE_NONE, NULL)) {
        return NULL;
    }
    struct dp_stage_ctx ctx = {.user_data = &worker};
    struct rte_mbuf *m =
        make_ipv4_pkt(0x0A000001U, 0x0A000002U, IPPROTO_TCP, 1000U, 80U, 0U, 0x02U, 0U, NULL, NULL);
    while (!atomic_load_explicit(a->stop, memory_order_acquire)) {
        uint8_t next = 0U;
        if (dp_filter_stage.process(&ctx, &m, 1U, &next) == 1U) {
            a->processed++;
        }
    }
    rte_pktmbuf_free(m);
    return NULL;
}

static void test_rcu_concurrent_hot_reload(void **state)
{
    (void)state;
    struct dp_filter_manager mgr;
    assert_true(dp_filter_manager_init(&mgr, 4U));

    struct dp_filter_rule rule;
    dp_filter_rule_init(&rule);
    rule.rule_id = 1U;
    rule.priority = 10U;
    rule.action = DP_FILTER_ACT_DETECT;
    rule.proto = IPPROTO_TCP;
    rule.proto_mask = 0xFFU;
    struct dp_filter_ruleset_spec spec = {
        .acl_rules = &rule,
        .acl_rule_count = 1U,
        .default_action = DP_FILTER_ACT_DETECT,
        .socket_id = SOCKET_ID_ANY,
    };
    char err[128] = {0};
    struct dp_filter_ruleset *init_rs = dp_filter_ruleset_build(&spec, 1U, err, sizeof(err));
    assert_non_null(init_rs);
    assert_true(dp_filter_manager_swap(&mgr, init_rs, NULL, err, sizeof(err)));

    _Atomic bool stop = false;
    struct rcu_reader_arg args[2] = {
        {.mgr = &mgr, .slot = 0U, .stop = &stop, .processed = 0U},
        {.mgr = &mgr, .slot = 1U, .stop = &stop, .processed = 0U},
    };
    pthread_t tids[2];
    assert_int_equal(pthread_create(&tids[0], NULL, rcu_reader_thread, &args[0]), 0);
    assert_int_equal(pthread_create(&tids[1], NULL, rcu_reader_thread, &args[1]), 0);

    for (uint64_t ver = 2U; ver <= 21U; ++ver) {
        rule.action = (ver % 2U == 0U) ? DP_FILTER_ACT_STATS_ONLY : DP_FILTER_ACT_DETECT_STORE;
        struct dp_filter_ruleset *rs = dp_filter_ruleset_build(&spec, ver, err, sizeof(err));
        assert_non_null(rs);
        bool swapped = false;
        for (unsigned int retry = 0U; retry < 200U; ++retry) {
            if (dp_filter_manager_swap(&mgr, rs, NULL, err, sizeof(err))) {
                swapped = true;
                break;
            }
            struct timespec ts = {.tv_sec = 0, .tv_nsec = 1000000};
            nanosleep(&ts, NULL);
        }
        assert_true(swapped);
    }

    atomic_store_explicit(&stop, true, memory_order_release);
    assert_int_equal(pthread_join(tids[0], NULL), 0);
    assert_int_equal(pthread_join(tids[1], NULL), 0);
    (void)dp_filter_manager_reclaim(&mgr);

    assert_true(args[0].processed > 0U);
    assert_true(args[1].processed > 0U);
    assert_int_equal(mgr.swaps_succeeded, 21U);
    assert_int_equal(mgr.reclaimed_count, 20U);

    dp_filter_manager_destroy(&mgr);
}

static void test_bpf_compile_load_match(void **state)
{
    (void)state;
    struct dp_filter_bpf_rule bad = {.rule_id = 1U, .action = DP_FILTER_ACT_DROP};
    snprintf(bad.expr, sizeof(bad.expr), "not a valid bpf expression !!!");
    struct dp_filter_bpf_bytecode bc;
    char err[128] = {0};
    assert_false(dp_filter_bpf_compile(&bad, &bc, err, sizeof(err)));

    struct dp_filter_bpf_rule bpf_rules[2];
    memset(bpf_rules, 0, sizeof(bpf_rules));
    bpf_rules[0].rule_id = 5001U;
    bpf_rules[0].action = DP_FILTER_ACT_DROP;
    snprintf(bpf_rules[0].expr, sizeof(bpf_rules[0].expr), "tcp and dst port 23");

    bpf_rules[1].rule_id = 5002U;
    bpf_rules[1].action = DP_FILTER_ACT_STATS_ONLY;
    snprintf(bpf_rules[1].expr, sizeof(bpf_rules[1].expr), "udp and dst port 53");

    struct dp_filter_ruleset_spec spec = {
        .bpf_rules = bpf_rules,
        .bpf_rule_count = 2U,
        .default_action = DP_FILTER_ACT_DETECT,
        .socket_id = SOCKET_ID_ANY,
    };
    struct dp_filter_ruleset *rs = dp_filter_ruleset_build(&spec, 1U, err, sizeof(err));
    assert_non_null(rs);
    assert_int_equal(rs->bpf_count, 2U);

    struct dp_filter_manager mgr;
    assert_true(dp_filter_manager_init(&mgr, 2U));
    assert_true(dp_filter_manager_swap(&mgr, rs, NULL, err, sizeof(err)));

    struct dp_filter_worker worker;
    assert_true(dp_filter_worker_init(&worker, &mgr, 0U, DP_FILTER_STAGE_NONE, NULL));
    struct dp_stage_ctx ctx = {.user_data = &worker};

    struct rte_mbuf *pkts[3];
    pkts[0] = make_ipv4_pkt(0x0A000001U, 0x0A000002U, IPPROTO_TCP, 12345U, 23U, 0U, 0x02U, 0U, NULL,
                            NULL);
    pkts[1] =
        make_ipv4_pkt(0x0A000001U, 0x0A000002U, IPPROTO_UDP, 12345U, 53U, 0U, 0U, 0U, NULL, NULL);
    pkts[2] = make_ipv4_pkt(0x0A000001U, 0x0A000002U, IPPROTO_TCP, 12345U, 443U, 0U, 0x02U, 0U,
                            NULL, NULL);

    uint8_t next[3];
    assert_int_equal(dp_filter_stage.process(&ctx, pkts, 3U, next), 3U);

    struct dp_filter_pkt_decision dec;
    assert_int_equal(next[0], DP_NEXT_DROP);
    dp_filter_meta_get(pkt_meta_from_mbuf(pkts[0]), &dec);
    assert_int_equal(dec.matched_rule_id, 5001U);
    assert_int_equal(dec.match_source, DP_FILTER_SRC_BPF);

    assert_int_equal(next[1], DP_NEXT_CONTINUE);
    dp_filter_meta_get(pkt_meta_from_mbuf(pkts[1]), &dec);
    assert_int_equal(dec.matched_rule_id, 5002U);
    assert_int_equal(dec.action, DP_FILTER_ACT_STATS_ONLY);

    assert_int_equal(next[2], DP_NEXT_CONTINUE);
    dp_filter_meta_get(pkt_meta_from_mbuf(pkts[2]), &dec);
    assert_int_equal(dec.match_source, DP_FILTER_SRC_DEFAULT);

    for (unsigned int i = 0U; i < 3U; ++i) {
        rte_pktmbuf_free(pkts[i]);
    }
    dp_filter_manager_destroy(&mgr);
}

static int g_mock_allow_v6 = 1;
static int g_mock_fail_create = 0;
static uintptr_t g_mock_handle_seq = 1U;

static int mock_validate_ok(uint16_t port_id, const struct rte_flow_attr *attr,
                            const struct rte_flow_item pattern[],
                            const struct rte_flow_action actions[], struct rte_flow_error *error)
{
    (void)port_id;
    (void)attr;
    (void)actions;
    (void)error;
    for (unsigned int i = 0U; pattern[i].type != RTE_FLOW_ITEM_TYPE_END; ++i) {
        if (pattern[i].type == RTE_FLOW_ITEM_TYPE_IPV6 && !g_mock_allow_v6) {
            return -1;
        }
    }
    return 0;
}

static int mock_validate_fail(uint16_t port_id, const struct rte_flow_attr *attr,
                              const struct rte_flow_item pattern[],
                              const struct rte_flow_action actions[], struct rte_flow_error *error)
{
    (void)port_id;
    (void)attr;
    (void)pattern;
    (void)actions;
    (void)error;
    return -1;
}

static struct rte_flow *mock_create(uint16_t port_id, const struct rte_flow_attr *attr,
                                    const struct rte_flow_item pattern[],
                                    const struct rte_flow_action actions[],
                                    struct rte_flow_error *error)
{
    (void)port_id;
    (void)attr;
    (void)pattern;
    (void)actions;
    (void)error;
    if (g_mock_fail_create) {
        return NULL;
    }
    return (struct rte_flow *)(g_mock_handle_seq++);
}

static int mock_destroy(uint16_t port_id, struct rte_flow *flow, struct rte_flow_error *error)
{
    (void)port_id;
    (void)flow;
    (void)error;
    return 0;
}

static int mock_flush(uint16_t port_id, struct rte_flow_error *error)
{
    (void)port_id;
    (void)error;
    return 0;
}

static void test_hw_offload_and_fallback(void **state)
{
    (void)state;
    struct dp_filter_hw_mgr hw;
    struct dp_filter_hw_ops unsupported_ops = {
        .validate = mock_validate_fail,
        .create = mock_create,
        .destroy = mock_destroy,
        .flush = mock_flush,
    };
    assert_false(dp_filter_hw_probe(&hw, 0U, &unsupported_ops));
    assert_false(hw.caps.supported);

    struct dp_filter_rule r;
    dp_filter_rule_init(&r);
    r.rule_id = 1U;
    r.action = DP_FILTER_ACT_DROP;
    r.proto = IPPROTO_TCP;
    r.proto_mask = 0xFFU;
    r.addr.ipv4.src_ip = 0x0A000001U;
    r.addr.ipv4.src_prefix = 32U;
    r.dst_port_min = 80U;
    r.dst_port_max = 80U;
    assert_int_equal(dp_filter_hw_install_rule(&hw, &r), DP_FILTER_HW_FALLBACK_SW);
    assert_int_equal(hw.hw_fallback_sw, 1U);

    g_mock_allow_v6 = 0;
    g_mock_fail_create = 0;
    struct dp_filter_hw_ops partial_ops = {
        .validate = mock_validate_ok,
        .create = mock_create,
        .destroy = mock_destroy,
        .flush = mock_flush,
    };
    assert_true(dp_filter_hw_probe(&hw, 0U, &partial_ops));
    assert_true(hw.caps.supports_ipv4);
    assert_false(hw.caps.supports_ipv6);
    assert_int_equal(dp_filter_hw_install_rule(&hw, &r), DP_FILTER_HW_OK);
    assert_int_equal(hw.active_count, 1U);

    /* 端口范围规则自动退回软件。 */
    r.rule_id = 2U;
    r.dst_port_min = 80U;
    r.dst_port_max = 443U;
    assert_int_equal(dp_filter_hw_install_rule(&hw, &r), DP_FILTER_HW_FALLBACK_SW);

    /* 大象流下沉与删除。 */
    struct pkt_flow_key key;
    memset(&key, 0, sizeof(key));
    key.ip_version = 4U;
    key.l4_proto = IPPROTO_TCP;
    key.address.ipv4.src = rte_cpu_to_be_32(0x0A000001U);
    key.address.ipv4.dst = rte_cpu_to_be_32(0x0A000002U);
    key.src_port = rte_cpu_to_be_16(12345U);
    key.dst_port = rte_cpu_to_be_16(443U);
    assert_int_equal(dp_filter_hw_offload_elephant(&hw, 9001U, &key), DP_FILTER_HW_OK);
    assert_int_equal(hw.active_count, 2U);
    assert_true(dp_filter_hw_remove_rule(&hw, 9001U));
    assert_int_equal(hw.active_count, 1U);

    /* 模拟 create 失败自动退回软件。 */
    g_mock_fail_create = 1;
    r.rule_id = 3U;
    r.dst_port_min = 80U;
    r.dst_port_max = 80U;
    assert_int_equal(dp_filter_hw_install_rule(&hw, &r), DP_FILTER_HW_FALLBACK_SW);

    dp_filter_hw_flush(&hw);
    assert_int_equal(hw.active_count, 0U);
}

static void test_whitelist_and_elephant_bypass(void **state)
{
    (void)state;
    struct dp_filter_rule wl;
    dp_filter_rule_init(&wl);
    wl.rule_id = 77U;
    wl.priority = 100U;
    wl.action = DP_FILTER_ACT_STATS_ONLY;
    wl.proto = IPPROTO_UDP;
    wl.proto_mask = 0xFFU;

    struct dp_filter_ruleset_spec spec = {
        .acl_rules = &wl,
        .acl_rule_count = 1U,
        .default_action = DP_FILTER_ACT_DETECT,
        .elephant_bytes_threshold = 1048576U,
        .socket_id = SOCKET_ID_ANY,
    };
    char err[128] = {0};
    struct dp_filter_ruleset *rs = dp_filter_ruleset_build(&spec, 1U, err, sizeof(err));
    assert_non_null(rs);

    struct dp_filter_manager mgr;
    assert_true(dp_filter_manager_init(&mgr, 2U));
    assert_true(dp_filter_manager_swap(&mgr, rs, NULL, err, sizeof(err)));

    struct dp_filter_elephant_ring ring;
    dp_filter_elephant_ring_init(&ring);

    /* 配置 stats_only 跳转到阶段 2（跳过阶段 1 检测）。 */
    struct dp_filter_worker worker;
    assert_true(dp_filter_worker_init(&worker, &mgr, 0U, 2U, &ring));
    struct dp_stage_ctx ctx = {.user_data = &worker};

    struct dp_flow small_flow;
    struct dp_flow large_flow;
    dp_flow_init(&small_flow, 1U, 1001U);
    dp_flow_init(&large_flow, 2U, 1002U);
    assert_true(dp_flow_counter48_add(small_flow.cl0.bytes[0], 500000U));
    assert_true(dp_flow_counter48_add(large_flow.cl0.bytes[0], 600000U));
    assert_true(dp_flow_counter48_add(large_flow.cl0.bytes[1], 500000U));

    struct rte_mbuf *pkts[3];
    pkts[0] =
        make_ipv4_pkt(0x0A000001U, 0x0A000002U, IPPROTO_UDP, 1000U, 2000U, 0U, 0U, 0U, NULL, NULL);
    pkts[1] = make_ipv4_pkt(0x0A000001U, 0x0A000002U, IPPROTO_TCP, 1000U, 443U, 0U, 0x10U, 0U, NULL,
                            NULL);
    pkts[2] = make_ipv4_pkt(0x0A000001U, 0x0A000003U, IPPROTO_TCP, 1001U, 443U, 0U, 0x10U, 0U, NULL,
                            NULL);
    pkt_meta_from_mbuf(pkts[1])->flow = &small_flow;
    pkt_meta_from_mbuf(pkts[2])->flow = &large_flow;

    uint8_t next[3];
    assert_int_equal(dp_filter_stage.process(&ctx, pkts, 3U, next), 3U);

    assert_int_equal(next[0], DP_NEXT_STAGE(2U));
    assert_int_equal(next[1], DP_NEXT_CONTINUE);
    assert_int_equal(next[2], DP_NEXT_STAGE(2U));

    /* 验证未修改 dp_flow 归属字段。 */
    assert_int_equal(large_flow.cl0.flags, 0U);

    struct dp_filter_elephant_candidate cand;
    assert_true(dp_filter_elephant_ring_pop(&ring, &cand));
    assert_int_equal(cand.total_bytes, 1100000U);
    assert_false(dp_filter_elephant_ring_pop(&ring, &cand));
    assert_int_equal(worker.counters.whitelist_bypasses, 1U);
    assert_int_equal(worker.counters.elephant_bypasses, 1U);

    for (unsigned int i = 0U; i < 3U; ++i) {
        rte_pktmbuf_free(pkts[i]);
    }
    dp_filter_manager_destroy(&mgr);
}

static void test_imbalance_monitor(void **state)
{
    (void)state;
    struct dp_filter_imbalance_report rep;

    const uint64_t balanced[4] = {1000U, 950U, 900U, 800U};
    assert_true(dp_filter_imbalance_check(balanced, 4U, DP_FILTER_IMBALANCE_DEFAULT_PCT, &rep));
    assert_false(rep.imbalanced);
    assert_int_equal(rep.diff_pct, 20U);

    const uint64_t skewed[4] = {1000U, 950U, 850U, 600U};
    assert_true(dp_filter_imbalance_check(skewed, 4U, DP_FILTER_IMBALANCE_DEFAULT_PCT, &rep));
    assert_true(rep.imbalanced);
    assert_int_equal(rep.diff_pct, 40U);
    assert_int_equal(rep.max_core, 0U);
    assert_int_equal(rep.min_core, 3U);

    const uint64_t zeros[2] = {0U, 0U};
    assert_true(dp_filter_imbalance_check(zeros, 2U, 30U, &rep));
    assert_false(rep.imbalanced);
}

static void test_rule_text_parser(void **state)
{
    (void)state;
    const char *text =
        "# sample filter rules\n"
        "default_action=detect\n"
        "elephant_bytes=2097152\n"
        "acl id=10 priority=100 action=drop proto=tcp src=10.0.0.0/8 dst=192.168.1.0/24 "
        "sport=1024:65535 dport=80-443 vlan=100 tcp_flags=0x02/0x02 hw=1\n"
        "acl id=20 priority=50 action=stats_only family=ipv6 proto=udp src=2001:db8::/32 "
        "dport=53 src_mac=aa:bb:cc:dd:ee:ff\n"
        "bpf id=30 action=drop expr=\"tcp and dst port 23\"\n";

    struct dp_filter_rule acl_buf[8];
    struct dp_filter_bpf_rule bpf_buf[4];
    struct dp_filter_parsed_rules parsed;
    dp_filter_parsed_rules_init(&parsed, acl_buf, 8U, bpf_buf, 4U);

    char err[128] = {0};
    assert_true(dp_filter_parse_text(text, strlen(text), &parsed, err, sizeof(err)));
    assert_int_equal(parsed.acl_count, 2U);
    assert_int_equal(parsed.bpf_count, 1U);
    assert_int_equal(parsed.elephant_bytes_threshold, 2097152U);
    assert_int_equal(parsed.acl_rules[0].rule_id, 10U);
    assert_int_equal(parsed.acl_rules[0].vlan_id, 100U);
    assert_true(parsed.acl_rules[0].offload_hw);
    assert_int_equal(parsed.acl_rules[1].ip_version, 6U);
    assert_true(parsed.acl_rules[1].has_src_mac);
    assert_string_equal(parsed.bpf_rules[0].expr, "tcp and dst port 23");

    const char *bad_text = "acl id=1 src=10.0.0.1/33\n";
    dp_filter_parsed_rules_init(&parsed, acl_buf, 8U, bpf_buf, 4U);
    assert_false(dp_filter_parse_text(bad_text, strlen(bad_text), &parsed, err, sizeof(err)));
}

/* 构造带显式 VLAN 0（802.1Q TCI=0）标签的 IPv4 TCP 报文。 */
static struct rte_mbuf *make_ipv4_vlan0_pkt(uint32_t src_ip_host, uint32_t dst_ip_host,
                                            uint16_t sport, uint16_t dport)
{
    struct rte_mbuf *m = make_ipv4_pkt(src_ip_host, dst_ip_host, IPPROTO_TCP, sport, dport, 1U,
                                       0x02U, 0U, NULL, NULL);
    uint8_t *buf = rte_pktmbuf_mtod(m, uint8_t *);
    /* 将 TCI 清零，使 802.1Q 标签保留但 VID=0。 */
    buf[14] = 0U;
    buf[15] = 0U;
    return m;
}

static void test_acl_review_regressions(void **state)
{
    (void)state;

    struct dp_filter_rule bad_rule;
    dp_filter_rule_init(&bad_rule);
    bad_rule.proto = IPPROTO_UDP;
    bad_rule.proto_mask = 0xFFU;
    bad_rule.tcp_flags = 0x00U;
    bad_rule.tcp_flags_mask = 0x02U;
    assert_false(dp_filter_rule_valid(&bad_rule));

    struct dp_filter_rule rules[7];
    /* 规则 1：高优先级带 MAC 约束（src_mac=aa:bb:cc:dd:ee:ff -> DROP）。 */
    dp_filter_rule_init(&rules[0]);
    rules[0].rule_id = 501U;
    rules[0].priority = 200U;
    rules[0].action = DP_FILTER_ACT_DROP;
    rules[0].addr.ipv4.src_ip = 0x0A010000U;
    rules[0].addr.ipv4.src_prefix = 16U;
    rules[0].has_src_mac = true;
    const uint8_t mac_a[6] = {0xAAU, 0xBBU, 0xCCU, 0xDDU, 0xEEU, 0xFFU};
    const uint8_t mac_b[6] = {0x11U, 0x22U, 0x33U, 0x44U, 0x55U, 0x66U};
    memcpy(rules[0].src_mac, mac_a, 6U);
    memset(rules[0].src_mac_mask, 0xFF, 6U);

    /* 规则 2：低优先级同子网无 MAC 约束（STATS_ONLY），MAC 不匹配时应命中此规则。 */
    dp_filter_rule_init(&rules[1]);
    rules[1].rule_id = 502U;
    rules[1].priority = 100U;
    rules[1].action = DP_FILTER_ACT_STATS_ONLY;
    rules[1].addr.ipv4.src_ip = 0x0A010000U;
    rules[1].addr.ipv4.src_prefix = 16U;

    /* 规则 3：vlan=0/0x0fff -> DROP，仅匹配带 VLAN 0 标签的帧，不匹配无标签帧。 */
    dp_filter_rule_init(&rules[2]);
    rules[2].rule_id = 503U;
    rules[2].priority = 150U;
    rules[2].action = DP_FILTER_ACT_DROP;
    rules[2].addr.ipv4.src_ip = 0x0A020000U;
    rules[2].addr.ipv4.src_prefix = 16U;
    rules[2].vlan_id = 0U;
    rules[2].vlan_mask = 0x0FFFU;

    /* 规则 4：未写 proto=tcp 的 tcp_flags=0x00/0x02 -> DROP，仅匹配非 SYN TCP，不匹配 UDP。 */
    dp_filter_rule_init(&rules[3]);
    rules[3].rule_id = 504U;
    rules[3].priority = 150U;
    rules[3].action = DP_FILTER_ACT_DROP;
    rules[3].addr.ipv4.src_ip = 0x0A030000U;
    rules[3].addr.ipv4.src_prefix = 16U;
    rules[3].tcp_flags = 0x00U;
    rules[3].tcp_flags_mask = 0x02U;

    /* 规则 5-7：同优先级 120 平局裁决：无 MAC(505) < 有 MAC(506) < 无 MAC(507)，
     * 即使 506 匹配 MAC，也必须确定性命中最早输入的 505。 */
    dp_filter_rule_init(&rules[4]);
    rules[4].rule_id = 505U;
    rules[4].priority = 120U;
    rules[4].action = DP_FILTER_ACT_DETECT_STORE;
    rules[4].addr.ipv4.src_ip = 0x0A040000U;
    rules[4].addr.ipv4.src_prefix = 16U;

    dp_filter_rule_init(&rules[5]);
    rules[5].rule_id = 506U;
    rules[5].priority = 120U;
    rules[5].action = DP_FILTER_ACT_DROP;
    rules[5].addr.ipv4.src_ip = 0x0A040000U;
    rules[5].addr.ipv4.src_prefix = 16U;
    rules[5].has_src_mac = true;
    memcpy(rules[5].src_mac, mac_a, 6U);
    memset(rules[5].src_mac_mask, 0xFF, 6U);

    dp_filter_rule_init(&rules[6]);
    rules[6].rule_id = 507U;
    rules[6].priority = 120U;
    rules[6].action = DP_FILTER_ACT_DETECT;
    rules[6].addr.ipv4.src_ip = 0x0A040000U;
    rules[6].addr.ipv4.src_prefix = 16U;

    struct dp_filter_ruleset_spec spec;
    memset(&spec, 0, sizeof(spec));
    spec.default_action = DP_FILTER_ACT_DETECT;
    spec.acl_rules = rules;
    spec.acl_rule_count = 7U;
    spec.socket_id = SOCKET_ID_ANY;

    char err[128] = {0};
    struct dp_filter_ruleset *rs = dp_filter_ruleset_build(&spec, 1U, err, sizeof(err));
    assert_non_null(rs);

    struct dp_filter_manager mgr;
    assert_true(dp_filter_manager_init(&mgr, 1U));
    assert_true(dp_filter_manager_swap(&mgr, rs, NULL, err, sizeof(err)));

    struct dp_filter_worker worker;
    assert_true(dp_filter_worker_init(&worker, &mgr, 0U, DP_FILTER_STAGE_NONE, NULL));
    struct dp_stage_ctx ctx = {.user_data = &worker};

    struct rte_mbuf *pkts[7];
    /* 0: MAC 命中规则 501 (DROP) */
    pkts[0] = make_ipv4_pkt(0x0A010001U, 0x0A090001U, IPPROTO_TCP, 1000U, 80U, 0U, 0x02U, 0U, mac_a,
                            NULL);
    /* 1: MAC 不匹配 501，应回退命中低优先级 502 (STATS_ONLY) */
    pkts[1] = make_ipv4_pkt(0x0A010001U, 0x0A090001U, IPPROTO_TCP, 1000U, 80U, 0U, 0x02U, 0U, mac_b,
                            NULL);
    /* 2: 带 VLAN 0 标签，应命中 503 (DROP) */
    pkts[2] = make_ipv4_vlan0_pkt(0x0A020001U, 0x0A090001U, 1000U, 80U);
    /* 3: 无 VLAN 标签，不应命中 503，走默认 DETECT */
    pkts[3] =
        make_ipv4_pkt(0x0A020001U, 0x0A090001U, IPPROTO_TCP, 1000U, 80U, 0U, 0x02U, 0U, NULL, NULL);
    /* 4: 非 SYN TCP（ACK=0x10），应命中 504 (DROP) */
    pkts[4] =
        make_ipv4_pkt(0x0A030001U, 0x0A090001U, IPPROTO_TCP, 1000U, 80U, 0U, 0x10U, 0U, NULL, NULL);
    /* 5: UDP 报文，不应命中 504，走默认 DETECT */
    pkts[5] =
        make_ipv4_pkt(0x0A030001U, 0x0A090001U, IPPROTO_UDP, 1000U, 53U, 0U, 0U, 0U, NULL, NULL);
    /* 6: 同优先级 120 平局，应确定性命中最早输入的无 MAC 规则 505 (DETECT_STORE) */
    pkts[6] = make_ipv4_pkt(0x0A040001U, 0x0A090001U, IPPROTO_TCP, 1000U, 80U, 0U, 0x02U, 0U, mac_a,
                            NULL);

    uint8_t next[7] = {0};
    assert_int_equal(dp_filter_stage.process(&ctx, pkts, 7U, next), 7U);

    struct dp_filter_pkt_decision dec;
    dp_filter_meta_get(pkt_meta_from_mbuf_const(pkts[0]), &dec);
    assert_int_equal(dec.matched_rule_id, 501U);
    assert_int_equal(dec.action, DP_FILTER_ACT_DROP);
    assert_int_equal(next[0], DP_NEXT_DROP);

    dp_filter_meta_get(pkt_meta_from_mbuf_const(pkts[1]), &dec);
    assert_int_equal(dec.matched_rule_id, 502U);
    assert_int_equal(dec.action, DP_FILTER_ACT_STATS_ONLY);
    assert_int_equal(next[1], DP_NEXT_CONTINUE);

    dp_filter_meta_get(pkt_meta_from_mbuf_const(pkts[2]), &dec);
    assert_int_equal(dec.matched_rule_id, 503U);
    assert_int_equal(dec.action, DP_FILTER_ACT_DROP);
    assert_int_equal(next[2], DP_NEXT_DROP);

    dp_filter_meta_get(pkt_meta_from_mbuf_const(pkts[3]), &dec);
    assert_int_equal(dec.match_source, DP_FILTER_SRC_DEFAULT);
    assert_int_equal(dec.action, DP_FILTER_ACT_DETECT);

    dp_filter_meta_get(pkt_meta_from_mbuf_const(pkts[4]), &dec);
    assert_int_equal(dec.matched_rule_id, 504U);
    assert_int_equal(dec.action, DP_FILTER_ACT_DROP);

    dp_filter_meta_get(pkt_meta_from_mbuf_const(pkts[5]), &dec);
    assert_int_equal(dec.match_source, DP_FILTER_SRC_DEFAULT);
    assert_int_equal(dec.action, DP_FILTER_ACT_DETECT);

    dp_filter_meta_get(pkt_meta_from_mbuf_const(pkts[6]), &dec);
    assert_int_equal(dec.matched_rule_id, 505U);
    assert_int_equal(dec.action, DP_FILTER_ACT_DETECT_STORE);

    for (unsigned int i = 0U; i < 7U; ++i) {
        rte_pktmbuf_free(pkts[i]);
    }
    dp_filter_manager_destroy(&mgr);
}

int main(void)
{
    char arg0[] = "test-filter";
    char arg1[] = "--no-huge";
    char arg2[] = "-m";
    char arg3[] = "256";
    char arg4[] = "--no-pci";
    char arg5[] = "--no-shconf";
    char arg6[] = "--no-telemetry";
    char arg7[] = "--log-level=lib.eal:error";
    char *argv[] = {arg0, arg1, arg2, arg3, arg4, arg5, arg6, arg7};
    if (rte_eal_init(8, argv) < 0) {
        fprintf(stderr, "rte_eal_init failed\n");
        return 1;
    }

    g_pool = rte_pktmbuf_pool_create("test_filter_pool", 255U, 0U, PKT_META_PRIV_SIZE,
                                     RTE_MBUF_DEFAULT_BUF_SIZE, SOCKET_ID_ANY);
    if (g_pool == NULL) {
        fprintf(stderr, "rte_pktmbuf_pool_create failed\n");
        return 1;
    }

    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_acl_ipv4_ipv6_fields),
        cmocka_unit_test(test_acl_64k_and_hot_reload),
        cmocka_unit_test(test_rcu_concurrent_hot_reload),
        cmocka_unit_test(test_bpf_compile_load_match),
        cmocka_unit_test(test_hw_offload_and_fallback),
        cmocka_unit_test(test_whitelist_and_elephant_bypass),
        cmocka_unit_test(test_imbalance_monitor),
        cmocka_unit_test(test_rule_text_parser),
        cmocka_unit_test(test_acl_review_regressions),
    };
    int rc = cmocka_run_group_tests(tests, NULL, NULL);
    rte_eal_cleanup();
    return rc;
}
