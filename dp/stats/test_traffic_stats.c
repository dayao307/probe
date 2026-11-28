#define _GNU_SOURCE

#include <setjmp.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>

#include <cmocka.h>

#include "dp_port.h"
#include "flow_table.h"
#include "test_stats_support.h"

static struct traffic_stats_worker first, second;
static struct traffic_minute result;

static void process(struct traffic_stats_worker *w, struct rte_mbuf *m)
{
    struct dp_stage_ctx ctx = {.user_data = w};
    uint8_t next = UINT8_MAX;
    assert_int_equal(traffic_stats_stage.process(&ctx, &m, 1U, &next), 1U);
    assert_int_equal(next, DP_NEXT_CONTINUE);
}

static void packet_bins_and_segments(void **state)
{
    (void)state;
    static const uint16_t lengths[] = {64,  65,  127,  128,  255,  256,
                                       511, 512, 1023, 1024, 1518, 1519};
    struct test_stats_frame frame;
    struct traffic_stats_worker *workers[] = {&first};
    uint64_t bytes = 0U;

    assert_true(traffic_stats_init(&first, 0U, 1U, 0U, 60U));
    for (size_t i = 0; i < RTE_DIM(lengths); ++i) {
        test_stats_frame_init(&frame, lengths[i]);
        frame.meta.app_proto_id = UINT16_MAX;
        frame.meta.port_id = i == 0U ? UINT16_MAX : 3U;
        if (i == 0U) {
            struct rte_mbuf tail = {.buf_addr = frame.data + 13U,
                                    .buf_len = lengths[i] - 13U,
                                    .data_len = lengths[i] - 13U,
                                    .nb_segs = 1U};
            frame.mbuf.next = &tail;
            frame.mbuf.data_len = 13U;
            frame.mbuf.nb_segs = 2U;
            process(&first, &frame.mbuf);
        } else {
            process(&first, &frame.mbuf);
        }
        bytes += lengths[i];
    }
    frame.meta.offsets.outer_l4 = UINT16_MAX;
    process(&first, &frame.mbuf);
    bytes += frame.mbuf.pkt_len;
    assert_false(traffic_stats_collect(workers, 1U, 0U, &result));
    traffic_stats_tick(&first, 60U);
    assert_true(traffic_stats_collect(workers, 1U, 0U, &result));
    assert_int_equal(result.total.packets, 13U);
    assert_int_equal(result.total.bytes, bytes);
    assert_int_equal(result.ports[3].packets, 12U);
    assert_int_equal(result.other_port.packets, 1U);
    assert_int_equal(result.tcp_flags[2], 12U);
    assert_int_equal(result.missing_tcp_flags, 1U);
    assert_int_equal(result.l4[6].packets, 13U);
    assert_int_equal(result.lengths[0], 1U);
    for (size_t i = 1; i < RTE_DIM(result.lengths); ++i) {
        assert_int_equal(result.lengths[i], 2U);
    }
}

static void windows_capacity_and_late(void **state)
{
    (void)state;
    struct traffic_stats_worker *workers[] = {&first, &second};
    struct dp_stage_ctx ctx = {.user_data = &first};

    assert_false(traffic_stats_init(&first, 10U, 0U, 120U, 60U));
    assert_false(traffic_stats_init(&first, 10U, 1U, 121U, 60U));
    assert_true(traffic_stats_init(&first, 10U, 1U, 120U, 60U));
    assert_true(traffic_stats_init(&second, 10U, 1U, 120U, 60U));
    assert_int_equal(traffic_stats_stage.init(&ctx), 0);
    assert_int_equal(traffic_stats_stage.init(NULL), -1);

    assert_false(traffic_stats_dns(&first, 9U, 0U, 0U));
    assert_true(traffic_stats_dns(&first, 69U, 0U, 30U));
    assert_true(traffic_stats_dns(&first, 70U, 3U, 25U));
    assert_true(traffic_stats_dns(&first, 69U, 0U, 5U));
    traffic_stats_tick(&first, 70U);
    assert_false(traffic_stats_dns(&first, 69U, 0U, 0U));
    assert_false(traffic_stats_collect(workers, 2U, 120U, &result));
    assert_true(traffic_stats_dns(&second, 12U, 2U, 50U));
    traffic_stats_tick(&second, 430U);
    assert_false(traffic_stats_dns(&first, 250U, 2U, 99U));
    assert_int_equal(dp_stats_read(traffic_stats_health(&first), DP_STAT_DROPS), 3U);
    assert_int_equal(dp_stats_read(traffic_stats_health(&first), DP_STAT_RING_FULL), 1U);
    assert_true(traffic_stats_collect(workers, 2U, 120U, &result));
    assert_int_equal(result.start_unix_s, 120U);
    assert_int_equal(result.dns.count, 3U);
    assert_int_equal(result.dns.sum_us, 85U);
    assert_int_equal(result.dns.max_us, 50U);
    assert_int_equal(result.dns_failures, 1U);
    assert_true(traffic_stats_dns(&first, 251U, 0U, 10U));
    traffic_stats_stage.timer(&ctx, 430U);
    assert_true(traffic_stats_collect(workers, 2U, 180U, &result));
    assert_int_equal(result.dns_failures, 1U);
    assert_true(traffic_stats_collect(workers, 2U, 240U, &result));
    assert_int_equal(result.dns.count, 0U);
    assert_true(traffic_stats_collect(workers, 2U, 300U, &result));
    assert_true(traffic_stats_collect(workers, 2U, 360U, &result));
    assert_int_equal(result.dns.count, 1U);
    assert_int_equal(result.dns.sum_us, 10U);
}

static void performance(void **state)
{
    (void)state;
    struct traffic_stats_worker *workers[] = {&first, &second};
    struct flow_session_record r = {.key = {.ip_version = 6U, .l4_proto = 6U},
                                    .tcp_state = FLOW_TCP_CLOSED,
                                    .tcp_flags = 0x17U,
                                    .pkts = {7U, 3U},
                                    .retrans_pkts = 2U,
                                    .zero_win_cnt = 1U,
                                    .rtt_valid = 3U,
                                    .rtt_client_us = 90U,
                                    .rtt_server_us = 30U,
                                    .app_id = 90000U};

    assert_true(traffic_stats_init(&first, 0U, 1U, 0U, 60U));
    assert_true(traffic_stats_init(&second, 0U, 1U, 0U, 60U));
    traffic_stats_session(&first, 0U, 0x86ddU, &r);
    r.is_final = 1U;
    traffic_stats_session(&first, 1U, 0x86ddU, &r);
    r.rtt_valid = 0U;
    r.counter_delta = 1U;
    r.tcp_state = FLOW_TCP_SYN_ONLY;
    traffic_stats_session(&second, 1U, TRAFFIC_STATS_UNKNOWN_L2, &r);
    r.tcp_state = FLOW_TCP_MIDSTREAM;
    r.counter_delta = 0U;
    traffic_stats_session(&second, 2U, TRAFFIC_STATS_UNKNOWN_L2, &r);
    assert_true(traffic_stats_http(&first, 1U, 200U, 750U));
    assert_true(traffic_stats_http(&second, 2U, 503U, 500U));
    assert_false(traffic_stats_http(&first, 1U, 99U, 0U));
    assert_false(traffic_stats_http(&first, 1U, 600U, 0U));
    assert_false(traffic_stats_dns(&first, 1U, 4096U, 0U));
    traffic_stats_tick(&first, 60U);
    traffic_stats_tick(&second, 60U);
    assert_true(traffic_stats_collect(workers, 2U, 0U, &result));
    assert_int_equal(result.total.sessions, 3U);
    assert_int_equal(result.l3[2].sessions, 3U);
    assert_int_equal(result.l4[6].sessions, 3U);
    assert_int_equal(result.tcp_attempts, 2U);
    assert_int_equal(result.tcp_success, 1U);
    assert_int_equal(result.tcp_packets, 20U);
    assert_int_equal(result.tcp_retransmits, 4U);
    assert_int_equal(result.tcp_zero_windows, 3U);
    assert_int_equal(result.tcp_delta_records, 1U);
    assert_int_equal(result.tcp_rtt[0].sum_us, 90U);
    assert_int_equal(result.tcp_rtt[1].count, 1U);
    assert_int_equal(result.tcp_rtt[1].max_us, 30U);
    assert_int_equal(result.http.count, 2U);
    assert_int_equal(result.http.sum_us, 1250U);
    assert_int_equal(result.http.max_us, 750U);
    assert_int_equal(result.http_status[100], 1U);
    assert_int_equal(result.http_status[403], 1U);
}

static void sparse_overflow_and_saturation(void **state)
{
    (void)state;
    struct traffic_stats_worker *workers[] = {&first, &second};
    struct flow_session_record r = {.is_final = 1U};

    assert_true(traffic_stats_init(&first, 0U, 1U, 0U, 60U));
    assert_true(traffic_stats_init(&second, 0U, 1U, 0U, 60U));
    for (uint32_t i = 0U; i < 2U * (TRAFFIC_STATS_KEYS + 128U); ++i) {
        r.app_id = i;
        traffic_stats_session(i < TRAFFIC_STATS_KEYS + 128U ? &first : &second, 0U, 0x0800U, &r);
    }
    assert_true(traffic_stats_dns(&first, 0U, 1U, UINT64_MAX));
    assert_true(traffic_stats_dns(&second, 0U, 0U, 1U));
    traffic_stats_tick(&first, 60U);
    traffic_stats_tick(&second, 60U);
    assert_true(traffic_stats_collect(workers, 2U, 0U, &result));
    uint64_t retained = 0U;
    for (size_t i = 0U; i < TRAFFIC_STATS_KEYS; ++i) {
        retained += result.app.keys[i].volume.sessions;
    }
    assert_int_equal(result.total.sessions, 2U * (TRAFFIC_STATS_KEYS + 128U));
    assert_true(retained > 0U && retained <= TRAFFIC_STATS_KEYS);
    assert_int_equal(result.app.other.sessions, result.total.sessions - retained);
    assert_int_equal(result.dns.sum_us, UINT64_MAX);
}

static void port_sample(void **state)
{
    (void)state;
    struct dp_port_counters nic = {.ipackets = 100U, .ibytes = 6500U};
    struct traffic_port_sample initial, next;
    struct traffic_port_second rate;

    traffic_stats_port_sample(&initial, 300U, &nic, 5U, 7U);
    nic.ipackets += 5U;
    nic.ibytes += 350U;
    nic.imissed = 3U;
    nic.ierrors = 2U;
    nic.rx_nombuf = 4U;
    traffic_stats_port_sample(&next, 301U, &nic, 6U, 9U);
    assert_true(traffic_stats_port_delta(&initial, &next, &rate));
    assert_int_equal(rate.pps, 5U);
    assert_int_equal(rate.bps, 2800U);
    assert_int_equal(rate.errors, 2U);
    assert_int_equal(rate.hardware_drops, 3U);
    assert_int_equal(rate.no_buffer, 4U);
    assert_int_equal(rate.queue_drops, 1U);
    assert_int_equal(rate.processing_drops, 2U);
    assert_false(traffic_stats_port_delta(&next, &initial, &rate));
    next.bytes = 10U;
    assert_false(traffic_stats_port_delta(&initial, &next, &rate));
}

static struct traffic_topn topn_a, topn_b, topn_out;
static struct traffic_sketch_result *sketch_result;

static void key_u32(struct traffic_topn_key *k, uint32_t v)
{
    uint32_t be = rte_cpu_to_be_32(v);
    traffic_key_ip(k, 4U, &be);
}

static uint32_t key_id(const struct traffic_topn_key *k)
{
    uint32_t be;
    memcpy(&be, &k->data[1], sizeof(be));
    return rte_be_to_cpu_32(be);
}

static uint64_t next_random(uint64_t *x)
{
    *x ^= *x << 13U;
    *x ^= *x >> 7U;
    *x ^= *x << 17U;
    return *x;
}

static void space_saving_bounds(void **state)
{
    (void)state;
    static uint64_t truth[4096];
    struct traffic_topn_key k;
    uint64_t seed = 88172645463325252ULL, total = 0U;

    memset(&topn_a, 0, sizeof(topn_a));
    memset(truth, 0, sizeof(truth));
    for (uint32_t i = 0; i < 200000U; ++i) {
        uint32_t id = (uint32_t)(next_random(&seed) % 4096U);
        if (i % 4U == 0U) {
            id = (i / 4U) % 8U;
        }
        uint64_t w = 1U + next_random(&seed) % 1500U;
        key_u32(&k, id);
        traffic_topn_add(&topn_a, &k, w, 1U);
        truth[id] += w;
        total += w;
    }
    assert_int_equal(topn_a.total, total);
    assert_true(topn_a.replaced > 0U);
    assert_int_equal(topn_a.table.used, TRAFFIC_TOPN_CAPACITY);
    uint64_t min = traffic_table_min(&topn_a.table);
    assert_true(min <= total / TRAFFIC_TOPN_CAPACITY);
    for (uint32_t s = 0; s < topn_a.table.used; ++s) {
        enum traffic_table_state st;
        uint32_t id = key_id(&topn_a.table.keys[s]);
        uint64_t score = topn_a.table.score[s];
        assert_int_equal(traffic_table_slot(&topn_a.table, &topn_a.table.keys[s], &st), s);
        assert_int_equal(st, TRAFFIC_TABLE_HIT);
        assert_true(score >= truth[id]);
        assert_true(score - topn_a.error[s] <= truth[id]);
        assert_true(topn_a.error[s] <= min);
    }
    for (uint32_t id = 0; id < 4096U; ++id) {
        if (truth[id] > min) {
            enum traffic_table_state st;
            struct traffic_topn copy = topn_a;
            key_u32(&k, id);
            (void)traffic_table_slot(&copy.table, &k, &st);
            assert_int_equal(st, TRAFFIC_TABLE_HIT);
        }
    }
    const struct traffic_topn *in[] = {&topn_a};
    assert_true(traffic_topn_merge(&topn_out, in, 1U));
    for (uint32_t i = 0; i < 8U; ++i) {
        uint32_t id = key_id(&topn_out.table.keys[i]);
        assert_true(id < 8U);
    }
    for (uint32_t i = 1; i < topn_out.table.used; ++i) {
        assert_true(topn_out.table.score[i - 1U] >= topn_out.table.score[i]);
    }
}

static void topn_merge_absent_and_ties(void **state)
{
    (void)state;
    struct traffic_topn_key k;

    memset(&topn_a, 0, sizeof(topn_a));
    memset(&topn_b, 0, sizeof(topn_b));
    for (uint32_t i = 0; i < TRAFFIC_TOPN_CAPACITY; ++i) {
        key_u32(&k, i);
        traffic_topn_add(&topn_a, &k, 10U + i, 1U);
        key_u32(&k, 1000U + i);
        traffic_topn_add(&topn_b, &k, 5U, 1U);
    }
    key_u32(&k, 7U);
    traffic_topn_add(&topn_b, &k, 100U, 2U);
    const struct traffic_topn *in[] = {&topn_a, &topn_b};
    assert_true(traffic_topn_merge(&topn_out, in, 2U));
    assert_int_equal(topn_out.total, topn_a.total + topn_b.total);
    assert_int_equal(topn_out.replaced, 1U);
    assert_int_equal(topn_out.table.used, TRAFFIC_TOPN_CAPACITY);
    /* 键 255 在 b 中缺席：加 b 的最小计数 5。 / Key 255 absent from b gains b's minimum 5. */
    key_u32(&k, 255U);
    assert_memory_equal(topn_out.table.keys[0].data, k.data, k.len);
    assert_int_equal(topn_out.table.score[0], 265U + 5U);
    assert_int_equal(topn_out.error[0], 5U);
    key_u32(&k, 7U);
    for (uint32_t i = 0; i < topn_out.table.used; ++i) {
        if (memcmp(topn_out.table.keys[i].data, k.data, k.len) == 0) {
            assert_int_equal(topn_out.table.score[i], 17U + 105U);
            assert_int_equal(topn_out.packets[i], 3U);
        }
    }
    assert_true(topn_out.min_bound >= 15U);
    assert_true(traffic_topn_merge(&topn_out, in, 0U));
    assert_int_equal(topn_out.table.used, 0U);
}

static void topn_from_packets_and_records(void **state)
{
    (void)state;
    struct traffic_stats_worker *workers[] = {&first, &second};
    struct test_stats_frame frame;
    struct flow_session_record r = {.is_final = 1U,
                                    .key = {.ip_version = 6U, .l4_proto = 17U},
                                    .bytes = {100U, 900U},
                                    .pkts = {2U, 3U}};
    char *text = NULL;
    size_t size = 0U;

    assert_true(traffic_stats_init(&first, 0U, 1U, 0U, 60U));
    assert_true(traffic_stats_init(&second, 0U, 1U, 0U, 60U));
    test_stats_frame_init(&frame, 100U);
    frame.meta.key.address.ipv4.src = rte_cpu_to_be_32(0x0a000001U);
    frame.meta.key.address.ipv4.dst = rte_cpu_to_be_32(0x0a000002U);
    frame.meta.key.src_port = rte_cpu_to_be_16(40000U);
    frame.meta.key.dst_port = rte_cpu_to_be_16(443U);
    process(&first, &frame.mbuf);
    process(&second, &frame.mbuf);
    frame.meta.offsets.outer_l4 = 0U;
    process(&second, &frame.mbuf);
    r.key.address.ipv6.src[15] = 1U;
    r.key.address.ipv6.dst[15] = 2U;
    r.key.src_port = rte_cpu_to_be_16(5353U);
    r.key.dst_port = rte_cpu_to_be_16(53U);
    traffic_stats_session(&first, 1U, 0x86ddU, &r);
    assert_true(traffic_stats_domain(&first, 2U, "WWW.Example.COM.", 16U));
    assert_true(traffic_stats_domain(&second, 2U, "www.example.com", 15U));
    assert_false(traffic_stats_domain(&second, 2U, ".", 1U));
    assert_false(traffic_stats_domain(&second, 2U, "a\0b", 3U));
    assert_false(traffic_stats_domain(&second, 2U, NULL, 3U));
    char long_name[255];
    memset(long_name, 'a', sizeof(long_name));
    assert_true(traffic_stats_domain(&second, 2U, long_name, sizeof(long_name)));
    traffic_stats_tick(&first, 60U);
    traffic_stats_tick(&second, 60U);
    assert_true(traffic_stats_collect(workers, 2U, 0U, &result));
    assert_int_equal(result.topn[TRAFFIC_TOPN_SRC_IP].table.score[0], 300U);
    assert_int_equal(result.topn[TRAFFIC_TOPN_SRC_IP].packets[0], 3U);
    assert_int_equal(result.topn[TRAFFIC_TOPN_DST_PORT].table.score[0], 200U);
    assert_int_equal(result.topn[TRAFFIC_TOPN_SESSION].table.score[0], 1000U);
    assert_int_equal(result.topn[TRAFFIC_TOPN_SESSION].packets[0], 5U);
    assert_int_equal(result.topn[TRAFFIC_TOPN_DOMAIN].table.used, 2U);
    assert_int_equal(result.topn[TRAFFIC_TOPN_DOMAIN].table.score[0], 2U);
    assert_int_equal(result.topn[TRAFFIC_TOPN_DOMAIN].table.keys[1].truncated, 1U);
    assert_int_equal(result.topn[TRAFFIC_TOPN_DOMAIN].table.keys[1].len, TRAFFIC_TOPN_KEY_MAX);

    FILE *out = open_memstream(&text, &size);
    assert_non_null(out);
    assert_false(traffic_stats_write(out, &result, 0U));
    assert_false(traffic_stats_write(out, &result, TRAFFIC_TOPN_CAPACITY + 1U));
    assert_true(traffic_stats_write(out, &result, 1U));
    assert_int_equal(fclose(out), 0);
    assert_non_null(strstr(text, "\"version\":2"));
    assert_non_null(strstr(text, "\"src_ip\":{\"unit\":\"bytes\",\"total\":300,\"replaced\":0,"
                                 "\"min_bound\":0,\"items\":[{\"ip\":\"10.0.0.1\",\"weight\":300"));
    assert_non_null(strstr(text, "\"proto\":6,\"port\":443,\"weight\":200"));
    assert_non_null(strstr(text, "{\"proto\":17,\"src_port\":5353,\"dst_port\":53,"
                                 "\"src_ip\":\"::1\",\"dst_ip\":\"::2\",\"weight\":1000"));
    assert_non_null(strstr(text, "{\"name\":\"www.example.com\",\"truncated\":false,\"weight\":2"));
    assert_null(strstr(text, "aaaa"));
    free(text);
}

static void hll_accuracy_and_merge(void **state)
{
    (void)state;
    static const uint32_t sizes[] = {0U, 1U, 10U, 100U, 1000U, 10000U, 200000U};
    uint8_t a[TRAFFIC_HLL_REGISTERS], b[TRAFFIC_HLL_REGISTERS];
    struct traffic_topn_key k;

    assert_int_equal(traffic_hll_estimate(NULL), 0U);
    for (size_t s = 0; s < RTE_DIM(sizes); ++s) {
        memset(a, 0, sizeof(a));
        for (uint32_t i = 0; i < sizes[s]; ++i) {
            key_u32(&k, i * 2654435761U);
            traffic_hll_add(a, k.hash);
            traffic_hll_add(a, k.hash);
        }
        double est = (double)traffic_hll_estimate(a);
        double err = sizes[s] < 100U ? 2.0 : 0.2 * sizes[s];
        assert_true(est >= sizes[s] - err && est <= sizes[s] + err);
    }
    memset(a, 0, sizeof(a));
    memset(b, 0, sizeof(b));
    for (uint32_t i = 0; i < 5000U; ++i) {
        key_u32(&k, i);
        traffic_hll_add(i < 3000U ? a : b, k.hash);
    }
    for (size_t i = 0; i < TRAFFIC_HLL_REGISTERS; ++i) {
        a[i] = RTE_MAX(a[i], b[i]);
    }
    double merged = (double)traffic_hll_estimate(a);
    assert_true(merged > 4000.0 && merged < 6000.0);
    memset(a, 64, sizeof(a));
    assert_true(traffic_hll_estimate(a) > 0U);
    traffic_hll_add(b, 0U);
    assert_int_equal(b[0], 65U - TRAFFIC_HLL_PRECISION);
}

static void sketch_windows_cms_and_output(void **state)
{
    (void)state;
    struct traffic_stats_worker *workers[] = {&first, &second};
    struct test_stats_frame frame;
    struct flow_session_record r = {
        .is_final = 1U, .key = {.ip_version = 4U, .l4_proto = 6U}, .tcp_state = FLOW_TCP_SYN_ONLY};
    char *text = NULL;
    size_t size = 0U;
    uint32_t victim = rte_cpu_to_be_32(0xc0a80001U);

    assert_false(traffic_stats_init(&first, 0U, 1U, 0U, 0U));
    assert_false(traffic_stats_init(&first, 0U, 1U, 0U, 7U));
    assert_true(traffic_stats_init(&first, 0U, 1U, 0U, 1U));
    assert_true(traffic_stats_init(&second, 0U, 1U, 0U, 1U));
    assert_null(traffic_sketch_result_create(0U));
    assert_null(traffic_sketch_result_create(TRAFFIC_STATS_WORKERS + 1U));
    sketch_result = traffic_sketch_result_create(2U);
    assert_non_null(sketch_result);
    test_stats_frame_init(&frame, 80U);
    frame.meta.key.address.ipv4.src = rte_cpu_to_be_32(0x0a000009U);
    frame.meta.key.address.ipv4.dst = victim;
    for (uint32_t i = 0; i < 300U; ++i) {
        frame.meta.key.dst_port = rte_cpu_to_be_16((uint16_t)i);
        frame.meta.key.address.ipv4.dst = i < 200U ? victim : rte_cpu_to_be_32(0x0b000000U + i);
        process(i % 2U == 0U ? &first : &second, &frame.mbuf);
    }
    frame.data[47] = 0x12U;
    frame.meta.key.address.ipv4.dst = victim;
    process(&first, &frame.mbuf);
    r.key.address.ipv4.src = frame.meta.key.address.ipv4.src;
    traffic_stats_session(&second, 0U, 0x0800U, &r);
    frame.meta.timestamp_tsc = 1U;
    process(&first, &frame.mbuf);
    traffic_stats_tick(&first, 1U);
    assert_false(traffic_stats_sketch_collect(workers, 2U, 0U, sketch_result));
    traffic_stats_tick(&second, 1U);
    assert_false(traffic_stats_sketch_collect(workers, 2U, 0U, NULL));
    assert_false(traffic_stats_sketch_collect(workers, 0U, 0U, sketch_result));
    struct traffic_stats_worker *twice[] = {&first, &first};
    assert_false(traffic_stats_sketch_collect(twice, 2U, 0U, sketch_result));
    assert_true(traffic_stats_sketch_collect(workers, 2U, 0U, sketch_result));
    assert_int_equal(sketch_result->used, 1U);
    assert_int_equal(sketch_result->duration_s, 1U);
    assert_int_equal(sketch_result->sources[0].packets, 301U);
    assert_int_equal(sketch_result->sources[0].failures, 1U);
    double ips = (double)traffic_hll_estimate(sketch_result->sources[0].dst_ip);
    double ports = (double)traffic_hll_estimate(sketch_result->sources[0].dst_port);
    assert_true(ips > 80.0 && ips < 125.0);
    assert_true(ports > 240.0 && ports < 360.0);
    uint64_t pk = traffic_cms_estimate(&sketch_result->cms, TRAFFIC_CMS_PACKETS, 4U, &victim);
    assert_true(pk >= 201U && pk <= 201U + 100U / 8U);
    assert_int_equal(traffic_cms_estimate(&sketch_result->cms, TRAFFIC_CMS_SYN, 4U, &victim), 200U);
    assert_true(traffic_cms_estimate(&sketch_result->cms, TRAFFIC_CMS_BYTES, 4U, &victim) >=
                201U * 80U);
    assert_int_equal(sketch_result->cms.total[TRAFFIC_CMS_PACKETS], 301U);
    assert_int_equal(traffic_cms_estimate(NULL, TRAFFIC_CMS_SYN, 4U, &victim), 0U);
    assert_int_equal(traffic_cms_estimate(&sketch_result->cms, TRAFFIC_CMS_SYN, 5U, &victim), 0U);

    FILE *out = open_memstream(&text, &size);
    assert_non_null(out);
    assert_true(traffic_stats_sketch_write(out, sketch_result, 1000U));
    assert_true(traffic_stats_sketch_write(out, sketch_result, 1U));
    assert_int_equal(fclose(out), 0);
    assert_non_null(strstr(text, "\"emitted\":0,"));
    assert_non_null(strstr(text, "\"items\":[{\"src_ip\":\"10.0.0.9\",\"packets\":301,"
                                 "\"failures\":1,\"partial\":false"));
    assert_non_null(strstr(text, "\"cms\":{\"key\":\"dst_ip\",\"depth\":4,\"width\":1024"));
    free(text);

    /* 窗口 1 未被消费前，窗口 1+SLOTS 触发环满。 / Unconsumed window 1 makes 1+SLOTS ring-full. */
    frame.meta.timestamp_tsc = 1U + TRAFFIC_STATS_SLOTS;
    traffic_stats_tick(&first, 1U + TRAFFIC_STATS_SLOTS);
    traffic_stats_tick(&second, 1U + TRAFFIC_STATS_SLOTS);
    process(&first, &frame.mbuf);
    assert_int_equal(dp_stats_read(traffic_stats_sketch_health(&first), DP_STAT_RING_FULL), 1U);
    assert_int_equal(dp_stats_read(traffic_stats_health(&first), DP_STAT_RING_FULL), 0U);
    assert_true(traffic_stats_sketch_collect(workers, 2U, 1U, sketch_result));
    assert_int_equal(sketch_result->used, 1U);
    assert_int_equal(sketch_result->sources[0].packets, 1U);
    traffic_sketch_result_destroy(sketch_result);
    sketch_result = NULL;
    traffic_sketch_result_destroy(NULL);
}

static void sketch_source_eviction(void **state)
{
    (void)state;
    static struct traffic_sketch sk;
    struct traffic_topn_key src, dst;

    memset(&sk, 0, sizeof(sk));
    key_u32(&dst, 1U);
    for (uint32_t i = 0; i < TRAFFIC_HLL_SOURCES * 4U; ++i) {
        key_u32(&src, i);
        traffic_sketch_packet(&sk, &src, &dst, NULL, UINT32_MAX, 0x02U);
    }
    assert_int_equal(sk.table.used, TRAFFIC_HLL_SOURCES);
    assert_int_equal(sk.evicted, TRAFFIC_HLL_SOURCES * 3U);
    sk.cms.cells[0][0][TRAFFIC_CMS_BYTES] = UINT64_MAX;
    sk.cms.total[TRAFFIC_CMS_BYTES] = UINT64_MAX;
    traffic_sketch_packet(&sk, &src, &dst, NULL, 5U, 0U);
    assert_int_equal(sk.cms.total[TRAFFIC_CMS_BYTES], UINT64_MAX);
    bool partial = false;
    for (uint32_t i = 0; i < sk.table.used; ++i) {
        partial = partial || sk.sources[i].partial;
    }
    assert_true(partial);
}

static void review_bounds_and_partial(void **state)
{
    (void)state;
    static struct traffic_minute minute;
    static struct traffic_sketch sk;
    const struct traffic_topn *in[] = {&minute.topn[TRAFFIC_TOPN_SRC_PORT]};
    struct traffic_topn_key k;
    char *text = NULL;
    size_t size = 0U;

    memset(&minute, 0, sizeof(minute));
    for (uint32_t i = 0; i < 3U; ++i) {
        key_u32(&k, i);
        traffic_topn_add(&minute.topn[TRAFFIC_TOPN_SRC_PORT], &k, 100U - 25U * i, 1U);
    }
    assert_true(traffic_topn_merge(&minute.topn[TRAFFIC_TOPN_SRC_IP], in, 1U));
    FILE *out = open_memstream(&text, &size);
    assert_non_null(out);
    traffic_write_topn(out, &minute, 1U);
    assert_int_equal(fclose(out), 0);
    assert_non_null(strstr(text, "\"src_ip\":{\"unit\":\"bytes\",\"total\":225,\"replaced\":0,"
                                 "\"min_bound\":75,"));
    free(text);

    memset(&sk, 0, sizeof(sk));
    key_u32(&k, 7U);
    traffic_sketch_packet(&sk, &k, &k, NULL, 60U, 0U);
    uint64_t score = sk.table.score[0];
    traffic_sketch_failure(&sk, &k);
    assert_int_equal(sk.table.score[0], score);
    assert_int_equal(sk.sources[0].failures, 1U);

    struct traffic_stats_worker *workers[] = {&first, &second};
    struct traffic_sketch_result *result = traffic_sketch_result_create(2U);
    struct test_stats_frame frame;
    uint32_t a = rte_cpu_to_be_32(0x0a0000aaU);
    bool found = false;

    assert_non_null(result);
    assert_true(traffic_stats_init(&first, 0U, 1U, 0U, 1U));
    assert_true(traffic_stats_init(&second, 0U, 1U, 0U, 1U));
    test_stats_frame_init(&frame, 80U);
    frame.meta.key.address.ipv4.src = a;
    process(&first, &frame.mbuf);
    process(&second, &frame.mbuf);
    for (uint32_t i = 0; i < TRAFFIC_HLL_SOURCES + 8U; ++i) {
        frame.meta.key.address.ipv4.src = rte_cpu_to_be_32(0x0b000000U + i);
        for (uint32_t n = 0; n < 3U; ++n) {
            process(&first, &frame.mbuf);
        }
    }
    traffic_stats_tick(&first, 1U);
    traffic_stats_tick(&second, 1U);
    assert_true(traffic_stats_sketch_collect(workers, 2U, 0U, result));
    for (uint32_t i = 0; i < result->used; ++i) {
        if (memcmp(result->keys[i].data + 1, &a, sizeof(a)) == 0) {
            found = true;
            assert_true(result->sources[i].partial);
        }
    }
    assert_true(found);
    traffic_sketch_result_destroy(result);
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(packet_bins_and_segments),
        cmocka_unit_test(windows_capacity_and_late),
        cmocka_unit_test(performance),
        cmocka_unit_test(sparse_overflow_and_saturation),
        cmocka_unit_test(port_sample),
        cmocka_unit_test(space_saving_bounds),
        cmocka_unit_test(topn_merge_absent_and_ties),
        cmocka_unit_test(topn_from_packets_and_records),
        cmocka_unit_test(hll_accuracy_and_merge),
        cmocka_unit_test(sketch_windows_cms_and_output),
        cmocka_unit_test(sketch_source_eviction),
        cmocka_unit_test(review_bounds_and_partial),
    };
    return cmocka_run_group_tests(tests, NULL, NULL);
}
