#include <setjmp.h>
#include <stdarg.h>
#include <stddef.h>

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

    assert_true(traffic_stats_init(&first, 0U, 1U, 0U));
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

    assert_false(traffic_stats_init(&first, 10U, 0U, 120U));
    assert_false(traffic_stats_init(&first, 10U, 1U, 121U));
    assert_true(traffic_stats_init(&first, 10U, 1U, 120U));
    assert_true(traffic_stats_init(&second, 10U, 1U, 120U));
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

    assert_true(traffic_stats_init(&first, 0U, 1U, 0U));
    assert_true(traffic_stats_init(&second, 0U, 1U, 0U));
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

    assert_true(traffic_stats_init(&first, 0U, 1U, 0U));
    assert_true(traffic_stats_init(&second, 0U, 1U, 0U));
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

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(packet_bins_and_segments),
        cmocka_unit_test(windows_capacity_and_late),
        cmocka_unit_test(performance),
        cmocka_unit_test(sparse_overflow_and_saturation),
        cmocka_unit_test(port_sample),
    };
    return cmocka_run_group_tests(tests, NULL, NULL);
}
