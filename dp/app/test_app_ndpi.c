#define _GNU_SOURCE

#include <setjmp.h>
#include <stdarg.h>
#include <stddef.h>
#include <string.h>

#include <cmocka.h>
#include <ndpi_api.h>

#include "../decode/test_mbuf.h"
#include "../flow/reasm_test_eal.h"
#include "app_ndpi.h"
#include "flow.h"
#include "ndpi_pool.h"

static const uint8_t unknown_udp[] = {
    0x45, 0,    0,    47,   0,    0,    0,    0,    64,   17,   0,    0,    192,  0,    2,    2,
    198,  51,   100,  2,    0xcf, 0x99, 0xea, 0x60, 0,    27,   0,    0,    0xff, 0x01, 0x41, 0x27,
    0xab, 0xfd, 0x02, 0xf9, 0x31, 0x54, 0x27, 0x3c, 0xef, 0x43, 0x75, 0xfa, 0x2a, 0x45, 0x89,
};

static void build_packet(struct decode_test_packet *packet, struct dp_flow *flow)
{
    decode_test_mbuf(&packet->mbuf, unknown_udp, sizeof(unknown_udp));
    packet->meta = (struct pkt_meta){
        .flow = flow,
        .key = {.ip_version = 4U, .l4_proto = 17U},
        .payload_offset = 28U,
        .payload_length = sizeof(unknown_udp) - 28U,
    };
}

static void process_one(struct app_ndpi_worker *worker, struct decode_test_packet *packet)
{
    struct dp_stage_ctx ctx = {.user_data = worker};
    struct rte_mbuf *mbuf = &packet->mbuf;
    uint8_t next;
    assert_int_equal(app_ndpi_stage.process(&ctx, &mbuf, 1U, &next), 1U);
    assert_int_equal(next, DP_NEXT_CONTINUE);
}

static void packet_limit_and_bounds(void **state)
{
    (void)state;
    struct app_ndpi_worker *worker = app_ndpi_worker_create(1U, 1000000U, SOCKET_ID_ANY);
    assert_non_null(worker);
    const struct app_ndpi_stats *counters = app_ndpi_worker_stats(worker);
    struct dp_flow flow = {0};
    struct decode_test_packet packet;
    build_packet(&packet, &flow);

    packet.meta.payload_length = 0U;
    process_one(worker, &packet);
    packet.meta.payload_length = 1U;
    packet.meta.flags = PKT_META_F_FRAGMENT;
    process_one(worker, &packet);
    packet.meta.flags = PKT_META_F_TRUNCATED;
    process_one(worker, &packet);
    packet.meta.flags = 0U;
    packet.meta.offsets.inner_l3 = UINT16_MAX;
    process_one(worker, &packet);
    packet.meta.offsets.inner_l3 = 0U;
    packet.meta.payload_length = UINT32_MAX;
    process_one(worker, &packet);
    assert_int_equal(counters->submitted, 0U);
    assert_int_equal(counters->invalid, 2U);
    assert_int_equal(app_ndpi_flow_status(&flow), APP_NDPI_NEW);

    build_packet(&packet, &flow);
    struct rte_mbuf tail;
    decode_test_mbuf(&tail, unknown_udp + 10U, sizeof(unknown_udp) - 10U);
    packet.mbuf.data_len = 10U;
    packet.mbuf.nb_segs = 2U;
    packet.mbuf.next = &tail;
    tail.next = &tail;
    process_one(worker, &packet);
    assert_int_equal(counters->invalid, 3U);
    tail.next = NULL;

    for (unsigned i = 0U; i < APP_NDPI_PACKET_LIMIT - 1U; i++) {
        process_one(worker, &packet);
        assert_int_equal(app_ndpi_flow_status(&flow), APP_NDPI_INSPECTING);
    }
    process_one(worker, &packet);
    process_one(worker, &packet);
    assert_int_equal(counters->submitted, 8U);
    assert_int_equal(counters->budget_exhausted, 1U);
    assert_int_equal(counters->active, 0U);
    assert_int_equal(app_ndpi_flow_status(&flow), APP_NDPI_UNKNOWN);
    assert_int_equal(flow.cl2.app_id, NDPI_PROTOCOL_UNKNOWN);
    assert_true(app_ndpi_worker_destroy(worker));
}

static void flow_capacity_and_close(void **state)
{
    (void)state;
    assert_null(app_ndpi_worker_create(0U, 1U, SOCKET_ID_ANY));
    assert_null(app_ndpi_worker_create(APP_NDPI_MAX_FLOWS + 1U, 1U, SOCKET_ID_ANY));
    assert_null(app_ndpi_worker_create(1U, 0U, SOCKET_ID_ANY));
    struct app_ndpi_worker *worker = app_ndpi_worker_create(1U, 1U, SOCKET_ID_ANY);
    struct app_ndpi_worker *other = app_ndpi_worker_create(1U, 1U, SOCKET_ID_ANY);
    assert_non_null(worker);
    assert_non_null(other);
    struct dp_flow first = {0}, dropped = {0}, next = {0};
    struct decode_test_packet packet;
    build_packet(&packet, &first);
    process_one(worker, &packet);
    assert_false(app_ndpi_worker_destroy(worker));
    assert_false(app_ndpi_flow_close(other, &first));
    process_one(other, &packet);
    assert_int_equal(app_ndpi_worker_stats(other)->submitted, 0U);

    build_packet(&packet, &dropped);
    process_one(worker, &packet);
    process_one(worker, &packet);
    assert_int_equal(app_ndpi_flow_status(&dropped), APP_NDPI_DEGRADED);
    assert_int_equal(app_ndpi_worker_stats(worker)->flow_pool_full, 1U);
    assert_true(app_ndpi_flow_close(worker, &first));
    assert_true(app_ndpi_flow_close(worker, &first));
    assert_int_equal(app_ndpi_worker_stats(worker)->active, 0U);
    assert_int_equal(app_ndpi_flow_status(&first), APP_NDPI_UNKNOWN);

    build_packet(&packet, &next);
    process_one(worker, &packet);
    assert_int_equal(app_ndpi_flow_status(&next), APP_NDPI_INSPECTING);
    assert_true(app_ndpi_flow_close(worker, &next));
    assert_true(app_ndpi_worker_destroy(worker));
    assert_true(app_ndpi_worker_destroy(other));
}

static void reassembled_ipv4_ipv6(void **state)
{
    (void)state;
    static const uint8_t request[] = "GET /probe HTTP/1.1\r\nHost: example.test\r\n\r\n";
    struct app_ndpi_worker *worker = app_ndpi_worker_create(1U, 1000000U, SOCKET_ID_ANY);
    assert_non_null(worker);
    for (unsigned int version = 4U; version <= 6U; version += 2U) {
        const bool v4 = version == 4U;
        const uint16_t l3 = 14U;
        const uint16_t l4 = l3 + (v4 ? 20U : 56U);
        const uint16_t first_end = l4 + 24U;
        uint8_t first[94] = {0};
        first[12] = v4 ? 0x08U : 0x86U;
        first[13] = v4 ? 0U : 0xddU;
        first[l3] = v4 ? 0x45U : 0x60U;
        if (v4) {
            first[l3 + 3U] = 44U;
            first[l3 + 6U] = 0x20U;
            first[l3 + 8U] = 64U;
            first[l3 + 9U] = 6U;
        } else {
            first[l3 + 5U] = 40U;
            first[l3 + 7U] = 64U;
            first[l3 + 40U] = 44U;
            first[l3 + 48U] = 6U;
            first[l3 + 51U] = 1U;
        }
        first[l4] = 0xcfU;
        first[l4 + 1U] = 0x99U;
        first[l4 + 2U] = 0x20U;
        first[l4 + 3U] = 0xfbU;
        first[l4 + 12U] = 0x50U;
        first[l4 + 13U] = 0x18U;
        memcpy(first + l4 + 20U, request, 4U);
        struct decode_test_packet packet = {0};
        struct rte_mbuf tail;
        struct dp_flow flow = {0};
        decode_test_mbuf(&packet.mbuf, first, first_end);
        assert_int_equal(dp_decode_packet(&packet.mbuf, &packet.meta, NULL), DP_DECODE_OK);
        assert_true((packet.meta.flags & PKT_META_F_FRAGMENT) != 0U);
        packet.meta.flow = &flow;
        const uint64_t submitted = app_ndpi_worker_stats(worker)->submitted;
        process_one(worker, &packet);
        assert_int_equal(app_ndpi_worker_stats(worker)->submitted, submitted);

        decode_test_mbuf(&tail, request + 4U, sizeof(request) - 5U);
        packet.mbuf.nb_segs = 2U;
        packet.mbuf.next = &tail;
        packet.mbuf.pkt_len += tail.data_len;
        const struct dp_decode_resume resume = {.l3_offset = l3, .end = packet.mbuf.pkt_len};
        assert_int_equal(dp_decode_packet_detail(&packet.mbuf, &packet.meta, NULL, &resume),
                         DP_DECODE_OK);
        assert_false((packet.meta.flags & PKT_META_F_FRAGMENT) != 0U);
        assert_int_equal(packet.meta.payload_length, sizeof(request) - 1U);
        process_one(worker, &packet);
        assert_int_equal(app_ndpi_worker_stats(worker)->submitted, submitted + 1U);
        assert_int_equal(app_ndpi_worker_stats(worker)->invalid, 0U);
        assert_int_equal(first[l3 + (v4 ? 3U : 5U)], v4 ? 44U : 40U);
        assert_int_equal(first[l3 + (v4 ? 6U : 51U)], v4 ? 0x20U : 1U);
        assert_true(app_ndpi_flow_close(worker, &flow));
        assert_int_equal(flow.cl2.app_id, NDPI_PROTOCOL_HTTP);
    }
    assert_true(app_ndpi_worker_destroy(worker));
}

static void send_tcp(struct app_ndpi_worker *worker, struct dp_flow *flow, bool reverse,
                     uint8_t flags, uint32_t seq, uint32_t ack, const uint8_t *payload,
                     uint16_t length)
{
    uint8_t ip[40U + 1537U] = {0};
    assert_true(length <= sizeof(ip) - 40U);
    const uint16_t total = 40U + length;
    ip[0] = 0x45U;
    ip[2] = (uint8_t)(total >> 8U);
    ip[3] = (uint8_t)total;
    ip[8] = 64U;
    ip[9] = 6U;
    ip[12] = 192U;
    ip[15] = reverse ? 2U : 1U;
    ip[16] = 192U;
    ip[19] = reverse ? 1U : 2U;
    ip[20] = reverse ? 0xeaU : 0xcfU;
    ip[21] = reverse ? 0x60U : 0x99U;
    ip[22] = reverse ? 0xcfU : 0xeaU;
    ip[23] = reverse ? 0x99U : 0x60U;
    const uint32_t numbers[] = {rte_cpu_to_be_32(seq), rte_cpu_to_be_32(ack)};
    memcpy(ip + 24U, numbers, sizeof(numbers));
    ip[32] = 0x50U;
    ip[33] = flags;
    if (length != 0U) {
        memcpy(ip + 40U, payload, length);
    }
    struct decode_test_packet packet = {0};
    decode_test_mbuf(&packet.mbuf, ip, total);
    packet.meta = (struct pkt_meta){
        .flow = flow,
        .key = {.ip_version = 4U, .l4_proto = 6U},
        .offsets = {.outer_l4 = 20U},
        .direction = reverse ? PKT_DIR_S2C : PKT_DIR_C2S,
        .payload_offset = 40U,
        .payload_length = length,
    };
    process_one(worker, &packet);
}

static void tcp_handshake(struct app_ndpi_worker *worker, struct dp_flow *flow)
{
    send_tcp(worker, flow, false, 0x02U, 100U, 0U, NULL, 0U);
    send_tcp(worker, flow, false, 0x02U, 100U, 0U, NULL, 0U);
    send_tcp(worker, flow, true, 0x12U, 200U, 101U, NULL, 0U);
    send_tcp(worker, flow, false, 0x10U, 101U, 201U, NULL, 0U);
    send_tcp(worker, flow, false, 0x10U, 101U, 201U, NULL, 0U);
}

static void tcp_handshake_context(void **state)
{
    (void)state;
    struct app_ndpi_worker *worker = app_ndpi_worker_create(1U, 1000000U, SOCKET_ID_ANY);
    assert_non_null(worker);
    struct dp_flow midstream = {0}, complete = {0}, budget = {0};
    const struct app_ndpi_stats *stats = app_ndpi_worker_stats(worker);
    const uint8_t client[1537] = {3U};
    const uint8_t server[] = {3U, 1U};
    send_tcp(worker, &midstream, false, 0x10U, 101U, 201U, NULL, 0U);
    assert_int_equal(stats->submitted, 0U);
    assert_int_equal(stats->active, 0U);
    send_tcp(worker, &midstream, false, 0x18U, 101U, 201U, client, sizeof(client));
    send_tcp(worker, &midstream, true, 0x18U, 201U, 1638U, server, sizeof(server));
    assert_true(app_ndpi_flow_close(worker, &midstream));
    assert_int_not_equal(midstream.cl2.app_id, NDPI_PROTOCOL_RTMP);

    tcp_handshake(worker, &complete);
    assert_int_equal(stats->submitted, 5U);
    send_tcp(worker, &complete, false, 0x18U, 101U, 201U, client, sizeof(client));
    send_tcp(worker, &complete, true, 0x18U, 201U, 1638U, server, sizeof(server));
    assert_true(app_ndpi_flow_close(worker, &complete));
    assert_int_equal(complete.cl2.app_id, NDPI_PROTOCOL_RTMP);

    tcp_handshake(worker, &budget);
    assert_int_equal(stats->submitted, 10U);
    const uint8_t unknown[] = {0xffU, 0x81U, 0xbbU};
    for (unsigned i = 0U; i < APP_NDPI_PACKET_LIMIT; i++) {
        assert_int_equal(app_ndpi_flow_status(&budget), APP_NDPI_INSPECTING);
        send_tcp(worker, &budget, false, 0x18U, 101U + i * sizeof(unknown), 201U, unknown,
                 sizeof(unknown));
    }
    assert_int_equal(stats->budget_exhausted, 1U);
    assert_int_equal(stats->active, 0U);
    assert_int_equal(stats->submitted, 10U + APP_NDPI_PACKET_LIMIT);
    assert_true(app_ndpi_worker_destroy(worker));
}

static void bounded_allocator(void **state)
{
    (void)state;
    struct app_ndpi_pool pool = {0};
    assert_true(app_ndpi_pool_init(&pool, 1U, SOCKET_ID_ANY));
    uint8_t *cold = ndpi_malloc(17U);
    assert_non_null(cold);
    app_ndpi_pool_enter(&pool);
    uint8_t *data = ndpi_calloc(2U, 32U);
    assert_non_null(data);
    uint8_t zero[64] = {0};
    assert_memory_equal(data, zero, sizeof(zero));
    memset(data, 0x41, sizeof(zero));
    uint8_t *larger = ndpi_realloc(data, 1000U);
    assert_non_null(larger);
    assert_memory_equal(larger, "AAAA", 4U);
    assert_ptr_equal(ndpi_realloc(larger, 4U), larger);
    assert_null(ndpi_realloc(larger, SIZE_MAX));
    assert_true(pool.exhausted);
    assert_memory_equal(larger, "AAAA", 4U);
    ndpi_free(larger);
    app_ndpi_pool_leave();
    ndpi_free(cold);

    app_ndpi_pool_enter(&pool);
    void *aligned = ndpi_aligned_malloc(64U, 90000U);
    assert_non_null(aligned);
    assert_int_equal((uintptr_t)aligned % 64U, 0U);
    assert_false(pool.exhausted);
    assert_null(ndpi_malloc(90000U));
    assert_true(pool.exhausted);
    ndpi_aligned_free(aligned);
    assert_ptr_equal(ndpi_aligned_malloc(64U, 90000U), aligned);
    ndpi_aligned_free(aligned);
    app_ndpi_pool_leave();
    app_ndpi_pool_destroy(&pool);
}

int main(void)
{
    if (reasm_test_eal_init("test-app-ndpi") < 0 || !app_ndpi_init()) {
        return 1;
    }
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(packet_limit_and_bounds), cmocka_unit_test(flow_capacity_and_close),
        cmocka_unit_test(reassembled_ipv4_ipv6),   cmocka_unit_test(tcp_handshake_context),
        cmocka_unit_test(bounded_allocator),
    };
    int result = cmocka_run_group_tests(tests, NULL, NULL);
    (void)rte_eal_cleanup();
    return result;
}
