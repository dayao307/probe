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
        cmocka_unit_test(packet_limit_and_bounds),
        cmocka_unit_test(flow_capacity_and_close),
        cmocka_unit_test(bounded_allocator),
    };
    int result = cmocka_run_group_tests(tests, NULL, NULL);
    (void)rte_eal_cleanup();
    return result;
}
