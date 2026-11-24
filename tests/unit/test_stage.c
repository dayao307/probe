#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <setjmp.h>

#include <cmocka.h>

#include "dp_stage.h"

struct test_packet {
    struct rte_mbuf mbuf;
    uint8_t route;
};

struct stage_counts {
    uint16_t calls[3];
};

static uint16_t stage_zero(struct dp_stage_ctx *ctx, struct rte_mbuf **packets, uint16_t count,
                           uint8_t *next)
{
    struct stage_counts *counts = ctx->user_data;
    uint16_t i;

    counts->calls[0] = (uint16_t)(counts->calls[0] + count);
    for (i = 0U; i < count; i++) {
        struct test_packet *packet = (struct test_packet *)packets[i];

        if (packet->route == 0U) {
            next[i] = DP_NEXT_DROP;
        } else if (packet->route == 1U) {
            next[i] = DP_NEXT_STAGE(2U);
        } else {
            next[i] = DP_NEXT_CONTINUE;
        }
    }
    return count;
}

static uint16_t stage_one(struct dp_stage_ctx *ctx, struct rte_mbuf **packets, uint16_t count,
                          uint8_t *next)
{
    struct stage_counts *counts = ctx->user_data;
    uint16_t i;

    (void)packets;
    counts->calls[1] = (uint16_t)(counts->calls[1] + count);
    for (i = 0U; i < count; i++) {
        next[i] = DP_NEXT_CONTINUE;
    }
    return count;
}

static uint16_t stage_two(struct dp_stage_ctx *ctx, struct rte_mbuf **packets, uint16_t count,
                          uint8_t *next)
{
    struct stage_counts *counts = ctx->user_data;
    uint16_t i;

    (void)packets;
    counts->calls[2] = (uint16_t)(counts->calls[2] + count);
    for (i = 0U; i < count; i++) {
        next[i] = DP_NEXT_CONTINUE;
    }
    return count;
}

static void test_stage_rtc_routes_32_packets(void **state)
{
    struct test_packet storage[DP_MAX_BURST] = {0};
    struct rte_mbuf *packets[DP_MAX_BURST];
    struct stage_counts counts = {{0U, 0U, 0U}};
    struct dp_stage_ctx ctx = {.user_data = &counts};
    const struct dp_stage stages[3] = {
        {.name = "flow", .process = stage_zero, .flags = DP_STAGE_F_FLOW_WRITE},
        {.name = "parse", .process = stage_one},
        {.name = "detect", .process = stage_two},
    };
    struct dp_stage_run_result result;
    uint16_t i;

    (void)state;
    for (i = 0U; i < DP_MAX_BURST; i++) {
        storage[i].route = (uint8_t)(i % 4U);
        packets[i] = &storage[i].mbuf;
    }
    assert_true(dp_stage_valid(&stages[0]));
    assert_true(dp_stage_run_rtc(&ctx, stages, 3U, packets, DP_MAX_BURST, &result) == DP_STAGE_OK);
    assert_int_equal(counts.calls[0], 32);
    assert_int_equal(counts.calls[1], 16);
    assert_int_equal(counts.calls[2], 24);
    assert_int_equal(result.dropped, 8);
    assert_int_equal(result.completed, 24);
    assert_true(result.dispatched >= 3U);
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_stage_rtc_routes_32_packets),
    };

    return cmocka_run_group_tests(tests, NULL, NULL);
}
