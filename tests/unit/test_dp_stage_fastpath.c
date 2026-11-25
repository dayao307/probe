#include <setjmp.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>

#include <cmocka.h>

#include "dp_stage.h"

/* T20 快速路径与通用循环等价性：线性前进、中途跳转、跳转后汇合、错误下一跳。 */
struct fp_packet {
    struct rte_mbuf mbuf;
    uint8_t route;
};

struct fp_counts {
    uint16_t calls[4];
    uint16_t batches[4];
    uint8_t bad_next;
};

static uint16_t fp_stage(struct dp_stage_ctx *ctx, struct rte_mbuf **packets, uint16_t count,
                         uint8_t *next, uint8_t stage)
{
    struct fp_counts *counts = ctx->user_data;
    uint16_t i;

    counts->calls[stage] = (uint16_t)(counts->calls[stage] + count);
    counts->batches[stage]++;
    for (i = 0U; i < count; i++) {
        const struct fp_packet *packet = (const struct fp_packet *)packets[i];

        next[i] = DP_NEXT_CONTINUE;
        if (stage == 0U && packet->route == 0U) {
            next[i] = DP_NEXT_DROP;
        } else if (stage == 1U && packet->route == 1U) {
            next[i] = counts->bad_next != 0U ? DP_NEXT_STAGE(9U) : DP_NEXT_STAGE(3U);
        }
    }
    return count;
}

static uint16_t fp_s0(struct dp_stage_ctx *c, struct rte_mbuf **p, uint16_t n, uint8_t *x)
{
    return fp_stage(c, p, n, x, 0U);
}

static uint16_t fp_s1(struct dp_stage_ctx *c, struct rte_mbuf **p, uint16_t n, uint8_t *x)
{
    return fp_stage(c, p, n, x, 1U);
}

static uint16_t fp_s2(struct dp_stage_ctx *c, struct rte_mbuf **p, uint16_t n, uint8_t *x)
{
    return fp_stage(c, p, n, x, 2U);
}

static uint16_t fp_s3(struct dp_stage_ctx *c, struct rte_mbuf **p, uint16_t n, uint8_t *x)
{
    return fp_stage(c, p, n, x, 3U);
}

static const struct dp_stage g_stages[4] = {
    {.name = "s0", .process = fp_s0},
    {.name = "s1", .process = fp_s1},
    {.name = "s2", .process = fp_s2},
    {.name = "s3", .process = fp_s3},
};

static struct fp_packet g_storage[DP_MAX_BURST];
static struct rte_mbuf *g_packets[DP_MAX_BURST];

static void prepare(uint8_t routes)
{
    uint16_t i;

    for (i = 0U; i < DP_MAX_BURST; i++) {
        g_storage[i].route = (uint8_t)(i % routes);
        g_packets[i] = &g_storage[i].mbuf;
    }
}

static void test_fastpath_linear_with_drops(void **state)
{
    struct fp_counts counts = {{0U}, {0U}, 0U};
    struct dp_stage_ctx ctx = {.user_data = &counts};
    struct dp_stage_run_result result;

    (void)state;
    prepare(2U);
    for (uint16_t i = 0U; i < DP_MAX_BURST; i++) {
        g_storage[i].route = (uint8_t)((i % 2U) == 0U ? 0U : 2U);
    }
    assert_int_equal(dp_stage_run_rtc(&ctx, g_stages, 4U, g_packets, DP_MAX_BURST, &result),
                     DP_STAGE_OK);
    assert_int_equal(counts.calls[0], 32);
    assert_int_equal(counts.calls[3], 16);
    assert_int_equal(result.dispatched, 4);
    assert_int_equal(result.dropped, 16);
    assert_int_equal(result.completed, 16);
}

static void test_fastpath_jump_then_merge(void **state)
{
    struct fp_counts counts = {{0U}, {0U}, 0U};
    struct dp_stage_ctx ctx = {.user_data = &counts};
    struct dp_stage_run_result result;

    (void)state;
    prepare(4U);
    assert_int_equal(dp_stage_run_rtc(&ctx, g_stages, 4U, g_packets, DP_MAX_BURST, &result),
                     DP_STAGE_OK);
    assert_int_equal(counts.calls[0], 32);
    assert_int_equal(counts.calls[1], 24);
    assert_int_equal(counts.calls[2], 16);
    assert_int_equal(counts.calls[3], 24);
    assert_int_equal(counts.batches[3], 2);
    assert_int_equal(result.dispatched, 5);
    assert_int_equal(result.dropped, 8);
    assert_int_equal(result.completed, 24);
}

static void test_fastpath_bad_next_and_empty(void **state)
{
    struct fp_counts counts = {{0U}, {0U}, 1U};
    struct dp_stage_ctx ctx = {.user_data = &counts};
    struct dp_stage_run_result result;

    (void)state;
    prepare(4U);
    assert_int_equal(dp_stage_run_rtc(&ctx, g_stages, 4U, g_packets, DP_MAX_BURST, &result),
                     DP_STAGE_ERR_NEXT);
    assert_int_equal(dp_stage_run_rtc(&ctx, g_stages, 4U, g_packets, 0U, &result), DP_STAGE_OK);
    assert_int_equal(result.dispatched, 0);
    g_packets[5] = NULL;
    assert_int_equal(dp_stage_run_rtc(&ctx, g_stages, 4U, g_packets, DP_MAX_BURST, &result),
                     DP_STAGE_ERR_ARGUMENT);
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_fastpath_linear_with_drops),
        cmocka_unit_test(test_fastpath_jump_then_merge),
        cmocka_unit_test(test_fastpath_bad_next_and_empty),
    };

    return cmocka_run_group_tests(tests, NULL, NULL);
}
