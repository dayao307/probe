#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <setjmp.h>

#include <cmocka.h>

#include "flow.h"

static void test_flow_layout(void **state)
{
    (void)state;
    assert_int_equal(sizeof(struct dp_flow), DP_FLOW_SIZE);
    assert_int_equal(_Alignof(struct dp_flow), RTE_CACHE_LINE_SIZE);
    assert_int_equal(offsetof(struct dp_flow, cl0), 0);
    assert_int_equal(offsetof(struct dp_flow, cl1), DP_LAYOUT_LINE);
    assert_int_equal(offsetof(struct dp_flow, cl2), 2U * DP_LAYOUT_LINE);
    assert_int_equal(offsetof(struct dp_flow, cl3), 3U * DP_LAYOUT_LINE);
}

static void test_session_id_roundtrip_and_bounds(void **state)
{
    struct dp_session_id_fields fields = {
        .startup_seconds = UINT32_MAX,
        .instance_id = 3U,
        .lcore_id = UINT8_MAX,
        .sequence = DP_SESSION_SEQUENCE_MAX,
    };
    struct dp_session_id_fields decoded;
    uint64_t session_id;

    (void)state;
    assert_true(dp_session_id_encode(&fields, &session_id));
    assert_true(dp_session_id_decode(session_id, &decoded));
    assert_int_equal(decoded.startup_seconds, fields.startup_seconds);
    assert_int_equal(decoded.instance_id, fields.instance_id);
    assert_int_equal(decoded.lcore_id, fields.lcore_id);
    assert_int_equal(decoded.sequence, fields.sequence);
    fields.sequence = DP_SESSION_SEQUENCE_MAX + 1U;
    assert_false(dp_session_id_encode(&fields, &session_id));
    fields.sequence = 0U;
    fields.instance_id = 4U;
    assert_false(dp_session_id_encode(&fields, &session_id));
}

static void test_flow_inflight_and_release_guard(void **state)
{
    struct dp_flow flow;

    (void)state;
    dp_flow_init(&flow, 7U, 123U);
    assert_true(dp_flow_can_release(&flow));
    assert_true(dp_flow_inflight_acquire(&flow));
    assert_int_equal(dp_flow_inflight_count(&flow), 1);
    assert_false(dp_flow_try_release(&flow));
    assert_int_equal(flow.cl0.state, DP_FLOW_STATE_NEW);
    assert_true(dp_flow_inflight_release(&flow));
    assert_false(dp_flow_inflight_release(&flow));
    assert_true(dp_flow_try_release(&flow));
    assert_true(dp_flow_can_release(&flow));
    assert_false(dp_flow_inflight_acquire(&flow));
}

static void test_session_generator_does_not_wrap(void **state)
{
    struct dp_session_id_generator generator = {
        .current_second = 9U,
        .next_sequence = DP_SESSION_SEQUENCE_MAX,
        .instance_id = 1U,
        .lcore_id = 2U,
        .initialized = true,
    };
    struct dp_session_id_fields fields;
    uint64_t session_id;

    (void)state;
    assert_true(dp_session_id_generator_next(&generator, 9U, &session_id));
    assert_true(dp_session_id_decode(session_id, &fields));
    assert_int_equal(fields.sequence, DP_SESSION_SEQUENCE_MAX);
    assert_false(dp_session_id_generator_next(&generator, 9U, &session_id));
}

static void test_flow_counter48_saturates_without_wrap(void **state)
{
    uint8_t counter[6] = {0U};

    (void)state;
    assert_true(dp_flow_counter48_add(counter, DP_FLOW_COUNTER48_MAX));
    assert_int_equal(dp_flow_counter48_load(counter), DP_FLOW_COUNTER48_MAX);
    assert_false(dp_flow_counter48_add(counter, 1U));
    assert_int_equal(dp_flow_counter48_load(counter), DP_FLOW_COUNTER48_MAX);
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_flow_layout),
        cmocka_unit_test(test_session_id_roundtrip_and_bounds),
        cmocka_unit_test(test_flow_inflight_and_release_guard),
        cmocka_unit_test(test_session_generator_does_not_wrap),
        cmocka_unit_test(test_flow_counter48_saturates_without_wrap),
    };

    return cmocka_run_group_tests(tests, NULL, NULL);
}
