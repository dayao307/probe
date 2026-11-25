#include <setjmp.h>
#include <stdarg.h>
#include <stddef.h>

#include <cmocka.h>

#include "dp_overload.h"

static void test_escalate_and_recover(void **state)
{
    struct dp_overload overload;
    uint32_t level;
    uint64_t now = 0U;

    (void)state;
    dp_overload_init(&overload);
    assert_int_equal(dp_overload_level(&overload), DP_OVERLOAD_NORMAL);
    for (level = DP_OVERLOAD_NO_PCAP; level <= DP_OVERLOAD_SAMPLE_SESSIONS; level++) {
        dp_overload_update(&overload, now, DP_OVERLOAD_RX_BACKLOG, true);
        assert_int_equal(dp_overload_level(&overload), level);
        now += DP_OVERLOAD_SAMPLE_MS;
    }
    dp_overload_update(&overload, now, DP_OVERLOAD_RING_BACKLOG, true);
    assert_int_equal(dp_overload_level(&overload), DP_OVERLOAD_SAMPLE_SESSIONS);
    assert_int_equal(overload.transitions, 4U);
    now += DP_OVERLOAD_SAMPLE_MS;
    dp_overload_update(&overload, now, 0U, true);
    for (level = DP_OVERLOAD_SAMPLE_SESSIONS; level > DP_OVERLOAD_NORMAL; level--) {
        now += DP_OVERLOAD_RECOVERY_MS;
        dp_overload_update(&overload, now - 1U, 0U, true);
        assert_int_equal(dp_overload_level(&overload), level);
        dp_overload_update(&overload, now, 0U, true);
        assert_int_equal(dp_overload_level(&overload), level - 1U);
    }
    assert_int_equal(overload.transitions, 8U);
}

static void test_interrupted_recovery(void **state)
{
    struct dp_overload overload;

    (void)state;
    dp_overload_init(&overload);
    dp_overload_update(&overload, 0U, DP_OVERLOAD_RING_BACKLOG, false);
    dp_overload_update(&overload, 100U, 0U, true);
    dp_overload_update(&overload, 200U, DP_OVERLOAD_RX_MISSED, true);
    dp_overload_update(&overload, 300U, 0U, true);
    dp_overload_update(&overload, 400U, 0U, false);
    dp_overload_update(&overload, 60000U, 0U, true);
    assert_int_equal(dp_overload_level(&overload), DP_OVERLOAD_SHALLOW_DETECTION);
    dp_overload_update(&overload, 90000U, 0U, true);
    assert_int_equal(dp_overload_level(&overload), DP_OVERLOAD_NO_PCAP);
}

static void test_paused_recovery(void **state)
{
    struct dp_overload overload;

    (void)state;
    dp_overload_init(&overload);
    dp_overload_update(&overload, 0U, DP_OVERLOAD_RING_BACKLOG, true);
    dp_overload_update(&overload, 100U, 0U, true);
    dp_overload_update(&overload, 30000U, 0U, true);
    dp_overload_pause(&overload);
    dp_overload_pause(&overload);
    assert_int_equal(dp_overload_level(&overload), DP_OVERLOAD_NO_PCAP);
    assert_int_equal(overload.transitions, 1U);
    dp_overload_update(&overload, 60000U, 0U, true);
    assert_int_equal(dp_overload_level(&overload), DP_OVERLOAD_NO_PCAP);
    dp_overload_update(&overload, 60099U, 0U, true);
    assert_int_equal(dp_overload_level(&overload), DP_OVERLOAD_NO_PCAP);
    dp_overload_update(&overload, 60100U, 0U, true);
    assert_int_equal(dp_overload_level(&overload), DP_OVERLOAD_NORMAL);
}

static void test_missed_baseline(void **state)
{
    struct dp_overload_rx rx = {0};

    (void)state;
    assert_false(dp_overload_rx_missed(&rx, true, 100U));
    assert_false(dp_overload_rx_missed(&rx, true, 100U));
    assert_true(dp_overload_rx_missed(&rx, true, 101U));
    assert_false(dp_overload_rx_missed(&rx, true, 2U));
    assert_true(dp_overload_rx_missed(&rx, true, 3U));
    assert_false(dp_overload_rx_missed(&rx, false, 0U));
    assert_false(dp_overload_rx_missed(&rx, true, 7U));
    assert_true(dp_overload_rx_missed(&rx, true, 8U));
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_escalate_and_recover),
        cmocka_unit_test(test_interrupted_recovery),
        cmocka_unit_test(test_paused_recovery),
        cmocka_unit_test(test_missed_baseline),
    };

    return cmocka_run_group_tests(tests, NULL, NULL);
}
