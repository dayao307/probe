#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>

#include <cmocka.h>

#include "stats.h"

static void test_atomic_stats_block(void **state)
{
    struct dp_stats stats;

    (void)state;
    assert_int_equal(sizeof(struct dp_stats), RTE_CACHE_LINE_SIZE);
    assert_int_equal(_Alignof(struct dp_stats), RTE_CACHE_LINE_SIZE);
    dp_stats_init(&stats);
    dp_stats_add(&stats, DP_STAT_PACKETS, 7U);
    dp_stats_add(&stats, DP_STAT_DROPS, 2U);
    assert_int_equal(dp_stats_read(&stats, DP_STAT_PACKETS), 7);
    assert_int_equal(dp_stats_read(&stats, DP_STAT_DROPS), 2);
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_atomic_stats_block),
    };

    return cmocka_run_group_tests(tests, NULL, NULL);
}
