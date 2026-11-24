#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>

#include <cmocka.h>

#include "mempool_limits.h"

static void test_default_limits_are_bounded(void **state)
{
    struct dp_mempool_limits limits;

    (void)state;
    dp_mempool_limits_default(&limits);
    assert_true(dp_mempool_limits_valid(&limits));
    limits.event_ring_size = 3U;
    assert_false(dp_mempool_limits_valid(&limits));
    limits.event_ring_size = 4096U;
    limits.max_event_bytes = DP_MEMPOOL_MAX_EVENT_BYTES + 1U;
    assert_false(dp_mempool_limits_valid(&limits));
    dp_mempool_limits_default(&limits);
    limits.flows = DP_MEMPOOL_MAX_FLOWS + 1U;
    assert_false(dp_mempool_limits_valid(&limits));
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_default_limits_are_bounded),
    };

    return cmocka_run_group_tests(tests, NULL, NULL);
}
