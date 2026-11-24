#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>

#include <cmocka.h>
#include <rte_version.h>

static void test_dpdk_version_is_available(void **state)
{
    (void)state;
    assert_non_null(rte_version());
    assert_string_not_equal(rte_version(), "");
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_dpdk_version_is_available),
    };

    return cmocka_run_group_tests(tests, NULL, NULL);
}
