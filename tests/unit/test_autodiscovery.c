#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>

#include <cmocka.h>

static void test_new_file_is_executed(void **state)
{
    (void)state;
    assert_int_equal(2 + 2, 4);
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_new_file_is_executed),
    };

    return cmocka_run_group_tests(tests, NULL, NULL);
}
