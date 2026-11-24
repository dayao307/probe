#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <setjmp.h>

#include <cmocka.h>

#include "log.h"

struct log_result {
    unsigned int count;
    enum dp_log_level level;
    const char *message;
};

static void capture_log(void *context, enum dp_log_level level, const char *file, uint32_t line,
                        const char *message)
{
    struct log_result *result = context;

    (void)file;
    (void)line;
    result->count++;
    result->level = level;
    result->message = message;
}

static void test_cold_path_log_sink(void **state)
{
    struct log_result result = {0U, DP_LOG_LEVEL_ERROR, NULL};

    (void)state;
    dp_log_set_sink(capture_log, &result);
    DP_LOG_INFO("test");
    assert_int_equal(result.count, 1);
    assert_int_equal(result.level, DP_LOG_LEVEL_INFO);
    assert_string_equal(result.message, "test");
    dp_log_set_sink(NULL, NULL);
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_cold_path_log_sink),
    };

    return cmocka_run_group_tests(tests, NULL, NULL);
}
