#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <setjmp.h>

#include <cmocka.h>

#include "detect_buf.h"

static void test_detection_buffer_bounds(void **state)
{
    struct detect_buf buffer;
    const uint8_t bytes[] = {0x41U, 0x42U};

    (void)state;
    assert_true(detect_buf_init(&buffer, 4U, bytes, sizeof(bytes), DETECT_BUF_F_NORMALIZED));
    assert_true(detect_buf_valid(&buffer));
    assert_int_equal(buffer.length, 2);
    assert_false(detect_buf_init(&buffer, 4U, bytes, DETECT_BUF_MAX_SIZE + 1U, 0U));
    assert_false(detect_buf_init(&buffer, 4U, NULL, 1U, 0U));
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_detection_buffer_bounds),
    };

    return cmocka_run_group_tests(tests, NULL, NULL);
}
