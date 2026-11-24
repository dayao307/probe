#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <setjmp.h>

#include <cmocka.h>

#include "mpm.h"

static const struct mpm_pattern patterns[] = {
    {.expression = "abc", .id = 1U},
    {.expression = "xyz", .id = 2U},
};

static void test_mpm_scan_modes(void **state)
{
    struct mpm_ctx block;
    struct mpm_ctx stream;
    struct mpm_ctx vectored;
    const uint8_t whole[] = "abc xyz abc";
    const uint8_t first[] = "ab";
    const uint8_t second[] = "c xyz abc";
    const uint8_t *vectors[] = {
        (const uint8_t *)"abc ",
        (const uint8_t *)"xyz ",
        (const uint8_t *)"abc",
    };
    const size_t vector_lengths[] = {4U, 4U, 3U};
    const uint8_t *oversized_vectors[] = {
        (const uint8_t *)"x",
        (const uint8_t *)"y",
    };
    const size_t oversized_lengths[] = {MPM_MAX_SCAN_BYTES, 1U};
    uint32_t matches;
    uint32_t total;

    (void)state;
    if (!mpm_available()) {
        skip();
    }
    mpm_ctx_init(&block);
    mpm_ctx_init(&stream);
    mpm_ctx_init(&vectored);
    assert_int_equal(mpm_compile(&block, patterns, 2U, MPM_MODE_BLOCK), MPM_OK);
    assert_int_equal(mpm_scan_block(&block, whole, sizeof(whole) - 1U, &matches), MPM_OK);
    assert_int_equal(matches, 3);

    assert_int_equal(mpm_compile(&stream, patterns, 2U, MPM_MODE_STREAM), MPM_OK);
    assert_int_equal(mpm_stream_open(&stream), MPM_OK);
    total = 0U;
    assert_int_equal(mpm_scan_stream(&stream, first, sizeof(first) - 1U, &matches), MPM_OK);
    total += matches;
    assert_int_equal(mpm_scan_stream(&stream, second, sizeof(second) - 1U, &matches), MPM_OK);
    total += matches;
    assert_int_equal(mpm_stream_close(&stream, &matches), MPM_OK);
    total += matches;
    assert_int_equal(total, 3);

    assert_int_equal(mpm_compile(&vectored, patterns, 2U, MPM_MODE_VECTORED), MPM_OK);
    assert_int_equal(mpm_scan_vectored(&vectored, vectors, vector_lengths, 3U, &matches), MPM_OK);
    assert_int_equal(matches, 3);
    assert_int_equal(
        mpm_scan_vectored(&vectored, oversized_vectors, oversized_lengths, 2U, &matches),
        MPM_ERR_LIMIT);
    mpm_destroy(&block);
    mpm_destroy(&stream);
    mpm_destroy(&vectored);
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_mpm_scan_modes),
    };

    return cmocka_run_group_tests(tests, NULL, NULL);
}
