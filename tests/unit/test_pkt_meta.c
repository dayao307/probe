#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>

#include <cmocka.h>

#include "pkt_meta.h"

static void test_pkt_meta_abi_and_init(void **state)
{
    struct pkt_meta meta;

    (void)state;
    assert_int_equal(sizeof(meta), 128);
    assert_int_equal(_Alignof(struct pkt_meta), RTE_CACHE_LINE_SIZE);
    assert_int_equal(offsetof(struct pkt_meta, offsets), 0);
    assert_int_equal(offsetof(struct pkt_meta, flow) % 8U, 0);
    pkt_meta_init(&meta);
    assert_int_equal(meta.flags, 0);
    assert_int_equal(meta.payload_length, 0);
    assert_int_equal(meta.symmetric_hash, 0);
    assert_int_equal(meta.reserved[PKT_META_RESERVED_SIZE - 1U], 0);
    assert_int_equal(PKT_TSC_TO_NS(3000U, 3000U), 1000000000U);
    assert_int_equal(PKT_TSC_TO_NS(1U, 0U), 0);
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_pkt_meta_abi_and_init),
    };

    return cmocka_run_group_tests(tests, NULL, NULL);
}
