#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>

#include <cmocka.h>

#include "config.h"
#include "rcu.h"

static void test_config_publish_and_rcu_retire(void **state)
{
    const struct dp_config initial = {
        .version = 1U,
        .flow_timeout_seconds = 300U,
        .max_parse_bytes = 4096U,
        .max_event_tlvs = 64U,
    };
    const struct dp_config replacement = {
        .version = 2U,
        .flow_timeout_seconds = 600U,
        .max_parse_bytes = 8192U,
        .max_event_tlvs = 128U,
    };
    struct dp_config_store store;
    struct dp_rcu_domain domain;
    struct dp_rcu_reader reader;
    uint64_t retire_epoch;

    (void)state;
    assert_true(dp_config_valid(&initial));
    assert_false(dp_config_valid(&(struct dp_config){0}));
    dp_config_store_init(&store, &initial);
    assert_ptr_equal(dp_config_load(&store), &initial);
    assert_ptr_equal(dp_config_publish(&store, &replacement), &initial);
    assert_ptr_equal(dp_config_load(&store), &replacement);

    assert_true(dp_rcu_init(&domain, 2U));
    dp_rcu_reader_init(&reader);
    assert_true(dp_rcu_read_lock(&domain, &reader, 0U));
    retire_epoch = dp_rcu_advance_epoch(&domain);
    assert_true(retire_epoch > 0U);
    assert_false(dp_rcu_can_reclaim(&domain, retire_epoch));
    dp_rcu_read_unlock(&domain, &reader);
    assert_true(dp_rcu_can_reclaim(&domain, retire_epoch));
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_config_publish_and_rcu_retire),
    };

    return cmocka_run_group_tests(tests, NULL, NULL);
}
