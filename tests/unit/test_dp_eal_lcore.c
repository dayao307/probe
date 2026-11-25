#include <setjmp.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <cmocka.h>

#include "dp_conf.h"
#include "dp_eal.h"
#include "dp_lcore.h"

static const char *find_after(const struct dp_eal_args *args, const char *option)
{
    int i;

    for (i = 0; i + 1 < args->argc; i++) {
        if (strcmp(args->argv[i], option) == 0) {
            return args->argv[i + 1];
        }
    }
    return NULL;
}

static bool has_arg(const struct dp_eal_args *args, const char *option)
{
    int i;

    for (i = 0; i < args->argc; i++) {
        if (strcmp(args->argv[i], option) == 0) {
            return true;
        }
    }
    return false;
}

static void test_eal_args_per_numa_instance(void **state)
{
    static struct dp_eal_args args;
    struct dp_conf conf;

    (void)state;
    dp_conf_defaults(&conf);
    conf.instance_id = 1U;
    conf.numa_id = 1U;
    conf.main_lcore = 58U;
    conf.lcore_count = 2U;
    conf.lcores[0] = 65U;
    conf.lcores[1] = 66U;
    conf.memory_mb = 49152U;
    conf.port_count = 2U;
    conf.ports[0].kind = DP_PORT_PCI;
    (void)strcpy(conf.ports[0].source, "0000:bd:00.0");
    conf.ports[1].kind = DP_PORT_PCI;
    (void)strcpy(conf.ports[1].source, "0000:bd:00.1");
    assert_int_equal(dp_eal_build_args(&conf, "probe-dp", &args), 0);
    assert_string_equal(find_after(&args, "--file-prefix"), "probe-dp1");
    assert_string_equal(find_after(&args, "-l"), "58,65,66");
    assert_string_equal(find_after(&args, "--main-lcore"), "58");
    assert_string_equal(find_after(&args, "--socket-mem"), "0,49152");
    assert_string_equal(find_after(&args, "--socket-limit"), "0,49152");
    assert_string_equal(find_after(&args, "-a"), "0000:bd:00.0");
    assert_false(has_arg(&args, "--no-pci"));
    assert_null(args.argv[args.argc]);
}

static void test_eal_args_pcap_ci(void **state)
{
    static struct dp_eal_args args;
    struct dp_conf conf;
    char name[32];

    (void)state;
    dp_conf_defaults(&conf);
    conf.main_lcore = 0U;
    conf.lcore_count = 1U;
    conf.lcores[0] = 1U;
    conf.no_huge = true;
    conf.in_memory = true;
    conf.memory_mb = 256U;
    (void)strcpy(conf.file_prefix, "ci_x");
    conf.port_count = 1U;
    conf.ports[0].kind = DP_PORT_PCAP;
    (void)strcpy(conf.ports[0].source, "/tmp/a.pcap");
    assert_int_equal(dp_eal_build_args(&conf, NULL, &args), 0);
    assert_string_equal(args.argv[0], "probe-dp");
    assert_string_equal(find_after(&args, "--file-prefix"), "ci_x");
    assert_string_equal(find_after(&args, "-m"), "256");
    assert_true(has_arg(&args, "--no-huge"));
    assert_true(has_arg(&args, "--no-shconf"));
    assert_false(has_arg(&args, "--in-memory"));
    assert_true(has_arg(&args, "--no-pci"));
    assert_string_equal(find_after(&args, "--vdev"), "net_pcap_i0p0,rx_pcap=/tmp/a.pcap");
    assert_int_equal(dp_eal_pcap_vdev_name(&conf, 1U, name, sizeof(name)), 0);
    assert_string_equal(name, "net_pcap_i0p1");
    assert_int_not_equal(dp_eal_pcap_vdev_name(&conf, 2U, name, sizeof(name)), 0);
    assert_int_not_equal(dp_eal_pcap_vdev_name(&conf, 0U, name, 4U), 0);
}

static void test_eal_args_storage_bounded(void **state)
{
    static struct dp_eal_args args;
    struct dp_conf conf;
    uint16_t i;

    (void)state;
    dp_conf_defaults(&conf);
    conf.lcore_count = DP_CONF_MAX_LCORES;
    for (i = 0U; i < DP_CONF_MAX_LCORES; i++) {
        conf.lcores[i] = (uint16_t)(900U + i);
    }
    conf.port_count = 2U;
    for (i = 0U; i < 2U; i++) {
        conf.ports[i].kind = DP_PORT_PCAP;
        memset(conf.ports[i].source, 'p', DP_CONF_PATH_MAX - 1U);
        conf.ports[i].source[DP_CONF_PATH_MAX - 1U] = '\0';
    }
    assert_int_equal(dp_eal_build_args(&conf, "probe-dp", &args), 0);
    assert_true(args.used <= DP_EAL_STORAGE);
    assert_true((unsigned int)args.argc <= DP_EAL_MAX_ARGS);
}

static void conf_with_lcores(struct dp_conf *conf, enum dp_sched_mode mode, uint16_t first,
                             uint16_t count)
{
    uint16_t i;

    dp_conf_defaults(conf);
    conf->sched_mode = mode;
    conf->lcore_count = count;
    for (i = 0U; i < count; i++) {
        conf->lcores[i] = (uint16_t)(first + i);
    }
}

static void test_lcore_plan_rtc(void **state)
{
    static struct dp_lcore_plan plan;
    struct dp_conf conf;

    (void)state;
    conf_with_lcores(&conf, DP_SCHED_RTC, 17U, 31U);
    assert_int_equal(dp_lcore_plan_build(&conf, &plan, NULL, 0U), 0);
    assert_int_equal(plan.mgmt_lcore, 10);
    assert_int_equal(plan.role_counts[DP_LCORE_ROLE_RTC_WORKER], 31);
    assert_int_equal(plan.rx_queue_count, 31);
    assert_int_equal(plan.slots[0].lcore_id, 17);
    assert_int_equal(plan.slots[0].rx_queue, 0);
    assert_int_equal(plan.slots[30].lcore_id, 47);
    assert_int_equal(plan.slots[30].rx_queue, 30);
    assert_string_equal(dp_lcore_role_name(DP_LCORE_ROLE_RTC_WORKER), "rtc_worker");
}

static void test_lcore_plan_pipelines(void **state)
{
    static struct dp_lcore_plan plan;
    struct dp_conf conf;
    char error[128];

    (void)state;
    conf_with_lcores(&conf, DP_SCHED_PIPELINE2, 65U, 31U);
    assert_int_equal(dp_lcore_plan_build(&conf, &plan, error, sizeof(error)), 0);
    assert_int_equal(plan.role_counts[DP_LCORE_ROLE_RX], 4);
    assert_int_equal(plan.role_counts[DP_LCORE_ROLE_WORKER], 27);
    assert_int_equal(plan.rx_queue_count, 4);
    assert_int_equal(plan.slots[3].role, DP_LCORE_ROLE_RX);
    assert_int_equal(plan.slots[4].lcore_id, 69);
    assert_int_equal(plan.slots[4].role, DP_LCORE_ROLE_WORKER);
    assert_int_equal(plan.slots[4].rx_queue, DP_LCORE_NO_QUEUE);

    conf_with_lcores(&conf, DP_SCHED_PIPELINE3, 17U, 31U);
    assert_int_equal(dp_lcore_plan_build(&conf, &plan, error, sizeof(error)), 0);
    assert_int_equal(plan.slots[4].lcore_id, 21);
    assert_int_equal(plan.slots[4].role, DP_LCORE_ROLE_SESSION);
    assert_int_equal(plan.slots[18].lcore_id, 35);
    assert_int_equal(plan.slots[18].role, DP_LCORE_ROLE_DETECT);
    assert_int_equal(plan.role_counts[DP_LCORE_ROLE_DETECT], 13);

    conf.pipeline3_detect_lcores = 12U;
    assert_int_not_equal(dp_lcore_plan_build(&conf, &plan, error, sizeof(error)), 0);
    conf_with_lcores(&conf, DP_SCHED_PIPELINE2, 17U, 4U);
    assert_int_not_equal(dp_lcore_plan_build(&conf, &plan, error, sizeof(error)), 0);
    conf_with_lcores(&conf, DP_SCHED_RTC, 17U, 0U);
    assert_int_not_equal(dp_lcore_plan_build(&conf, &plan, error, sizeof(error)), 0);
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_eal_args_per_numa_instance), cmocka_unit_test(test_eal_args_pcap_ci),
        cmocka_unit_test(test_eal_args_storage_bounded),   cmocka_unit_test(test_lcore_plan_rtc),
        cmocka_unit_test(test_lcore_plan_pipelines),
    };

    return cmocka_run_group_tests(tests, NULL, NULL);
}
