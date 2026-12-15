#include <setjmp.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <string.h>

#include <cmocka.h>

#include "dp_conf.h"

static int parse(struct dp_conf *conf, const char *text, struct dp_conf_error *err)
{
    dp_conf_defaults(conf);
    return dp_conf_parse_buffer(conf, text, strlen(text), err);
}

static void test_conf_defaults_follow_kunpeng_plan(void **state)
{
    struct dp_conf conf;

    (void)state;
    dp_conf_defaults(&conf);
    assert_int_equal(conf.sched_mode, DP_SCHED_RTC);
    assert_int_equal(conf.burst, 32);
    assert_int_equal(conf.main_lcore, 10);
    assert_int_equal(conf.lcore_count, 31);
    assert_int_equal(conf.lcores[0], 17);
    assert_int_equal(conf.lcores[30], 47);
    assert_int_equal(conf.mtu, 9600);
    assert_int_equal(conf.ring_size, 4096);
    assert_int_equal(conf.ring_high_watermark_pct, 80);
}

static void test_conf_parses_full_file(void **state)
{
    static const char text[] = "# 注释\n"
                               "instance.id = 1\n"
                               "instance.numa = 1\n"
                               "dataplane.sched_mode = pipeline3\n"
                               "dataplane.burst = 16\n"
                               "dataplane.ring_high_watermark = 75%\n"
                               "  eal.main_lcore=58  \n"
                               "eal.lcores = 65-68,70\n"
                               "port.0.pci = 0000:bd:00.0\n"
                               "port.1.pci = bd:00.1\n"
                               "\n"
                               "port.mtu = 9000\n";
    struct dp_conf conf;
    struct dp_conf_error err;

    (void)state;
    assert_int_equal(parse(&conf, text, &err), 0);
    assert_int_equal(conf.instance_id, 1);
    assert_int_equal(conf.numa_id, 1);
    assert_int_equal(conf.sched_mode, DP_SCHED_PIPELINE3);
    assert_int_equal(conf.burst, 16);
    assert_int_equal(conf.ring_high_watermark_pct, 75);
    assert_int_equal(conf.main_lcore, 58);
    assert_int_equal(conf.lcore_count, 5);
    assert_int_equal(conf.lcores[4], 70);
    assert_int_equal(conf.port_count, 2);
    assert_int_equal(conf.ports[1].kind, DP_PORT_PCI);
    assert_string_equal(conf.ports[1].source, "0000:bd:00.1");
    assert_int_equal(conf.mtu, 9000);
}

static void test_conf_rejects_invalid_values(void **state)
{
    static const char *const bad[] = {
        "dataplane.burst = 33\nport.0.pcap = a\n",
        "dataplane.burst = 0\nport.0.pcap = a\n",
        "dataplane.burst = 3\nport.0.pcap = a\n",
        "instance.id = 5\nport.0.pcap = a\n",
        "instance.numa = 9\nport.0.pcap = a\n",
        "dataplane.sched_mode = graph\nport.0.pcap = a\n",
        "dataplane.ring_size = 1000\nport.0.pcap = a\n",
        "unknown.key = 1\n",
        "port.2.pcap = a\n",
        "port.1.pcap = a\n",
        "port.0.pcap = a\nport.1.pci = 0000:00:00.0\n",
        "port.0.pcap = a,iface=x\n",
        "eal.lcores = 3-1\nport.0.pcap = a\n",
        "eal.lcores = 1,1\nport.0.pcap = a\n",
        "eal.lcores = 10\nport.0.pcap = a\n",
        "port.mtu = 9601\nport.0.pcap = a\n",
        "port.rx_desc = 100\nport.0.pcap = a\n",
        "instance.id = 99999999999999999999999\nport.0.pcap = a\n",
        "eal.file_prefix = ../x\nport.0.pcap = a\n",
        "eal.no_huge = 1\nport.0.pcap = a\n",
        "dataplane.ring_high_watermark = 100%\nport.0.pcap = a\n",
        "novalue\n",
        "\n",
    };
    struct dp_conf conf;
    struct dp_conf_error err;
    size_t i;

    (void)state;
    for (i = 0U; i < sizeof(bad) / sizeof(bad[0]); i++) {
        assert_int_not_equal(parse(&conf, bad[i], &err), 0);
        assert_true(err.message[0] != '\0');
    }
}

static void test_conf_reports_line_and_long_line(void **state)
{
    char text[DP_CONF_MAX_LINE + 32U];
    struct dp_conf conf;
    struct dp_conf_error err;

    (void)state;
    assert_int_not_equal(parse(&conf, "port.0.pcap = a\n\nbad.key = 1\n", &err), 0);
    assert_int_equal(err.line, 3);
    memset(text, 'a', sizeof(text) - 1U);
    text[sizeof(text) - 1U] = '\0';
    assert_int_not_equal(parse(&conf, text, &err), 0);
}

static void test_conf_read_file_defers_validation(void **state)
{
    static const char text[] = "dataplane.burst = 16\n";
    static const char port[] = "port.0.pcap = a.pcap";
    char path[] = "/tmp/probe-conf-XXXXXX";
    struct dp_conf conf;
    struct dp_conf_error err;
    int fd = mkstemp(path);

    (void)state;
    assert_true(fd >= 0);
    assert_int_equal(write(fd, text, sizeof(text) - 1U), (ssize_t)(sizeof(text) - 1U));
    (void)close(fd);
    dp_conf_defaults(&conf);
    /* 文件本身缺端口：load 必须失败，read 只解析不校验，叠加覆盖后再校验通过。 */
    assert_int_not_equal(dp_conf_load_file(&conf, path, &err), 0);
    dp_conf_defaults(&conf);
    assert_int_equal(dp_conf_read_file(&conf, path, &err), 0);
    assert_int_equal(dp_conf_apply_line(&conf, port, strlen(port), &err), 0);
    assert_int_equal(dp_conf_validate(&conf, &err), 0);
    assert_int_equal(conf.burst, 16);
    assert_int_not_equal(dp_conf_read_file(&conf, "/nonexistent/probe.conf", &err), 0);
    (void)unlink(path);

    /* 可选路径键空值表示关闭；其他键空值仍报错。 */
    snprintf(conf.ctl_socket, sizeof(conf.ctl_socket), "/run/x.sock");
    assert_int_equal(dp_conf_apply_line(&conf, "run.ctl_socket =", 16U, &err), 0);
    assert_int_equal(dp_conf_apply_line(&conf, "run.stats_shm=", 14U, &err), 0);
    assert_int_equal(conf.ctl_socket[0], '\0');
    assert_int_equal(conf.stats_shm[0], '\0');
    assert_int_not_equal(dp_conf_apply_line(&conf, "dataplane.burst =", 17U, &err), 0);
}

static void test_flow_capacity(void **state)
{
    struct dp_conf conf;
    struct dp_conf_error err;
    const char override[] = "dataplane.flow_capacity=16384";

    (void)state;
    assert_int_equal(parse(&conf, "port.0.pcap=a\n", &err), 0);
    assert_int_equal(conf.flow_capacity, 1024U);
    assert_int_equal(parse(&conf, "port.0.pcap=a\ndataplane.flow_capacity=4096\n", &err), 0);
    assert_int_equal(conf.flow_capacity, 4096U);
    assert_int_equal(dp_conf_apply_line(&conf, override, strlen(override), &err), 0);
    assert_int_equal(dp_conf_validate(&conf, &err), 0);
    assert_int_equal(conf.flow_capacity, 16384U);
    assert_int_not_equal(parse(&conf, "port.0.pcap=a\ndataplane.flow_capacity=0\n", &err), 0);
    assert_int_not_equal(parse(&conf, "port.0.pcap=a\ndataplane.flow_capacity=20000001\n", &err),
                         0);
}

static void test_lcore_list_capacity(void **state)
{
    uint16_t list[4];
    uint16_t count = 0U;

    (void)state;
    assert_int_equal(dp_conf_parse_lcore_list("1-4", list, 4U, &count), 0);
    assert_int_equal(count, 4);
    assert_int_not_equal(dp_conf_parse_lcore_list("1-5", list, 4U, &count), 0);
    assert_int_not_equal(dp_conf_parse_lcore_list("", list, 4U, &count), 0);
    assert_int_not_equal(dp_conf_parse_lcore_list("1,", list, 4U, &count), 0);
    assert_int_not_equal(dp_conf_parse_lcore_list("a", list, 4U, &count), 0);
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_conf_defaults_follow_kunpeng_plan),
        cmocka_unit_test(test_conf_parses_full_file),
        cmocka_unit_test(test_conf_rejects_invalid_values),
        cmocka_unit_test(test_conf_reports_line_and_long_line),
        cmocka_unit_test(test_conf_read_file_defers_validation),
        cmocka_unit_test(test_flow_capacity),
        cmocka_unit_test(test_lcore_list_capacity),
    };

    return cmocka_run_group_tests(tests, NULL, NULL);
}
