/* T20 第 3 部分：RCU 配置切换（解析、回滚、宽限期、槽耗尽、多核并发读写）。 */
#include <setjmp.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <unistd.h>

#include <cmocka.h>
#include <rte_eal.h>
#include <rte_launch.h>
#include <rte_lcore.h>
#include <rte_malloc.h>

#include "dp_cfgsw.h"
#include "event.h"
#include "proto_parser.h"

#define TEST_READERS 3U
#define TEST_SWITCHES 2000U

static struct dp_cfgsw g_sw;
static struct dp_cfgsw_reader g_readers[TEST_READERS];
static _Atomic bool g_done;
static _Atomic uint64_t g_bad;
static _Atomic uint64_t g_rounds;
static uint32_t g_versions_seen[TEST_READERS];

static int setup(void **state)
{
    char lcores[32];
    char *argv[] = {"test_dp_cfgsw", "--no-huge", "--no-pci",      "--no-shconf", "-m", "64",
                    "--lcores",      lcores,      "--log-level=3", NULL};

    (void)state;
    (void)snprintf(lcores, sizeof(lcores), "%s",
                   sysconf(_SC_NPROCESSORS_ONLN) >= 4 ? "0-3" : "(0-3)@0");
    return rte_eal_init((int)(sizeof(argv) / sizeof(argv[0])) - 1, argv) < 0 ? -1 : 0;
}

static int teardown(void **state)
{
    (void)state;
    (void)rte_eal_cleanup();
    return 0;
}

static int parse(const char *text, struct dp_config *out, char *error)
{
    struct dp_config base;

    dp_cfgsw_defaults(&base);
    return dp_cfgsw_parse(&base, text, strlen(text), out, error, DP_CFGSW_ERR_MAX);
}

static void test_parse(void **state)
{
    char error[DP_CFGSW_ERR_MAX];
    char big[DP_CFGSW_MAX_LINE + 8U];
    struct dp_config out;
    struct dp_config base;

    (void)state;
    dp_cfgsw_defaults(&base);
    assert_true(dp_config_valid(&base));
    assert_int_equal(parse("# comment\n\nruntime.flow_timeout_s = 600\r\n"
                           "  runtime.max_parse_bytes=0\nruntime.max_event_tlvs = 256\n"
                           "runtime.flags = 65535",
                           &out, error),
                     0);
    assert_int_equal(out.flow_timeout_seconds, 600U);
    assert_int_equal(out.max_parse_bytes, 0U);
    assert_int_equal(out.max_event_tlvs, DP_EVENT_MAX_TLVS);
    assert_int_equal(out.flags, 65535U);
    assert_int_equal(out.version, 1U);

    assert_int_equal(parse("eal.lcores = 1\n", &out, error), -1);
    assert_non_null(strstr(error, "not hot-reloadable"));
    assert_int_equal(parse("runtime.flow_timeout_s = 0\n", &out, error), -1);
    assert_int_equal(parse("runtime.flow_timeout_s = -1\n", &out, error), -1);
    assert_int_equal(parse("runtime.flow_timeout_s = 12abc\n", &out, error), -1);
    assert_int_equal(parse("runtime.max_event_tlvs = 257\n", &out, error), -1);
    assert_int_equal(parse("runtime.flags = 65536\n", &out, error), -1);
    assert_int_equal(parse("runtime.flow_timeout_s\n", &out, error), -1);
    assert_non_null(strstr(error, "missing '='"));
    (void)snprintf(error, sizeof(error), "runtime.max_parse_bytes = %u",
                   PROTO_PARSER_MAX_INPUT + 1U);
    assert_int_equal(parse(error, &out, error), -1);

    memset(big, 'a', sizeof(big) - 1U);
    big[sizeof(big) - 1U] = '\0';
    assert_int_equal(parse(big, &out, error), -1);
    assert_non_null(strstr(error, "too long"));
    assert_int_equal(dp_cfgsw_parse(&base, "runtime.flags = 1\0x", 19U, &out, error, sizeof(error)),
                     -1);
    assert_int_equal(dp_cfgsw_parse(&base, "x", DP_CFGSW_MAX_TEXT + 1U, &out, error, sizeof(error)),
                     -1);
    assert_int_equal(dp_cfgsw_parse(&base, NULL, 0U, &out, error, sizeof(error)), 0);
}

static void test_switch_rollback(void **state)
{
    char error[DP_CFGSW_ERR_MAX];
    struct dp_config initial;
    struct dp_config bad;
    const struct dp_config *v1;
    const struct dp_config *current;

    (void)state;
    dp_cfgsw_defaults(&initial);
    initial.version = 77U;
    assert_int_equal(dp_cfgsw_init(&g_sw, NULL, &initial, error, sizeof(error)), 0);
    v1 = dp_cfgsw_current(&g_sw);
    assert_int_equal(v1->version, 1U);

    assert_int_equal(
        dp_cfgsw_load_text(&g_sw, "runtime.flow_timeout_s = 900\n", 29U, 0U, error, sizeof(error)),
        DP_CFGSW_OK);
    current = dp_cfgsw_current(&g_sw);
    assert_ptr_not_equal(current, v1);
    assert_int_equal(current->version, 2U);
    assert_int_equal(current->flow_timeout_seconds, 900U);
    /* 无并发读者时旧槽立即清零回收。 */
    assert_int_equal(v1->version, 0U);
    assert_int_equal(g_sw.reclaimed, 1U);

    /* 失败回滚：语法错误、非热切换键、校验失败均保持版本 2。 */
    assert_int_equal(
        dp_cfgsw_load_text(&g_sw, "runtime.flags = x\n", 18U, 0U, error, sizeof(error)),
        DP_CFGSW_INVALID);
    assert_int_equal(dp_cfgsw_load_text(&g_sw, "port.mtu = 1500\n", 16U, 0U, error, sizeof(error)),
                     DP_CFGSW_INVALID);
    bad = *current;
    bad.flow_timeout_seconds = 0U;
    assert_int_equal(dp_cfgsw_switch(&g_sw, &bad, 0U, error, sizeof(error)), DP_CFGSW_INVALID);
    assert_ptr_equal(dp_cfgsw_current(&g_sw), current);
    assert_int_equal(current->version, 2U);
    assert_int_equal(current->flow_timeout_seconds, 900U);
    assert_int_equal(g_sw.failures, 3U);
    assert_int_equal(g_sw.switches, 1U);

    /* 版本号回绕到 1 而不是 0（0 表示已回收）。 */
    ((struct dp_config *)(uintptr_t)dp_cfgsw_current(&g_sw))->version = UINT32_MAX;
    assert_int_equal(dp_cfgsw_switch(&g_sw, current, 0U, error, sizeof(error)), DP_CFGSW_OK);
    assert_int_equal(dp_cfgsw_current(&g_sw)->version, 1U);
    assert_string_equal(dp_cfgsw_status_name(DP_CFGSW_BUSY), "busy");
}

static struct rte_rcu_qsbr *make_qsbr(uint32_t threads)
{
    struct rte_rcu_qsbr *qsbr = rte_zmalloc(NULL, rte_rcu_qsbr_get_memsize(threads), 64U);
    uint32_t i;

    assert_non_null(qsbr);
    assert_int_equal(rte_rcu_qsbr_init(qsbr, threads), 0);
    for (i = 0U; i < threads; i++) {
        assert_int_equal(rte_rcu_qsbr_thread_register(qsbr, i), 0);
    }
    return qsbr;
}

static void test_grace_period(void **state)
{
    char error[DP_CFGSW_ERR_MAX];
    struct dp_config initial;
    struct rte_rcu_qsbr *qsbr = make_qsbr(1U);
    struct dp_cfgsw_reader reader;
    const struct dp_config *held;
    uint32_t i;

    (void)state;
    dp_cfgsw_defaults(&initial);
    assert_int_equal(dp_cfgsw_init(&g_sw, qsbr, &initial, error, sizeof(error)), 0);
    memset(&reader, 0, sizeof(reader));
    dp_cfgsw_reader_attach(&reader, &g_sw, qsbr, 0U);
    dp_cfgsw_reader_online(&reader);
    held = reader.config;
    assert_int_equal(atomic_load(&reader.version_seen), 1U);

    /* 读者未报告静默点：新版本生效，但旧版本在宽限期内保持可读、不复用。 */
    for (i = 0U; i < DP_CFGSW_SLOTS - 1U; i++) {
        initial.flags = (uint16_t)(i + 1U);
        assert_int_equal(dp_cfgsw_switch(&g_sw, &initial, 200U, error, sizeof(error)),
                         DP_CFGSW_OK_PENDING);
    }
    assert_int_equal(dp_cfgsw_pending(&g_sw), DP_CFGSW_SLOTS - 1U);
    assert_int_equal(held->version, 1U);
    assert_int_equal(dp_cfgsw_current(&g_sw)->version, DP_CFGSW_SLOTS);
    assert_int_equal(dp_cfgsw_switch(&g_sw, &initial, 0U, error, sizeof(error)), DP_CFGSW_BUSY);
    assert_non_null(strstr(error, "grace period"));
    assert_int_equal(dp_cfgsw_current(&g_sw)->version, DP_CFGSW_SLOTS);
    assert_int_equal(dp_cfgsw_poll(&g_sw), 0U);

    /* 读者进入静默点并取到新版本后，旧版本全部可回收。 */
    dp_cfgsw_reader_round(&reader);
    assert_int_equal(atomic_load(&reader.version_seen), DP_CFGSW_SLOTS);
    assert_int_equal(atomic_load(&reader.heartbeat), 1U);
    assert_int_equal(dp_cfgsw_poll(&g_sw), DP_CFGSW_SLOTS - 1U);
    assert_int_equal(held->version, 0U);
    assert_int_equal(dp_cfgsw_pending(&g_sw), 0U);

    /* 离线读者不阻塞宽限期。 */
    dp_cfgsw_reader_offline(&reader);
    assert_int_equal(dp_cfgsw_switch(&g_sw, &initial, 0U, error, sizeof(error)), DP_CFGSW_OK);
    assert_int_equal(g_sw.pending_timeouts, DP_CFGSW_SLOTS - 1U);
    rte_free(qsbr);
}

/* 候选配置的各字段都由同一个 k 推出，读者据此检测撕裂读与释放后使用。 */
static void fill_candidate(struct dp_config *config, uint32_t k)
{
    dp_cfgsw_defaults(config);
    config->flow_timeout_seconds = k + 1U;
    config->max_parse_bytes = (k * 7U) % PROTO_PARSER_MAX_INPUT;
    config->max_event_tlvs = (uint16_t)(k % DP_EVENT_MAX_TLVS);
    config->flags = (uint16_t)(k & 0xffffU);
}

static bool candidate_consistent(const struct dp_config *config)
{
    uint32_t k = config->flow_timeout_seconds - 1U;

    return config->version != 0U && config->flow_timeout_seconds != 0U &&
           config->max_parse_bytes == (k * 7U) % PROTO_PARSER_MAX_INPUT &&
           config->max_event_tlvs == (uint16_t)(k % DP_EVENT_MAX_TLVS) &&
           config->flags == (uint16_t)(k & 0xffffU);
}

static int reader_main(void *arg)
{
    uint32_t index = (uint32_t)(uintptr_t)arg;
    struct dp_cfgsw_reader *reader = &g_readers[index];
    uint32_t last = 0U;

    dp_cfgsw_reader_online(reader);
    while (!atomic_load_explicit(&g_done, memory_order_acquire)) {
        const struct dp_config *config = reader->config;
        uint32_t spin;

        /* 在静默点之间多次读取同一快照：若宽限期判定有误，回收清零会在此被看到。 */
        for (spin = 0U; spin < 64U; spin++) {
            if (!candidate_consistent(config) || config->version < last) {
                atomic_fetch_add(&g_bad, 1U);
            }
        }
        if (config->version != last) {
            g_versions_seen[index]++;
            last = config->version;
        }
        dp_cfgsw_reader_round(reader);
        atomic_fetch_add_explicit(&g_rounds, 1U, memory_order_relaxed);
    }
    dp_cfgsw_reader_offline(reader);
    return 0;
}

static void test_concurrent(void **state)
{
    char error[DP_CFGSW_ERR_MAX];
    struct dp_config candidate;
    struct rte_rcu_qsbr *qsbr = make_qsbr(TEST_READERS);
    uint32_t lcore;
    uint32_t index = 0U;
    uint32_t k;

    (void)state;
    fill_candidate(&candidate, 0U);
    assert_int_equal(dp_cfgsw_init(&g_sw, qsbr, &candidate, error, sizeof(error)), 0);
    atomic_store(&g_done, false);
    atomic_store(&g_bad, 0U);
    RTE_LCORE_FOREACH_WORKER(lcore)
    {
        if (index == TEST_READERS) {
            break;
        }
        dp_cfgsw_reader_attach(&g_readers[index], &g_sw, qsbr, index);
        assert_int_equal(rte_eal_remote_launch(reader_main, (void *)(uintptr_t)index, lcore), 0);
        index++;
    }
    assert_int_equal(index, TEST_READERS);
    for (k = 1U; k <= TEST_SWITCHES; k++) {
        enum dp_cfgsw_status status;

        fill_candidate(&candidate, k);
        do {
            status = dp_cfgsw_switch(&g_sw, &candidate, 1000U, error, sizeof(error));
        } while (status == DP_CFGSW_BUSY);
        assert_true(status == DP_CFGSW_OK || status == DP_CFGSW_OK_PENDING);
    }
    atomic_store_explicit(&g_done, true, memory_order_release);
    rte_eal_mp_wait_lcore();
    (void)dp_cfgsw_poll(&g_sw);
    assert_int_equal(atomic_load(&g_bad), 0U);
    assert_int_equal(g_sw.switches, TEST_SWITCHES);
    assert_int_equal(dp_cfgsw_pending(&g_sw), 0U);
    assert_int_equal(g_sw.reclaimed, TEST_SWITCHES);
    for (index = 0U; index < TEST_READERS; index++) {
        assert_true(g_versions_seen[index] > 1U);
        assert_int_equal(atomic_load(&g_readers[index].version_seen), TEST_SWITCHES + 1U);
    }
    rte_free(qsbr);
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_parse),
        cmocka_unit_test(test_switch_rollback),
        cmocka_unit_test(test_grace_period),
        cmocka_unit_test(test_concurrent),
    };

    return cmocka_run_group_tests(tests, setup, teardown);
}
