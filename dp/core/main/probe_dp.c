#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE
#endif

/*
 * probe-dp：T20 数据面主程序（第 1 部分：EAL/NUMA 实例、端口接入、lcore 角色、RTC 调度）。
 * 用法：probe-dp -c <配置文件> [-s key=value]...
 * 退出时在标准输出打印一行 JSON 汇总，供 CI 与 PCAP 回归比对。
 */

#include <inttypes.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <rte_cycles.h>
#include <rte_eal.h>
#include <rte_ethdev.h>
#include <rte_launch.h>
#include <rte_lcore.h>
#include <rte_mbuf.h>

#include "dp_conf.h"
#include "dp_eal.h"
#include "dp_lcore.h"
#include "dp_port.h"
#include "dp_rtc.h"
#include "pkt_meta.h"

#define PROBE_DP_MAX_OVERRIDES 32
#define PROBE_DP_MGMT_TICK_US 10000U

static volatile sig_atomic_t g_signal;
static _Atomic bool g_stop;
static struct dp_conf g_conf;
static struct dp_lcore_plan g_plan;
static struct dp_rtc_worker g_workers[DP_CONF_MAX_LCORES];
static struct dp_port_info g_ports[DP_CONF_MAX_PORTS];

static const struct dp_stage g_rtc_stages[] = {
    {.name = "count", .process = dp_count_stage_process, .flags = 0U},
};

static void on_signal(int signo) { g_signal = signo; }

static void usage(const char *program)
{
    fprintf(stderr, "用法: %s -c <配置文件> [-s key=value]...\n", program);
}

static int load_config(int argc, char **argv)
{
    const char *path = NULL;
    const char *overrides[PROBE_DP_MAX_OVERRIDES];
    int override_count = 0;
    struct dp_conf_error err;
    int i;

    for (i = 1; i < argc; i++) {
        if (strcmp(argv[i], "-c") == 0 && i + 1 < argc) {
            path = argv[++i];
        } else if (strcmp(argv[i], "-s") == 0 && i + 1 < argc &&
                   override_count < PROBE_DP_MAX_OVERRIDES) {
            overrides[override_count++] = argv[++i];
        } else {
            usage(argv[0]);
            return -1;
        }
    }
    dp_conf_defaults(&g_conf);
    memset(&err, 0, sizeof(err));
    if (path != NULL) {
        if (dp_conf_read_file(&g_conf, path, &err) != 0) {
            fprintf(stderr, "配置错误 %s:%u: %s\n", path, err.line, err.message);
            return -1;
        }
    }
    for (i = 0; i < override_count; i++) {
        if (dp_conf_apply_line(&g_conf, overrides[i], strlen(overrides[i]), &err) != 0) {
            fprintf(stderr, "命令行配置错误 '%s': %s\n", overrides[i], err.message);
            return -1;
        }
    }
    if (dp_conf_validate(&g_conf, &err) != 0) {
        fprintf(stderr, "配置校验失败: %s\n", err.message);
        return -1;
    }
    return 0;
}

static int resolve_port(uint16_t index, uint16_t *port_id)
{
    char name[DP_CONF_PATH_MAX];

    if (g_conf.ports[index].kind == DP_PORT_PCAP) {
        if (dp_eal_pcap_vdev_name(&g_conf, index, name, sizeof(name)) != 0) {
            return -1;
        }
    } else {
        (void)snprintf(name, sizeof(name), "%s", g_conf.ports[index].source);
    }
    return rte_eth_dev_get_port_by_name(name, port_id);
}

static void print_fallbacks(uint32_t flags)
{
    static const char *const names[] = {
        "sw_rss",       "sw_timestamp", "mtu_clamped",    "no_scatter",
        "desc_clamped", "no_sym_flow",  "rss_hf_partial",
    };
    bool first = true;
    uint32_t i;

    printf("[");
    for (i = 0U; i < sizeof(names) / sizeof(names[0]); i++) {
        if ((flags & (1U << i)) != 0U) {
            printf("%s\"%s\"", first ? "" : ",", names[i]);
            first = false;
        }
    }
    printf("]");
}

/* 返回 net_pcap 口的读错误总数：非零表示回放不完整。 */
static uint64_t print_summary(const char *prefix, bool reta_equal)
{
    uint64_t pcap_errors = 0U;
    uint64_t packets = 0U;
    uint64_t bytes = 0U;
    uint64_t segments = 0U;
    uint64_t digest = 0U;
    uint64_t truncated = 0U;
    uint64_t drops = 0U;
    uint64_t errors = 0U;
    uint64_t bursts = 0U;
    uint16_t i;

    for (i = 0U; i < g_plan.slot_count; i++) {
        const struct dp_rtc_worker *worker = &g_workers[i];

        packets += worker->count.packets;
        bytes += worker->count.bytes;
        segments += worker->count.segments;
        digest += worker->count.digest;
        truncated += worker->count.truncated;
        drops += dp_stats_read(&worker->stats, DP_STAT_DROPS);
        errors += worker->stage_errors;
        bursts += worker->bursts;
    }
    printf("{\"mode\":\"%s\",\"instance\":%u,\"numa\":%u,\"file_prefix\":\"%s\","
           "\"workers\":%u,\"rx_queues\":%u,\"ports\":[",
           dp_sched_mode_name(g_conf.sched_mode), g_conf.instance_id, g_conf.numa_id, prefix,
           g_plan.role_counts[DP_LCORE_ROLE_RTC_WORKER], g_plan.rx_queue_count);
    for (i = 0U; i < g_conf.port_count; i++) {
        const struct dp_port_info *port = &g_ports[i];
        struct dp_port_counters counters;

        memset(&counters, 0, sizeof(counters));
        (void)dp_port_read_counters(port->port_id, &counters);
        if (g_conf.ports[i].kind == DP_PORT_PCAP) {
            pcap_errors += counters.ierrors;
        }
        printf("%s{\"index\":%u,\"port_id\":%u,\"driver\":\"%s\",\"socket\":%d,"
               "\"rss\":\"%s\",\"reta_size\":%u,\"rss_key_len\":%u,\"mtu\":%u,"
               "\"scatter\":%s,\"rx_desc\":%u,\"fallbacks\":",
               i == 0U ? "" : ",", i, port->port_id, port->driver, port->socket_id,
               port->plan.rss_enabled ? "hw" : "sw", port->plan.reta_size, port->plan.rss_key_len,
               port->plan.mtu, port->plan.scatter ? "true" : "false", port->plan.rx_desc);
        print_fallbacks(port->plan.fallbacks);
        printf(",\"ipackets\":%" PRIu64 ",\"ibytes\":%" PRIu64 ",\"imissed\":%" PRIu64
               ",\"ierrors\":%" PRIu64 ",\"rx_nombuf\":%" PRIu64 "}",
               counters.ipackets, counters.ibytes, counters.imissed, counters.ierrors,
               counters.rx_nombuf);
    }
    printf("],\"reta_equal\":%s,\"packets\":%" PRIu64 ",\"bytes\":%" PRIu64 ",\"segments\":%" PRIu64
           ",\"digest\":\"0x%016" PRIx64 "\",\"truncated\":%" PRIu64 ",\"drops\":%" PRIu64
           ",\"stage_errors\":%" PRIu64 ",\"bursts\":%" PRIu64 "}\n",
           reta_equal ? "true" : "false", packets, bytes, segments, digest, truncated, drops,
           errors, bursts);
    (void)fflush(stdout);
    return pcap_errors;
}

static bool all_workers_finished(void)
{
    uint16_t i;

    for (i = 0U; i < g_plan.slot_count; i++) {
        if (!atomic_load_explicit(&g_workers[i].finished, memory_order_acquire)) {
            return false;
        }
    }
    return true;
}

static void manage_until_stop(void)
{
    uint64_t hz = rte_get_tsc_hz();
    uint64_t deadline = g_conf.duration_s == 0U ? 0U : rte_rdtsc() + hz * g_conf.duration_s;

    for (;;) {
        rte_delay_us_sleep(PROBE_DP_MGMT_TICK_US);
        if (g_signal != 0 || all_workers_finished() ||
            (deadline != 0U && rte_rdtsc() >= deadline)) {
            break;
        }
    }
    atomic_store_explicit(&g_stop, true, memory_order_release);
}

static int run(void)
{
    char error[DP_PORT_ERR_MAX];
    char prefix[DP_CONF_NAME_MAX];
    struct rte_mempool *pool;
    struct dp_port_request request;
    uint16_t port_ids[DP_CONF_MAX_PORTS];
    uint64_t idle_exit_tsc = 0U;
    uint64_t pcap_errors;
    bool reta_equal = true;
    uint16_t i;

    if (dp_lcore_plan_build(&g_conf, &g_plan, error, sizeof(error)) != 0) {
        fprintf(stderr, "lcore 分配失败: %s\n", error);
        return -1;
    }
    if (g_conf.sched_mode != DP_SCHED_RTC) {
        fprintf(stderr, "调度模式 %s 由 T20 第 2 部分实现，当前仅支持 rtc\n",
                dp_sched_mode_name(g_conf.sched_mode));
        return -1;
    }
    if (dp_eal_init(&g_conf, "probe-dp", error, sizeof(error)) != 0) {
        fprintf(stderr, "%s\n", error);
        return -1;
    }
    if (g_conf.numa_strict && rte_socket_id() != g_conf.numa_id) {
        fprintf(stderr, "管理 lcore %u 不在实例 NUMA %u\n", g_conf.main_lcore, g_conf.numa_id);
        return -1;
    }
    (void)dp_eal_file_prefix(&g_conf, prefix, sizeof(prefix));
    (void)snprintf(error, sizeof(error), "probe_mbuf_i%u", g_conf.instance_id);
    pool = rte_pktmbuf_pool_create(error, g_conf.mbufs, g_conf.mbuf_cache, PKT_META_PRIV_SIZE,
                                   RTE_MBUF_DEFAULT_BUF_SIZE, (int)rte_socket_id());
    if (pool == NULL) {
        fprintf(stderr, "mbuf 池创建失败（%u 个）\n", g_conf.mbufs);
        return -1;
    }
    request.rx_queues = g_plan.rx_queue_count;
    request.rx_desc = g_conf.rx_desc;
    request.mtu = g_conf.mtu;
    request.mbuf_data_len = RTE_MBUF_DEFAULT_DATAROOM;
    for (i = 0U; i < g_conf.port_count; i++) {
        if (resolve_port(i, &port_ids[i]) != 0) {
            fprintf(stderr, "找不到端口 %u（%s）\n", i, g_conf.ports[i].source);
            return -1;
        }
        if (dp_port_setup(port_ids[i], &request, pool, &g_ports[i], error, sizeof(error)) != 0) {
            fprintf(stderr, "%s\n", error);
            return -1;
        }
        if (g_conf.numa_strict && g_ports[i].socket_id >= 0 &&
            (unsigned int)g_ports[i].socket_id != g_conf.numa_id) {
            fprintf(stderr, "端口 %u 位于 NUMA %d，与实例 NUMA %u 不一致\n", i,
                    g_ports[i].socket_id, g_conf.numa_id);
            return -1;
        }
    }
    if (g_conf.port_count == 2U &&
        (dp_port_reta_equal(&g_ports[0], &g_ports[1], &reta_equal) != 0 || !reta_equal)) {
        fprintf(stderr, "双口 RSS key/RETA 不一致，拒绝启动（DP-IN-07）\n");
        return -1;
    }
    if (g_conf.ports[0].kind == DP_PORT_PCAP) {
        idle_exit_tsc = rte_get_tsc_hz() / 1000U * g_conf.offline_idle_ms;
    }
    atomic_init(&g_stop, false);
    for (i = 0U; i < g_plan.slot_count; i++) {
        const struct dp_lcore_slot *slot = &g_plan.slots[i];

        if (dp_rtc_worker_init(&g_workers[i], g_rtc_stages, 1U, g_conf.burst, port_ids,
                               g_conf.port_count, slot->rx_queue, slot->lcore_id, g_conf.numa_id,
                               &g_stop, idle_exit_tsc) != 0) {
            fprintf(stderr, "Worker %u 初始化失败\n", slot->lcore_id);
            return -1;
        }
    }
    for (i = 0U; i < g_plan.slot_count; i++) {
        if (rte_eal_remote_launch(dp_rtc_worker_main, &g_workers[i], g_plan.slots[i].lcore_id) !=
            0) {
            fprintf(stderr, "lcore %u 启动失败\n", g_plan.slots[i].lcore_id);
            atomic_store_explicit(&g_stop, true, memory_order_release);
            rte_eal_mp_wait_lcore();
            return -1;
        }
    }
    manage_until_stop();
    rte_eal_mp_wait_lcore();
    pcap_errors = print_summary(prefix, reta_equal);
    for (i = 0U; i < g_conf.port_count; i++) {
        dp_port_shutdown(g_ports[i].port_id);
    }
    rte_mempool_free(pool);
    if (pcap_errors > 0U) {
        fprintf(stderr, "PCAP 读取错误 %" PRIu64 " 次，回放不完整\n", pcap_errors);
        return -1;
    }
    return 0;
}

int main(int argc, char **argv)
{
    int rc;

    if (load_config(argc, argv) != 0) {
        return 2;
    }
    (void)signal(SIGINT, on_signal);
    (void)signal(SIGTERM, on_signal);
    rc = run();
    (void)rte_eal_cleanup();
    return rc == 0 ? 0 : 1;
}
