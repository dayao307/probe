#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE
#endif

/*
 * probe-dp：T20 数据面主程序（EAL/NUMA 实例、端口接入、lcore 角色、RTC 与 pipeline2/3 调度、
 * 管理线程：Unix Socket 控制协议、RCU 配置切换、统计汇总与心跳）。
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
#include <rte_malloc.h>
#include <rte_mbuf.h>
#include <rte_pause.h>
#include <rte_rcu_qsbr.h>

#include "dp_cfgsw.h"
#include "dp_conf.h"
#include "dp_eal.h"
#include "dp_lcore.h"
#include "dp_mgmt.h"
#include "dp_pipeline.h"
#include "dp_port.h"
#include "dp_rtc.h"
#include "dp_service.h"
#include "dp_symhash.h"
#include "pkt_meta.h"

#define PROBE_DP_MAX_OVERRIDES 32
#define PROBE_DP_MGMT_TICK_MS 10
/* 以太网头 + FCS + 两层 VLAN / Ethernet header + FCS + two VLAN tags. */
#define PROBE_DP_L2_OVERHEAD 26U

static volatile sig_atomic_t g_signal;
static _Atomic bool g_stop;
static struct dp_conf g_conf;
static struct dp_lcore_plan g_plan;
static struct dp_rtc_worker g_workers[DP_CONF_MAX_LCORES];
static struct dp_port_info g_ports[DP_CONF_MAX_PORTS];
static struct dp_pipeline g_pipeline;
static bool g_pipeline_ready;
static struct dp_cfgsw g_cfgsw;
static struct dp_mgmt g_mgmt;
static bool g_mgmt_ready;
static struct rte_rcu_qsbr *g_rtc_qsbr;
static struct dp_service_totals g_service;

static const struct dp_stage g_rtc_stages[] = {
    {.name = "count", .process = dp_count_stage_process, .flags = 0U},
};
/* pipeline 占位阶段：RX 级算软件对称哈希；会话级暂为空（T22 接入）；末级计数。 */
static const struct dp_stage g_rx_stages[] = {
    {.name = "symhash", .process = dp_symhash_stage_process, .flags = 0U},
};

static bool is_pipeline(void) { return g_conf.sched_mode != DP_SCHED_RTC; }
static bool has_service(void) { return g_conf.xdr_dir[0] != '\0'; }

static void on_signal(int signo) { g_signal = signo; }

static void usage(const char *program)
{
    fprintf(stderr, "usage: %s -c <config-file> [-s key=value]...\n", program);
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
            fprintf(stderr, "config error %s:%u: %s\n", path, err.line, err.message);
            return -1;
        }
    }
    for (i = 0; i < override_count; i++) {
        if (dp_conf_apply_line(&g_conf, overrides[i], strlen(overrides[i]), &err) != 0) {
            fprintf(stderr, "command-line config error '%s': %s\n", overrides[i], err.message);
            return -1;
        }
    }
    if (dp_conf_validate(&g_conf, &err) != 0) {
        fprintf(stderr, "config validation failed: %s\n", err.message);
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

static void print_pipeline(const struct dp_pipeline_totals *totals)
{
    uint8_t last = (uint8_t)(g_pipeline.tier_count - 1U);
    uint16_t i;

    printf(",\"pipeline\":{\"tiers\":[");
    for (i = 0U; i < g_pipeline.tier_count; i++) {
        printf("%s%u", i == 0U ? "" : ",", g_pipeline.tier_cores[i]);
    }
    printf("],\"rings\":%u,\"ring_size\":%u,\"high_watermark\":%u,\"policy\":\"%s\","
           "\"rx_packets\":%" PRIu64 ",\"enqueued\":%" PRIu64 ",\"ring_full\":%" PRIu64
           ",\"high_events\":%" PRIu64 ",\"max_used\":%u,\"wait_spins\":%" PRIu64
           ",\"flow_closed\":%" PRIu64 ",\"reclaim_deferred\":%" PRIu64 ",\"reclaim_done\":%" PRIu64
           ",\"dispatch\":[",
           totals->rings, g_conf.ring_size, g_conf.ring_high_watermark_pct,
           g_pipeline.full_policy == DP_PIPE_FULL_WAIT ? "wait" : "drop", totals->rx_packets,
           totals->ring_enqueued, totals->ring_full, totals->ring_high_events,
           totals->ring_max_used, totals->wait_spins, totals->flow_closed, totals->reclaim_deferred,
           totals->reclaim_done);
    for (i = 0U; i < g_pipeline.tier_cores[last]; i++) {
        printf("%s%" PRIu64, i == 0U ? "" : ",",
               dp_pipeline_core(&g_pipeline, last, i)->count.packets);
    }
    printf("]}");
}

/* 各核退出前最后采用的配置版本的最小/最大值。 */
static uint32_t core_version(bool want_max)
{
    uint32_t result = want_max ? 0U : UINT32_MAX;
    uint16_t i;

    for (i = 0U; i < g_mgmt.snap.core_count; i++) {
        uint32_t version = g_mgmt.snap.cores[i].config_version;

        result = want_max ? (version > result ? version : result)
                          : (version < result ? version : result);
    }
    return g_mgmt.snap.core_count == 0U ? 0U : result;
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

    uint16_t workers = g_plan.role_counts[DP_LCORE_ROLE_RTC_WORKER];
    struct dp_pipeline_totals totals;

    memset(&totals, 0, sizeof(totals));
    if (is_pipeline()) {
        dp_pipeline_totals(&g_pipeline, &totals);
        packets = totals.packets;
        bytes = totals.bytes;
        segments = totals.segments;
        digest = totals.digest;
        truncated = totals.truncated;
        drops = totals.drops;
        errors = totals.stage_errors;
        bursts = totals.bursts;
        workers = g_pipeline.tier_cores[g_pipeline.tier_count - 1U];
    } else {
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
    }
    printf("{\"mode\":\"%s\",\"instance\":%u,\"numa\":%u,\"file_prefix\":\"%s\","
           "\"workers\":%u,\"rx_queues\":%u,\"ports\":[",
           dp_sched_mode_name(g_conf.sched_mode), g_conf.instance_id, g_conf.numa_id, prefix,
           workers, g_plan.rx_queue_count);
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
           ",\"stage_errors\":%" PRIu64 ",\"bursts\":%" PRIu64,
           reta_equal ? "true" : "false", packets, bytes, segments, digest, truncated, drops,
           errors, bursts);
    dp_mgmt_snapshot(&g_mgmt, &g_mgmt.snap);
    printf(",\"config_version\":%u,\"config_switches\":%" PRIu64 ",\"config_failures\":%" PRIu64
           ",\"core_config_version_min\":%u,\"core_config_version_max\":%u"
           ",\"mgmt\":{\"heartbeat\":%" PRIu64 ",\"requests\":%" PRIu64
           ",\"overload_level\":%u,\"overload_signals\":%u,\"overload_transitions\":%" PRIu64 "}",
           g_mgmt.snap.config_version, g_mgmt.snap.cfg_switches, g_mgmt.snap.cfg_failures,
           core_version(false), core_version(true), g_mgmt.heartbeat, g_mgmt.requests,
           g_mgmt.snap.overload_level, g_mgmt.snap.overload_signals,
           g_mgmt.snap.overload_transitions);
    if (is_pipeline()) {
        print_pipeline(&totals);
    }
    if (has_service()) {
        printf(",\"xdr\":{\"ended\":%" PRIu64 ",\"final\":%" PRIu64 ",\"out_seq\":%" PRIu64
               ",\"written\":%" PRIu64 ",\"clickhouse\":%" PRIu64 "}",
               g_service.ended, g_service.final, g_service.out_seq, g_service.written,
               g_service.clickhouse);
        printf(",\"flow\":{\"created\":%" PRIu64 ",\"evicted\":%" PRIu64
               ",\"expired\":%" PRIu64 ",\"active\":%" PRIu64 "}",
               g_service.flow_created, g_service.flow_evicted, g_service.flow_expired,
               g_service.flow_active);
        printf(",\"ordered\":{\"rejected\":%" PRIu64 ",\"expired\":%" PRIu64
               ",\"worker_full\":%" PRIu64 ",\"late\":%" PRIu64 ",\"threshold_limits\":%" PRIu64
               ",\"dhcp_full\":%" PRIu64 ",\"dhcp_expired\":%" PRIu64 "}",
               g_service.ordered_rejected, g_service.ordered_expired, g_service.ordered_full,
               g_service.ordered_late, g_service.threshold_limits, g_service.dhcp_full,
               g_service.dhcp_expired);
        printf(",\"http\":{\"pool_full\":%" PRIu64 ",\"buffer_limits\":%" PRIu64 "}",
               g_service.web_full, g_service.web_buffer_limits);
        printf(",\"tls\":{\"pool_full\":%" PRIu64 "}", g_service.secure_full);
        printf(",\"ftp\":{\"ordered_timeout\":%" PRIu64 "}", g_service.ftp_ordered_timeout);
    }
    printf("}\n");
    (void)fflush(stdout);
    return pcap_errors;
}

static bool all_workers_finished(void)
{
    uint16_t i;

    if (is_pipeline()) {
        return dp_pipeline_finished(&g_pipeline);
    }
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
    uint64_t last_tick = 0U;
    const bool service = has_service();

    for (;;) {
        if (service) {
            const uint64_t now = rte_rdtsc();
            dp_service_poll(now);
            if (now - last_tick >= hz / 1000U) {
                dp_mgmt_tick(&g_mgmt, 0);
                last_tick = now;
            }
            rte_pause();
        } else {
            dp_mgmt_tick(&g_mgmt, PROBE_DP_MGMT_TICK_MS);
        }
        if (g_signal != 0 || all_workers_finished() || dp_mgmt_stop_requested(&g_mgmt) ||
            (deadline != 0U && rte_rdtsc() >= deadline)) {
            break;
        }
    }
    atomic_store_explicit(&g_stop, true, memory_order_release);
}

/* 配置切换与管理线程：在数据面核启动前完成，失败则不启动。 */
static int setup_mgmt(struct rte_rcu_qsbr *qsbr)
{
    struct dp_mgmt_params params;
    char error[DP_MGMT_ERR_MAX];
    uint16_t i;

    if (dp_cfgsw_init(&g_cfgsw, qsbr, &g_conf.runtime, error, sizeof(error)) != 0) {
        fprintf(stderr, "runtime config init failed: %s\n", error);
        return -1;
    }
    memset(&params, 0, sizeof(params));
    params.instance_id = g_conf.instance_id;
    params.sched_mode = (uint16_t)g_conf.sched_mode;
    params.sched_name = dp_sched_mode_name(g_conf.sched_mode);
    params.ctl_socket = g_conf.ctl_socket;
    params.stats_shm = g_conf.stats_shm;
    params.stats_interval_ms = g_conf.stats_interval_ms;
    params.cfg_wait_ms = g_conf.cfg_wait_ms;
    params.port_count = g_conf.port_count;
    params.cfgsw = &g_cfgsw;
    params.ports = g_ports;
    params.pipeline = is_pipeline() ? &g_pipeline : NULL;
    if (dp_mgmt_init(&g_mgmt, &params, error, sizeof(error)) != 0) {
        fprintf(stderr, "management init failed: %s\n", error);
        return -1;
    }
    g_mgmt_ready = true;
    const char *busy = getenv("PROBE_PERF_BUSY");
    const bool measure_busy = busy != NULL && strcmp(busy, "1") == 0;
    for (i = 0U; i < g_plan.slot_count; i++) {
        const struct dp_lcore_slot *slot = &g_plan.slots[i];
        int rc;

        if (is_pipeline()) {
            struct dp_pipe_core *core = &g_pipeline.cores[i];

            dp_cfgsw_reader_attach(&core->rt, &g_cfgsw, NULL, 0U);
            core->rt.measure_busy = measure_busy;
            rc = dp_mgmt_add_core(&g_mgmt, slot->lcore_id, (uint8_t)slot->role, &core->stats,
                                  &core->rt, &core->finished,
                                  slot->role == DP_LCORE_ROLE_RX ? &core->rx_monitor : NULL);
        } else {
            struct dp_rtc_worker *worker = &g_workers[i];

            dp_cfgsw_reader_attach(&worker->rt, &g_cfgsw, qsbr, i);
            worker->rt.measure_busy = measure_busy;
            rc = dp_mgmt_add_core(&g_mgmt, slot->lcore_id, (uint8_t)slot->role, &worker->stats,
                                  &worker->rt, &worker->finished, &worker->rx_monitor);
        }
        if (rc != 0) {
            fprintf(stderr, "management core registration failed\n");
            return -1;
        }
    }
    return 0;
}

static int create_rtc_qsbr(void)
{
    size_t size = rte_rcu_qsbr_get_memsize(g_plan.slot_count);
    uint16_t i;

    g_rtc_qsbr =
        rte_zmalloc_socket("probe_rtc_qsbr", size, RTE_CACHE_LINE_SIZE, (int)rte_socket_id());
    if (g_rtc_qsbr == NULL || rte_rcu_qsbr_init(g_rtc_qsbr, g_plan.slot_count) != 0) {
        fprintf(stderr, "RTC QSBR init failed\n");
        return -1;
    }
    for (i = 0U; i < g_plan.slot_count; i++) {
        if (rte_rcu_qsbr_thread_register(g_rtc_qsbr, i) != 0) {
            fprintf(stderr, "RTC QSBR register failed\n");
            return -1;
        }
    }
    return 0;
}

static int start_rtc(const uint16_t *port_ids, uint64_t idle_exit_tsc)
{
    uint16_t i;

    for (i = 0U; i < g_plan.slot_count; i++) {
        const struct dp_lcore_slot *slot = &g_plan.slots[i];

        uint16_t count = RTE_DIM(g_rtc_stages);
        const struct dp_stage *stages = g_rtc_stages;
        struct dp_stage_ctx *ctx = NULL;
        if (has_service()) {
            stages = dp_service_stages(slot->role, &count);
            ctx = dp_service_contexts(i, slot->role, &g_workers[i].count, NULL);
        }
        if (dp_rtc_worker_init_stages(&g_workers[i], stages, ctx, count, g_conf.burst, port_ids,
                                      g_conf.port_count, slot->rx_queue, slot->lcore_id,
                                      g_conf.numa_id, &g_stop, idle_exit_tsc) != 0) {
            fprintf(stderr, "worker %u init failed\n", slot->lcore_id);
            return -1;
        }
    }
    if (create_rtc_qsbr() != 0 || setup_mgmt(g_rtc_qsbr) != 0) {
        return -1;
    }
    for (i = 0U; i < g_plan.slot_count; i++) {
        if (rte_eal_remote_launch(dp_rtc_worker_main, &g_workers[i], g_plan.slots[i].lcore_id) !=
            0) {
            fprintf(stderr, "lcore %u launch failed\n", g_plan.slots[i].lcore_id);
            atomic_store_explicit(&g_stop, true, memory_order_release);
            rte_eal_mp_wait_lcore();
            return -1;
        }
    }
    return 0;
}

static int start_pipeline(const uint16_t *port_ids, uint64_t idle_exit_tsc)
{
    static const struct dp_stage *const last_stages = &dp_count_stage;
    struct dp_pipeline_params params;
    char error[DP_PIPE_ERR_MAX];
    uint16_t lcore_ids[DP_CONF_MAX_LCORES];
    struct dp_stage_ctx *contexts[DP_CONF_MAX_LCORES];
    uint64_t reserve;
    uint64_t slots;
    uint64_t segs;
    uint64_t need;
    uint16_t i;

    memset(&params, 0, sizeof(params));
    params.mode = g_conf.sched_mode;
    params.tier_cores[0] = g_plan.role_counts[DP_LCORE_ROLE_RX];
    params.stages[0] = g_rx_stages;
    params.stage_count[0] = 1U;
    if (g_conf.sched_mode == DP_SCHED_PIPELINE2) {
        params.tier_cores[1] = g_plan.role_counts[DP_LCORE_ROLE_WORKER];
        params.stages[1] = last_stages;
        params.stage_count[1] = 1U;
    } else {
        params.tier_cores[1] = g_plan.role_counts[DP_LCORE_ROLE_SESSION];
        params.tier_cores[2] = g_plan.role_counts[DP_LCORE_ROLE_DETECT];
        params.stages[2] = last_stages;
        params.stage_count[2] = 1U;
    }
    if (has_service()) {
        params.stages[0] = dp_service_stages(DP_LCORE_ROLE_RX, &params.stage_count[0]);
        params.rx_ring_drop = dp_service_rx_ring_drop;
        if (params.mode == DP_SCHED_PIPELINE2) {
            params.stages[1] = dp_service_stages(DP_LCORE_ROLE_WORKER, &params.stage_count[1]);
        } else {
            params.stages[1] = dp_service_stages(DP_LCORE_ROLE_SESSION, &params.stage_count[1]);
            params.stages[2] = dp_service_stages(DP_LCORE_ROLE_DETECT, &params.stage_count[2]);
        }
        params.stage_ctx = contexts;
    }
    for (i = 0U; i < g_plan.slot_count; i++) {
        lcore_ids[i] = g_plan.slots[i].lcore_id;
        if (has_service()) {
            uint8_t role = g_plan.slots[i].role;
            struct dp_pipe_core *core = &g_pipeline.cores[i];
            struct dp_reclaim_queue *reclaim =
                role == DP_LCORE_ROLE_WORKER || role == DP_LCORE_ROLE_SESSION ? &core->reclaim
                                                                              : NULL;
            contexts[i] = dp_service_contexts(i, role, &core->count, reclaim);
        }
    }
    params.lcore_ids = lcore_ids;
    params.port_ids = port_ids;
    params.port_count = g_conf.port_count;
    params.burst = g_conf.burst;
    params.ring_size = g_conf.ring_size;
    params.high_watermark_pct = g_conf.ring_high_watermark_pct;
    if (g_conf.ring_full_policy == DP_RING_FULL_WAIT ||
        (g_conf.ring_full_policy == DP_RING_FULL_AUTO && g_conf.ports[0].kind == DP_PORT_PCAP)) {
        params.full_policy = DP_PIPE_FULL_WAIT;
    } else {
        params.full_policy = DP_PIPE_FULL_DROP;
    }
    params.wait_tsc = rte_get_tsc_hz() / 1000000U * g_conf.ring_wait_us;
    params.idle_exit_tsc = idle_exit_tsc;
    params.instance_id = g_conf.instance_id;
    params.numa_id = g_conf.numa_id;
    params.socket_id = (int)rte_socket_id();
    params.stop = &g_stop;
    /*
     * ring 全部填满时仍需留出 RX 描述符与各核缓存/批量，否则 mbuf 池耗尽会静默丢包。
     * 单段报文的预算不足时拒绝启动；按最大帧（多段 mbuf）计算的预算不足时只告警：
     * 默认 9600 B MTU 下按最坏情况预留会使默认 pipeline3 配置无法启动，持续 Jumbo
     * 流量填满 ring 时的 mbuf 耗尽在汇总 rx_nombuf 中可见。
     */
    slots = dp_pipeline_ring_slots(&params);
    reserve = (uint64_t)g_conf.rx_desc * g_plan.rx_queue_count * g_conf.port_count +
              (uint64_t)(g_plan.slot_count + 1U) * (g_conf.mbuf_cache + 2U * DP_MAX_BURST);
    segs = ((uint64_t)g_conf.mtu + PROBE_DP_L2_OVERHEAD + RTE_MBUF_DEFAULT_DATAROOM - 1U) /
           RTE_MBUF_DEFAULT_DATAROOM;
    need = slots + reserve;
    if (need > g_conf.mbufs) {
        fprintf(stderr,
                "port.mbufs=%u too small: %s inter-stage rings and RX descriptors need %" PRIu64
                " mbufs\n",
                g_conf.mbufs, dp_sched_mode_name(g_conf.sched_mode), need);
        return -1;
    }
    if (slots * segs + reserve > g_conf.mbufs) {
        fprintf(stderr,
                "warning: port.mbufs=%u cannot hold full rings of %" PRIu64
                "-segment jumbo frames (need %" PRIu64 "); sustained jumbo traffic may hit "
                "rx_nombuf\n",
                g_conf.mbufs, segs, slots * segs + reserve);
    }
    if (dp_pipeline_init(&g_pipeline, &params, error, sizeof(error)) != 0) {
        fprintf(stderr, "pipeline init failed: %s\n", error);
        return -1;
    }
    g_pipeline_ready = true;
    if (setup_mgmt(g_pipeline.qsbr) != 0) {
        return -1;
    }
    for (i = 0U; i < g_pipeline.core_count; i++) {
        if (rte_eal_remote_launch(dp_pipe_core_main, &g_pipeline.cores[i], lcore_ids[i]) != 0) {
            fprintf(stderr, "lcore %u launch failed\n", lcore_ids[i]);
            atomic_store_explicit(&g_stop, true, memory_order_release);
            rte_eal_mp_wait_lcore();
            return -1;
        }
    }
    return 0;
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
        fprintf(stderr, "lcore assignment failed: %s\n", error);
        return -1;
    }
    if (dp_eal_init(&g_conf, "probe-dp", error, sizeof(error)) != 0) {
        fprintf(stderr, "%s\n", error);
        return -1;
    }
    if (g_conf.numa_strict && rte_socket_id() != g_conf.numa_id) {
        fprintf(stderr, "management lcore %u is not on instance NUMA %u\n", g_conf.main_lcore,
                g_conf.numa_id);
        return -1;
    }
    (void)dp_eal_file_prefix(&g_conf, prefix, sizeof(prefix));
    (void)snprintf(error, sizeof(error), "probe_mbuf_i%u", g_conf.instance_id);
    pool = rte_pktmbuf_pool_create(error, g_conf.mbufs, g_conf.mbuf_cache, PKT_META_PRIV_SIZE,
                                   RTE_MBUF_DEFAULT_BUF_SIZE, (int)rte_socket_id());
    if (pool == NULL) {
        fprintf(stderr, "mbuf pool creation failed (%u mbufs)\n", g_conf.mbufs);
        return -1;
    }
    request.rx_queues = g_plan.rx_queue_count;
    request.rx_desc = g_conf.rx_desc;
    request.mtu = g_conf.mtu;
    request.mbuf_data_len = RTE_MBUF_DEFAULT_DATAROOM;
    for (i = 0U; i < g_conf.port_count; i++) {
        if (resolve_port(i, &port_ids[i]) != 0) {
            fprintf(stderr, "port %u not found (%s)\n", i, g_conf.ports[i].source);
            return -1;
        }
        if (dp_port_setup(port_ids[i], &request, pool, &g_ports[i], error, sizeof(error)) != 0) {
            fprintf(stderr, "%s\n", error);
            return -1;
        }
        if (g_conf.numa_strict && g_ports[i].socket_id >= 0 &&
            (unsigned int)g_ports[i].socket_id != g_conf.numa_id) {
            fprintf(stderr, "port %u is on NUMA %d, mismatching instance NUMA %u\n", i,
                    g_ports[i].socket_id, g_conf.numa_id);
            return -1;
        }
    }
    if (g_conf.port_count == 2U &&
        (dp_port_reta_equal(&g_ports[0], &g_ports[1], &reta_equal) != 0 || !reta_equal)) {
        fprintf(stderr, "dual-port RSS key/RETA mismatch, refusing to start (DP-IN-07)\n");
        return -1;
    }
    if (g_conf.ports[0].kind == DP_PORT_PCAP) {
        idle_exit_tsc = rte_get_tsc_hz() / 1000U * g_conf.offline_idle_ms;
    }
    atomic_init(&g_stop, false);
    bool started = !has_service() || dp_service_start(&g_conf, &g_plan, prefix);
    if (started) {
        started = (is_pipeline() ? start_pipeline(port_ids, idle_exit_tsc)
                                 : start_rtc(port_ids, idle_exit_tsc)) == 0;
    } else {
        fprintf(stderr, "data-plane service initialization failed\n");
    }
    if (started) {
        manage_until_stop();
        rte_eal_mp_wait_lcore();
    }
    if (g_pipeline_ready) {
        dp_pipeline_drain(&g_pipeline);
    }
    bool service_ok = !has_service() || dp_service_stop(&g_service);
    pcap_errors = started ? print_summary(prefix, reta_equal) : 0U;
    if (g_mgmt_ready) {
        dp_mgmt_close(&g_mgmt);
        g_mgmt_ready = false;
    }
    rte_free(g_rtc_qsbr);
    g_rtc_qsbr = NULL;
    if (g_pipeline_ready) {
        dp_pipeline_free(&g_pipeline);
        g_pipeline_ready = false;
    }
    for (i = 0U; i < g_conf.port_count; i++) {
        dp_port_shutdown(g_ports[i].port_id);
    }
    rte_mempool_free(pool);
    if (pcap_errors > 0U) {
        fprintf(stderr, "PCAP read errors: %" PRIu64 ", replay incomplete\n", pcap_errors);
        return -1;
    }
    if (!service_ok) {
        fprintf(stderr, "data-plane service did not flush all records\n");
    }
    return started && service_ok ? 0 : -1;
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
