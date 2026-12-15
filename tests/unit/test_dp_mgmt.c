/* T20 第 3 部分：管理协议帧解析、有界 JSON、共享内存 seqlock、Unix Socket 管理线程端到端。 */
#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE
#endif
#include <setjmp.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <cmocka.h>
#include <fcntl.h>
#include <pthread.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

#include "dp_lcore.h"
#include "dp_mgmt.h"
#include "dp_pipeline.h"
#include "dp_port.h"

static enum dp_mgmt_parse parse(const char *text, size_t length, struct dp_mgmt_request *request,
                                size_t *consumed)
{
    char error[DP_MGMT_ERR_MAX];

    return dp_mgmt_parse_request(text, length, request, consumed, error, sizeof(error));
}

static void test_parse(void **state)
{
    struct dp_mgmt_request request;
    char line[DP_MGMT_MAX_LINE + 4U];
    size_t consumed;

    (void)state;
    assert_int_equal(parse("ping\n", 5U, &request, &consumed), DP_MGMT_PARSE_OK);
    assert_int_equal(request.cmd, DP_MGMT_CMD_PING);
    assert_int_equal(consumed, 5U);
    assert_int_equal(parse("config show\r\nstats\n", 19U, &request, &consumed), DP_MGMT_PARSE_OK);
    assert_int_equal(request.cmd, DP_MGMT_CMD_CONFIG_SHOW);
    assert_int_equal(consumed, 13U);
    assert_int_equal(parse("stat", 4U, &request, &consumed), DP_MGMT_PARSE_MORE);
    assert_int_equal(parse("pings\n", 6U, &request, &consumed), DP_MGMT_PARSE_BAD);
    assert_int_equal(consumed, 6U);
    assert_int_equal(parse("\n", 1U, &request, &consumed), DP_MGMT_PARSE_BAD);
    assert_int_equal(parse("pi\0g\n", 5U, &request, &consumed), DP_MGMT_PARSE_FATAL);

    assert_int_equal(parse("config load 5\nab", 16U, &request, &consumed), DP_MGMT_PARSE_MORE);
    assert_int_equal(consumed, 0U);
    assert_int_equal(parse("config load 5\nabcdeping\n", 24U, &request, &consumed),
                     DP_MGMT_PARSE_OK);
    assert_int_equal(request.cmd, DP_MGMT_CMD_CONFIG_LOAD);
    assert_int_equal(request.payload_len, 5U);
    assert_memory_equal(request.payload, "abcde", 5U);
    assert_int_equal(consumed, 19U);
    assert_int_equal(parse("config load 0\n", 14U, &request, &consumed), DP_MGMT_PARSE_OK);
    assert_int_equal(parse("config load 65537\n", 18U, &request, &consumed), DP_MGMT_PARSE_FATAL);
    assert_int_equal(parse("config load 1x\n", 15U, &request, &consumed), DP_MGMT_PARSE_FATAL);
    assert_int_equal(parse("config load 99999999\n", 21U, &request, &consumed),
                     DP_MGMT_PARSE_FATAL);

    memset(line, 'a', sizeof(line));
    assert_int_equal(parse(line, DP_MGMT_MAX_LINE - 1U, &request, &consumed), DP_MGMT_PARSE_MORE);
    assert_int_equal(parse(line, DP_MGMT_MAX_LINE, &request, &consumed), DP_MGMT_PARSE_FATAL);
    line[DP_MGMT_MAX_LINE - 1U] = '\n';
    assert_int_equal(parse(line, DP_MGMT_MAX_LINE, &request, &consumed), DP_MGMT_PARSE_BAD);
    assert_string_equal(dp_mgmt_cmd_name(DP_MGMT_CMD_CONFIG_LOAD), "config load");
}

static void test_out(void **state)
{
    char buf[80];
    struct dp_mgmt_out out;
    size_t i;

    (void)state;
    dp_mgmt_out_init(&out, buf, sizeof(buf));
    dp_mgmt_out_printf(&out, "{\"s\":");
    dp_mgmt_out_json_string(&out, "a\"b\\c\n\x01\xff");
    dp_mgmt_out_printf(&out, "}");
    dp_mgmt_out_finish(&out);
    assert_string_equal(buf, "{\"s\":\"a\\\"b\\\\c\\u000a\\u0001\\u00ff\"}\n");
    assert_int_equal(out.length, strlen(buf));

    dp_mgmt_out_init(&out, buf, sizeof(buf));
    for (i = 0U; i < 20U; i++) {
        dp_mgmt_out_printf(&out, "0123456789");
    }
    assert_true(out.overflow);
    dp_mgmt_out_finish(&out);
    assert_string_equal(buf, "{\"ok\":false,\"error\":\"response too large\"}\n");
    assert_true(out.length < sizeof(buf));
}

static struct dp_mgmt_shm g_shm;
static _Atomic bool g_writer_done;

static void *shm_writer(void *arg)
{
    struct dp_mgmt_snapshot *snap = calloc(1U, sizeof(*snap));
    uint64_t i;

    (void)arg;
    for (i = 1U; i <= 20000U; i++) {
        uint16_t c;

        snap->heartbeat = i;
        snap->packets = i * 3U;
        for (c = 0U; c < DP_CONF_MAX_LCORES; c++) {
            snap->cores[c].heartbeat = i;
        }
        dp_mgmt_shm_write(&g_shm, snap);
    }
    free(snap);
    atomic_store(&g_writer_done, true);
    return NULL;
}

static void test_shm_seqlock(void **state)
{
    struct dp_mgmt_snapshot *snap = calloc(1U, sizeof(*snap));
    pthread_t thread;
    uint64_t reads = 0U;
    uint64_t last = 0U;

    (void)state;
    assert_int_equal(sizeof(struct dp_mgmt_shm), sizeof(uint64_t) * (DP_MGMT_SNAP_WORDS + 1U));
    memset(&g_shm, 0, sizeof(g_shm));
    atomic_store(&g_shm.seq, 1U);
    assert_int_equal(dp_mgmt_shm_read(&g_shm, snap, 3U), -1);
    atomic_store(&g_shm.seq, 0U);
    atomic_store(&g_writer_done, false);
    assert_int_equal(pthread_create(&thread, NULL, shm_writer, NULL), 0);
    while (!atomic_load(&g_writer_done)) {
        if (dp_mgmt_shm_read(&g_shm, snap, 100U) == 0) {
            /* 一致副本：所有字段来自同一次写入，且心跳单调。 */
            assert_int_equal(snap->packets, snap->heartbeat * 3U);
            assert_int_equal(snap->cores[DP_CONF_MAX_LCORES - 1U].heartbeat, snap->heartbeat);
            assert_true(snap->heartbeat >= last);
            last = snap->heartbeat;
            reads++;
        }
    }
    assert_int_equal(pthread_join(thread, NULL), 0);
    assert_int_equal(dp_mgmt_shm_read(&g_shm, snap, 0U), 0);
    assert_int_equal(snap->heartbeat, 20000U);
    assert_true(reads > 0U);
    assert_int_equal(atomic_load(&g_shm.seq), 40000U);
    free(snap);
}

/* ---- 端到端：真实 Unix Socket ---- */

struct fixture {
    char dir[64];
    char sock[108];
    char shm[128];
    struct dp_cfgsw sw;
    struct dp_mgmt mgmt;
    struct dp_stats stats[2];
    struct dp_cfgsw_reader rt[2];
    _Atomic bool finished[2];
};

static struct fixture *g_fx;

static int connect_client(const char *path)
{
    struct sockaddr_un addr;
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);

    assert_true(fd >= 0);
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    (void)snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", path);
    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        (void)close(fd);
        return -1;
    }
    (void)fcntl(fd, F_SETFL, O_NONBLOCK);
    return fd;
}

/* 驱动管理线程 tick，直到收到 lines 行响应或收到 EOF。 */
static size_t pump(int fd, char *buf, size_t capacity, uint32_t lines)
{
    size_t length = 0U;
    uint32_t round;

    for (round = 0U; round < 400U; round++) {
        ssize_t got;
        uint32_t seen = 0U;
        size_t i;

        dp_mgmt_tick(&g_fx->mgmt, 5);
        got = recv(fd, buf + length, capacity - length - 1U, 0);
        if (got == 0) {
            break;
        }
        if (got > 0) {
            length += (size_t)got;
        }
        for (i = 0U; i < length; i++) {
            seen += buf[i] == '\n' ? 1U : 0U;
        }
        if (seen >= lines) {
            break;
        }
    }
    buf[length] = '\0';
    return length;
}

static void request(int fd, const char *text, size_t length, char *buf, size_t capacity,
                    uint32_t lines)
{
    assert_int_equal(send(fd, text, length, MSG_NOSIGNAL), (ssize_t)length);
    (void)pump(fd, buf, capacity, lines);
}

static int fixture_setup(void **state)
{
    struct dp_mgmt_params params;
    struct dp_config initial;
    char error[DP_MGMT_ERR_MAX];
    uint32_t i;

    g_fx = calloc(1U, sizeof(*g_fx));
    if (g_fx == NULL) {
        return -1;
    }
    (void)snprintf(g_fx->dir, sizeof(g_fx->dir), "/tmp/probe-mgmt-XXXXXX");
    if (mkdtemp(g_fx->dir) == NULL) {
        return -1;
    }
    (void)snprintf(g_fx->sock, sizeof(g_fx->sock), "%s/ctl.sock", g_fx->dir);
    (void)snprintf(g_fx->shm, sizeof(g_fx->shm), "%s/stats.shm", g_fx->dir);
    dp_cfgsw_defaults(&initial);
    if (dp_cfgsw_init(&g_fx->sw, NULL, &initial, error, sizeof(error)) != 0) {
        return -1;
    }
    memset(&params, 0, sizeof(params));
    params.instance_id = 3U;
    params.sched_name = "rtc";
    params.ctl_socket = g_fx->sock;
    params.stats_shm = g_fx->shm;
    params.stats_interval_ms = 100U;
    params.cfg_wait_ms = 10U;
    params.cfgsw = &g_fx->sw;
    if (dp_mgmt_init(&g_fx->mgmt, &params, error, sizeof(error)) != 0) {
        fprintf(stderr, "%s\n", error);
        return -1;
    }
    for (i = 0U; i < 2U; i++) {
        dp_stats_init(&g_fx->stats[i]);
        dp_cfgsw_reader_attach(&g_fx->rt[i], &g_fx->sw, NULL, 0U);
        g_fx->rt[i].measure_busy = i == 0U;
        atomic_init(&g_fx->finished[i], false);
        if (dp_mgmt_add_core(&g_fx->mgmt, (uint16_t)(i + 1U), DP_LCORE_ROLE_RTC_WORKER,
                             &g_fx->stats[i], &g_fx->rt[i], &g_fx->finished[i], NULL) != 0) {
            return -1;
        }
    }
    *state = g_fx;
    return 0;
}

static int fixture_teardown(void **state)
{
    (void)state;
    dp_mgmt_close(&g_fx->mgmt);
    (void)rmdir(g_fx->dir);
    free(g_fx);
    return 0;
}

static void test_socket_commands(void **state)
{
    static char buf[DP_MGMT_MAX_RESPONSE * 2U];
    char load[128];
    int fd;
    int n;

    (void)state;
    fd = connect_client(g_fx->sock);
    assert_true(fd >= 0);
    dp_stats_add(&g_fx->stats[0], DP_STAT_PACKETS, 5U);
    dp_stats_add(&g_fx->stats[1], DP_STAT_PACKETS, 7U);
    dp_stats_add(&g_fx->stats[1], DP_STAT_DROPS, 2U);
    dp_cfgsw_record_busy(&g_fx->rt[0], 11U);
    dp_cfgsw_record_busy(&g_fx->rt[0], 31U);

    request(fd, "ping\nversion\n", 13U, buf, sizeof(buf), 2U);
    assert_non_null(strstr(buf, "\"pong\":true"));
    assert_non_null(strstr(buf, "\"protocol\":2,\"snapshot_layout\":2"));

    request(fd, "stats\n", 6U, buf, sizeof(buf), 1U);
    assert_non_null(strstr(buf, "\"packets\":12,\"drops\":2"));
    assert_non_null(strstr(buf, "\"processing_drops\":2"));
    assert_non_null(strstr(buf, "\"overload_level\":0,\"overload_signals\":0"));
    assert_non_null(strstr(buf, "\"role\":\"rtc_worker\""));
    assert_non_null(strstr(buf, "\"tsc_hz\":"));
    assert_non_null(strstr(buf, "\"busy_tsc\":42"));
    assert_null(strstr(strstr(buf, "\"busy_tsc\":42") + 1, "\"busy_tsc\":"));

    n = snprintf(load, sizeof(load), "config load %zu\n%s", strlen("runtime.flags = 9\n"),
                 "runtime.flags = 9\n");
    request(fd, load, (size_t)n, buf, sizeof(buf), 1U);
    assert_non_null(strstr(buf, "{\"ok\":true,\"status\":\"ok\",\"version\":2"));
    assert_non_null(strstr(buf, "\"flags\":9"));
    n = snprintf(load, sizeof(load), "config load 12\nport.mtu = 1");
    request(fd, load, (size_t)n, buf, sizeof(buf), 1U);
    assert_non_null(strstr(buf, "\"ok\":false,\"status\":\"invalid\""));
    assert_non_null(strstr(buf, "\"version\":2}"));

    /* 读者未取新配置前 min_config_version 仍为 1；轮询一轮后为 2。 */
    request(fd, "status\n", 7U, buf, sizeof(buf), 1U);
    assert_non_null(strstr(buf, "\"config_version\":2,\"min_config_version\":1"));
    assert_non_null(strstr(buf, "\"core_status\":[{\"lcore\":1,\"role\":\"rtc_worker\""));
    dp_cfgsw_reader_round(&g_fx->rt[0]);
    dp_cfgsw_reader_round(&g_fx->rt[1]);
    request(fd, "status\n", 7U, buf, sizeof(buf), 1U);
    assert_non_null(strstr(buf, "\"config_version\":2,\"min_config_version\":2"));
    assert_non_null(strstr(buf, "\"stalled_cores\":0"));

    /* 卡死判定：心跳超过 DP_MGMT_STALL_MS 未变化且未退出。 */
    g_fx->mgmt.cores[1].last_change_ms -= DP_MGMT_STALL_MS + 100U;
    request(fd, "status\n", 7U, buf, sizeof(buf), 1U);
    assert_non_null(strstr(buf, "\"stalled_cores\":1"));
    atomic_store(&g_fx->finished[1], true);
    request(fd, "status\n", 7U, buf, sizeof(buf), 1U);
    assert_non_null(strstr(buf, "\"finished_cores\":1,\"stalled_cores\":0"));

    request(fd, "nope\nconfig show\n", 17U, buf, sizeof(buf), 2U);
    assert_non_null(strstr(buf, "{\"ok\":false,\"error\":\"unknown command\"}\n{\"ok\":true"));

    assert_false(dp_mgmt_stop_requested(&g_fx->mgmt));
    request(fd, "stop\n", 5U, buf, sizeof(buf), 1U);
    assert_true(dp_mgmt_stop_requested(&g_fx->mgmt));
    (void)close(fd);

    /* 半关闭：一次发出多条请求后关闭写端，全部请求仍得到响应。 */
    fd = connect_client(g_fx->sock);
    assert_true(fd >= 0);
    assert_int_equal(send(fd, "ping\nversion\nconfig show\nping\n", 30U, MSG_NOSIGNAL), 30);
    assert_int_equal(shutdown(fd, SHUT_WR), 0);
    (void)pump(fd, buf, sizeof(buf), 5U);
    assert_non_null(strstr(buf, "\"pong\":true"));
    assert_non_null(strstr(buf, "\"config_slots\""));
    assert_non_null(strstr(buf, "\"switches\""));
    {
        uint32_t lines = 0U;
        const char *p;

        for (p = buf; *p != '\0'; p++) {
            lines += *p == '\n' ? 1U : 0U;
        }
        assert_int_equal(lines, 4U);
    }
    (void)close(fd);

    /* 无法定界的请求：回错误后关闭连接。 */
    fd = connect_client(g_fx->sock);
    assert_true(fd >= 0);
    memset(buf, 'x', DP_MGMT_MAX_LINE + 10U);
    request(fd, buf, DP_MGMT_MAX_LINE + 10U, buf, sizeof(buf), 2U);
    assert_non_null(strstr(buf, "request line too long"));
    (void)close(fd);
}

static void test_socket_limits(void **state)
{
    static char buf[4096];
    int fds[DP_MGMT_MAX_CLIENTS + 1U];
    struct stat st;
    uint32_t i;
    int extra;

    (void)state;
    assert_int_equal(stat(g_fx->sock, &st), 0);
    assert_int_equal(st.st_mode & 0777, 0600);
    for (i = 0U; i < DP_MGMT_MAX_CLIENTS; i++) {
        fds[i] = connect_client(g_fx->sock);
        assert_true(fds[i] >= 0);
        dp_mgmt_tick(&g_fx->mgmt, 5);
    }
    extra = connect_client(g_fx->sock);
    assert_true(extra >= 0);
    (void)pump(extra, buf, sizeof(buf), 1U);
    assert_non_null(strstr(buf, "too many clients"));
    assert_int_equal(g_fx->mgmt.rejected_clients, 1U);
    (void)close(extra);
    for (i = 0U; i < DP_MGMT_MAX_CLIENTS; i++) {
        (void)close(fds[i]);
    }
    for (i = 0U; i < 5U; i++) {
        dp_mgmt_tick(&g_fx->mgmt, 5);
    }
}

static void test_overload_sample(void **state)
{
    struct dp_cfgsw sw;
    struct dp_config initial;
    struct dp_mgmt mgmt;
    struct dp_mgmt_params params = {.stats_interval_ms = 100U, .cfgsw = &sw};
    struct dp_port_rx_monitor rx;
    struct dp_stats stats;
    struct dp_cfgsw_reader reader;
    _Atomic bool finished = false;
    uint64_t request;

    (void)state;
    dp_cfgsw_defaults(&initial);
    assert_int_equal(dp_cfgsw_init(&sw, NULL, &initial, NULL, 0U), 0);
    assert_int_equal(dp_mgmt_init(&mgmt, &params, NULL, 0U), 0);
    dp_stats_init(&stats);
    dp_cfgsw_reader_attach(&reader, &sw, NULL, 0U);
    assert_int_equal(dp_mgmt_add_core(&mgmt, 1U, DP_LCORE_ROLE_RX, &stats, &reader, &finished, &rx),
                     0);
    request = atomic_load(rx.request);
    atomic_store(&rx.result, request | 1U);
    dp_mgmt_tick(&mgmt, 0);
    assert_int_equal(mgmt.snap.overload_signals, DP_OVERLOAD_RX_BACKLOG);
    assert_int_equal(mgmt.snap.overload_level, DP_OVERLOAD_NO_PCAP);
    assert_int_equal(mgmt.snap.overload_transitions, 1U);
    assert_int_equal(atomic_load(rx.request), request + 2U);
    mgmt.next_overload_ms = 0U;
    dp_mgmt_tick(&mgmt, 0);
    dp_mgmt_snapshot(&mgmt, &mgmt.snap);
    assert_int_equal(mgmt.snap.overload_signals, 0U);
    assert_int_equal(mgmt.snap.overload_level, DP_OVERLOAD_NO_PCAP);
    assert_false(mgmt.overload.quiet);
    dp_mgmt_close(&mgmt);
}

static void test_overload_unknown_ring_sample(void **state)
{
    static struct dp_pipeline pipeline;
    struct rte_ring ring = {.capacity = 64U};
    struct dp_pipe_ring link = {.ring = &ring, .capacity = 64U, .high = 48U};
    struct dp_cfgsw sw;
    struct dp_config initial;
    struct dp_mgmt mgmt;
    struct dp_mgmt_params params = {.stats_interval_ms = 100U, .cfgsw = &sw, .pipeline = &pipeline};
    uint64_t quiet_since_ms;

    (void)state;
    pipeline.links[0] = &link;
    pipeline.link_rings[0] = 1U;
    dp_cfgsw_defaults(&initial);
    assert_int_equal(dp_cfgsw_init(&sw, NULL, &initial, NULL, 0U), 0);
    assert_int_equal(dp_mgmt_init(&mgmt, &params, NULL, 0U), 0);
    rte_atomic_store_explicit(&ring.prod.tail, 48U, rte_memory_order_relaxed);
    dp_mgmt_tick(&mgmt, 0);
    assert_int_equal(mgmt.overload_signals, DP_OVERLOAD_RING_BACKLOG);
    assert_int_equal(dp_overload_level(&mgmt.overload), DP_OVERLOAD_NO_PCAP);

    rte_atomic_store_explicit(&ring.cons.tail, 48U, rte_memory_order_relaxed);
    mgmt.next_overload_ms = 0U;
    dp_mgmt_tick(&mgmt, 0);
    assert_true(mgmt.overload.quiet);
    quiet_since_ms = mgmt.overload.quiet_since_ms;

    rte_atomic_store_explicit(&ring.cons.tail, 49U, rte_memory_order_relaxed);
    mgmt.next_overload_ms = 0U;
    dp_mgmt_tick(&mgmt, 0);
    assert_int_equal(mgmt.overload_signals, 0U);
    assert_int_equal(dp_overload_level(&mgmt.overload), DP_OVERLOAD_NO_PCAP);
    assert_true(mgmt.overload.quiet);
    assert_true(mgmt.overload.paused);
    assert_int_equal(mgmt.overload.quiet_since_ms, quiet_since_ms);
    dp_mgmt_close(&mgmt);
}

static void test_shm_file_and_cleanup(void **state)
{
    struct dp_mgmt_snapshot *snap = calloc(1U, sizeof(*snap));
    struct dp_mgmt params_copy;
    char error[DP_MGMT_ERR_MAX];
    struct dp_mgmt *second = calloc(1U, sizeof(*second));
    struct dp_mgmt_params params;
    const struct dp_mgmt_shm *shm;
    struct stat st;
    int fd;

    (void)state;
    (void)params_copy;
    usleep(120000);
    dp_mgmt_tick(&g_fx->mgmt, 0);
    fd = open(g_fx->shm, O_RDONLY);
    assert_true(fd >= 0);
    shm = mmap(NULL, sizeof(*shm), PROT_READ, MAP_SHARED, fd, 0);
    assert_true(shm != MAP_FAILED);
    assert_int_equal(dp_mgmt_shm_read(shm, snap, 10U), 0);
    assert_int_equal(snap->magic, DP_MGMT_SNAP_MAGIC);
    assert_int_equal(snap->layout, DP_MGMT_SNAP_LAYOUT);
    assert_int_equal(snap->instance_id, 3U);
    assert_int_equal(snap->core_count, 2U);
    assert_int_equal(snap->packets, 12U);
    assert_int_equal(snap->config_version, 2U);
    assert_true(snap->heartbeat >= 2U);
    assert_true(snap->updated_ns > 0U);
    assert_int_equal(snap->state, DP_MGMT_STATE_RUNNING);
    assert_int_equal(snap->overload_level, DP_OVERLOAD_NORMAL);

    /* 同一路径已有活实例：第二个实例拒绝启动，且不破坏第一个的套接字。 */
    memset(&params, 0, sizeof(params));
    params.sched_name = "rtc";
    params.ctl_socket = g_fx->sock;
    params.stats_interval_ms = 100U;
    params.cfgsw = &g_fx->sw;
    assert_int_equal(dp_mgmt_init(second, &params, error, sizeof(error)), -1);
    assert_non_null(strstr(error, "in use"));
    assert_int_equal(access(g_fx->sock, F_OK), 0);

    /* 关闭：最终快照标记 STOPPING，套接字与共享内存文件被删除。 */
    dp_mgmt_close(&g_fx->mgmt);
    assert_int_equal(dp_mgmt_shm_read(shm, snap, 10U), 0);
    assert_int_equal(snap->state, DP_MGMT_STATE_STOPPING);
    assert_int_equal(access(g_fx->sock, F_OK), -1);
    assert_int_equal(access(g_fx->shm, F_OK), -1);
    (void)munmap((void *)shm, sizeof(*shm));
    (void)close(fd);

    /* 残留套接字文件（无监听者）被替换；非套接字文件拒绝覆盖。 */
    fd = socket(AF_UNIX, SOCK_STREAM, 0);
    {
        struct sockaddr_un addr;

        memset(&addr, 0, sizeof(addr));
        addr.sun_family = AF_UNIX;
        (void)snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", g_fx->sock);
        assert_int_equal(bind(fd, (struct sockaddr *)&addr, sizeof(addr)), 0);
    }
    (void)close(fd);
    assert_int_equal(dp_mgmt_init(second, &params, error, sizeof(error)), 0);
    dp_mgmt_close(second);
    fd = open(g_fx->sock, O_CREAT | O_WRONLY, 0600);
    (void)close(fd);
    assert_int_equal(dp_mgmt_init(second, &params, error, sizeof(error)), -1);
    assert_non_null(strstr(error, "non-socket"));
    (void)unlink(g_fx->sock);

    /* 快照路径上的非快照文件不被覆盖；遗留快照被替换，权限 0600。 */
    params.stats_shm = g_fx->shm;
    fd = open(g_fx->shm, O_CREAT | O_WRONLY, 0644);
    assert_int_equal(write(fd, "keep", 4U), 4);
    (void)close(fd);
    assert_int_equal(dp_mgmt_init(second, &params, error, sizeof(error)), -1);
    assert_non_null(strstr(error, "non-snapshot"));
    assert_int_equal(stat(g_fx->shm, &st), 0);
    assert_int_equal(st.st_size, 4);
    (void)unlink(g_fx->shm);
    /* 首次发布前退出遗留的空文件可被替换；FIFO 被拒绝且不阻塞。 */
    fd = open(g_fx->shm, O_CREAT | O_WRONLY, 0600);
    (void)close(fd);
    assert_int_equal(dp_mgmt_init(second, &params, error, sizeof(error)), 0);
    dp_mgmt_close(second);
    assert_int_equal(mkfifo(g_fx->shm, 0600), 0);
    assert_int_equal(dp_mgmt_init(second, &params, error, sizeof(error)), -1);
    assert_non_null(strstr(error, "non-snapshot"));
    (void)unlink(g_fx->shm);
    /* 布局 v1 遗留文件也可被 v2 替换。/ v2 replaces stale v1 snapshots. */
    {
        const uint32_t header[] = {DP_MGMT_SNAP_MAGIC, 1U};
        off_t v1_size =
            (off_t)(sizeof(uint64_t) + offsetof(struct dp_mgmt_snapshot, overload_level));

        fd = open(g_fx->shm, O_CREAT | O_WRONLY, 0600);
        assert_true(fd >= 0);
        assert_int_equal(ftruncate(fd, v1_size), 0);
        assert_int_equal(pwrite(fd, header, sizeof(header), sizeof(uint64_t)), sizeof(header));
        (void)close(fd);
        assert_int_equal(dp_mgmt_init(second, &params, error, sizeof(error)), 0);
        dp_mgmt_close(second);
    }
    assert_int_equal(dp_mgmt_init(second, &params, error, sizeof(error)), 0);
    second->stats_shm[0] = '\0';
    dp_mgmt_close(second);
    assert_int_equal(dp_mgmt_init(second, &params, error, sizeof(error)), 0);
    assert_int_equal(stat(g_fx->shm, &st), 0);
    assert_int_equal(st.st_mode & 0777, 0600);
    dp_mgmt_close(second);
    assert_int_equal(access(g_fx->shm, F_OK), -1);
    /* fixture_teardown 再次 close 必须安全。 */
    free(second);
    free(snap);
}

int main(void)
{
    const struct CMUnitTest pure[] = {
        cmocka_unit_test(test_parse),
        cmocka_unit_test(test_out),
        cmocka_unit_test(test_shm_seqlock),
        cmocka_unit_test(test_overload_sample),
        cmocka_unit_test(test_overload_unknown_ring_sample),
    };
    const struct CMUnitTest socket_tests[] = {
        cmocka_unit_test(test_socket_commands),
        cmocka_unit_test(test_socket_limits),
        cmocka_unit_test(test_shm_file_and_cleanup),
    };
    int failed = cmocka_run_group_tests(pure, NULL, NULL);

    return failed + cmocka_run_group_tests(socket_tests, fixture_setup, fixture_teardown);
}
