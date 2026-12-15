#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE
#endif

/* T20 管理线程实现，设计见 dp_mgmt.h。全部运行在管理核（冷路径）。 */
#include "dp_mgmt.h"

#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#include <rte_cycles.h>
#include <rte_ethdev.h>

#include "dp_lcore.h"
#include "dp_pipeline.h"
#include "dp_port.h"

_Static_assert(sizeof(struct dp_mgmt_snapshot) % sizeof(uint64_t) == 0U,
               "snapshot must be a whole number of 64-bit words");
_Static_assert(sizeof(struct dp_mgmt_core_snap) == 40U, "core snapshot layout");

static uint64_t clock_ms(clockid_t clock)
{
    struct timespec ts;

    (void)clock_gettime(clock, &ts);
    return (uint64_t)ts.tv_sec * 1000U + (uint64_t)ts.tv_nsec / 1000000U;
}

static uint64_t realtime_ns(void)
{
    struct timespec ts;

    (void)clock_gettime(CLOCK_REALTIME, &ts);
    return (uint64_t)ts.tv_sec * 1000000000U + (uint64_t)ts.tv_nsec;
}

static void mgmt_error(char *error, size_t capacity, const char *what, const char *path)
{
    if (error != NULL && capacity > 0U) {
        (void)snprintf(error, capacity, "%s %s: %s", what, path, strerror(errno));
    }
}

void dp_mgmt_shm_write(struct dp_mgmt_shm *shm, const struct dp_mgmt_snapshot *snap)
{
    uint64_t words[DP_MGMT_SNAP_WORDS];
    uint64_t seq;
    size_t i;

    memcpy(words, snap, sizeof(words));
    seq = atomic_load_explicit(&shm->seq, memory_order_relaxed);
    atomic_store_explicit(&shm->seq, seq + 1U, memory_order_relaxed);
    atomic_thread_fence(memory_order_release);
    for (i = 0U; i < DP_MGMT_SNAP_WORDS; i++) {
        atomic_store_explicit(&shm->words[i], words[i], memory_order_relaxed);
    }
    atomic_store_explicit(&shm->seq, seq + 2U, memory_order_release);
}

int dp_mgmt_shm_read(const struct dp_mgmt_shm *shm, struct dp_mgmt_snapshot *snap, uint32_t retries)
{
    uint64_t words[DP_MGMT_SNAP_WORDS];
    uint32_t attempt;
    size_t i;

    for (attempt = 0U; attempt <= retries; attempt++) {
        uint64_t begin = atomic_load_explicit(&shm->seq, memory_order_acquire);

        if ((begin & 1U) != 0U) {
            continue;
        }
        for (i = 0U; i < DP_MGMT_SNAP_WORDS; i++) {
            words[i] = atomic_load_explicit(&shm->words[i], memory_order_relaxed);
        }
        atomic_thread_fence(memory_order_acquire);
        if (atomic_load_explicit(&shm->seq, memory_order_relaxed) == begin) {
            memcpy(snap, words, sizeof(words));
            return 0;
        }
    }
    return -1;
}

static void client_reset(struct dp_mgmt_client *client)
{
    if (client->fd >= 0) {
        (void)close(client->fd);
    }
    client->fd = -1;
    client->closing = false;
    client->eof = false;
    client->in_len = 0U;
    client->out_len = 0U;
    client->out_off = 0U;
}

/* 已有活的实例在监听同一路径时拒绝启动；残留的套接字文件则删除。 */
static int prepare_socket_path(const char *path, char *error, size_t capacity)
{
    struct sockaddr_un addr;
    struct stat st;
    int saved;
    int fd;
    int rc;

    if (lstat(path, &st) != 0) {
        return errno == ENOENT ? 0 : (mgmt_error(error, capacity, "stat", path), -1);
    }
    if (!S_ISSOCK(st.st_mode)) {
        errno = EEXIST;
        mgmt_error(error, capacity, "refusing to replace non-socket", path);
        return -1;
    }
    fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        mgmt_error(error, capacity, "socket", path);
        return -1;
    }
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    memcpy(addr.sun_path, path, strlen(path) + 1U);
    rc = connect(fd, (const struct sockaddr *)&addr, sizeof(addr));
    saved = errno;
    (void)close(fd);
    /* 只有 ECONNREFUSED 表示无人监听；其他错误（如数据报套接字 EPROTOTYPE）视为占用。 */
    if (rc == 0 || saved != ECONNREFUSED) {
        errno = rc == 0 ? EADDRINUSE : saved;
        mgmt_error(error, capacity, "control socket in use by a live instance", path);
        return -1;
    }
    if (unlink(path) != 0) {
        mgmt_error(error, capacity, "unlink stale socket", path);
        return -1;
    }
    return 0;
}

static int open_socket(struct dp_mgmt *mgmt, char *error, size_t capacity)
{
    struct sockaddr_un addr;
    const char *path = mgmt->ctl_socket;
    size_t length = strlen(path);
    int fd;

    if (length >= sizeof(addr.sun_path)) {
        errno = ENAMETOOLONG;
        mgmt_error(error, capacity, "control socket path", path);
        return -1;
    }
    if (prepare_socket_path(path, error, capacity) != 0) {
        return -1;
    }
    fd = socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        mgmt_error(error, capacity, "socket", path);
        return -1;
    }
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    memcpy(addr.sun_path, path, length + 1U);
    if (bind(fd, (const struct sockaddr *)&addr, sizeof(addr)) != 0) {
        mgmt_error(error, capacity, "bind", path);
        (void)close(fd);
        return -1;
    }
    if (chmod(path, S_IRUSR | S_IWUSR) != 0 || listen(fd, (int)DP_MGMT_MAX_CLIENTS) != 0) {
        mgmt_error(error, capacity, "listen", path);
        (void)close(fd);
        (void)unlink(path);
        return -1;
    }
    mgmt->listen_fd = fd;
    return 0;
}

/* 只替换上次运行遗留的快照文件（普通文件、尺寸与魔数匹配），不覆盖任意已有文件。 */
static bool stale_snapshot(const char *path)
{
    struct stat st;
    uint32_t header[2];
    bool ok = false;
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);

    if (fd < 0) {
        return false;
    }
    /* 首次发布前退出会留下空文件或全零文件，也视为遗留快照。 */
    if (fstat(fd, &st) == 0 && S_ISREG(st.st_mode)) {
        off_t v1_size =
            (off_t)(sizeof(uint64_t) + offsetof(struct dp_mgmt_snapshot, overload_level));

        ok = st.st_size == 0;
        if ((st.st_size == (off_t)sizeof(struct dp_mgmt_shm) || st.st_size == v1_size) &&
            pread(fd, header, sizeof(header), (off_t)sizeof(uint64_t)) == (ssize_t)sizeof(header)) {
            ok = header[0] == DP_MGMT_SNAP_MAGIC || (header[0] == 0U && header[1] == 0U);
        }
    }
    (void)close(fd);
    return ok;
}

static int open_shm(struct dp_mgmt *mgmt, char *error, size_t capacity)
{
    const char *path = mgmt->stats_shm;
    size_t size = sizeof(struct dp_mgmt_shm);
    void *map;
    int fd;

    fd = open(path, O_RDWR | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, S_IRUSR | S_IWUSR);
    if (fd < 0 && errno == EEXIST) {
        if (!stale_snapshot(path)) {
            mgmt_error(error, capacity, "refusing to replace non-snapshot file", path);
            return -1;
        }
        if (unlink(path) != 0) {
            mgmt_error(error, capacity, "unlink stale stats shm", path);
            return -1;
        }
        fd = open(path, O_RDWR | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, S_IRUSR | S_IWUSR);
    }
    if (fd < 0) {
        mgmt_error(error, capacity, "open stats shm", path);
        return -1;
    }
    if (ftruncate(fd, (off_t)size) != 0) {
        mgmt_error(error, capacity, "ftruncate stats shm", path);
        (void)close(fd);
        (void)unlink(path);
        return -1;
    }
    map = mmap(NULL, size, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    (void)close(fd);
    if (map == MAP_FAILED) {
        mgmt_error(error, capacity, "mmap stats shm", path);
        (void)unlink(path);
        return -1;
    }
    mgmt->shm = map;
    mgmt->shm_size = size;
    return 0;
}

int dp_mgmt_init(struct dp_mgmt *mgmt, const struct dp_mgmt_params *params, char *error,
                 size_t capacity)
{
    uint32_t i;

    if (mgmt == NULL || params == NULL || params->cfgsw == NULL ||
        params->port_count > DP_CONF_MAX_PORTS ||
        (params->port_count > 0U && params->ports == NULL) || params->stats_interval_ms == 0U) {
        if (error != NULL && capacity > 0U) {
            (void)snprintf(error, capacity, "invalid management parameters");
        }
        return -1;
    }
    memset(mgmt, 0, sizeof(*mgmt));
    mgmt->params = *params;
    mgmt->listen_fd = -1;
    for (i = 0U; i < DP_MGMT_MAX_CLIENTS; i++) {
        mgmt->clients[i].fd = -1;
    }
    if (params->ctl_socket != NULL) {
        (void)snprintf(mgmt->ctl_socket, sizeof(mgmt->ctl_socket), "%s", params->ctl_socket);
    }
    if (params->stats_shm != NULL) {
        (void)snprintf(mgmt->stats_shm, sizeof(mgmt->stats_shm), "%s", params->stats_shm);
    }
    mgmt->params.ctl_socket = mgmt->ctl_socket;
    mgmt->params.stats_shm = mgmt->stats_shm;
    mgmt->state = DP_MGMT_STATE_RUNNING;
    mgmt->start_ms = clock_ms(CLOCK_MONOTONIC);
    mgmt->next_publish_ms = mgmt->start_ms;
    mgmt->next_overload_ms = mgmt->start_ms;
    dp_overload_init(&mgmt->overload);
    atomic_init(&mgmt->rx_sample_request, 2U);
    if (mgmt->ctl_socket[0] != '\0') {
        for (i = 0U; i < DP_MGMT_MAX_CLIENTS; i++) {
            mgmt->clients[i].in = malloc(DP_MGMT_MAX_REQUEST);
            mgmt->clients[i].out = malloc(DP_MGMT_MAX_RESPONSE);
            if (mgmt->clients[i].in == NULL || mgmt->clients[i].out == NULL) {
                if (error != NULL && capacity > 0U) {
                    (void)snprintf(error, capacity, "out of memory for control clients");
                }
                dp_mgmt_close(mgmt);
                return -1;
            }
        }
        if (open_socket(mgmt, error, capacity) != 0) {
            mgmt->ctl_socket[0] = '\0';
            dp_mgmt_close(mgmt);
            return -1;
        }
    }
    if (mgmt->stats_shm[0] != '\0' && open_shm(mgmt, error, capacity) != 0) {
        mgmt->stats_shm[0] = '\0';
        dp_mgmt_close(mgmt);
        return -1;
    }
    return 0;
}

int dp_mgmt_add_core(struct dp_mgmt *mgmt, uint16_t lcore, uint8_t role,
                     const struct dp_stats *stats, const struct dp_cfgsw_reader *rt,
                     const _Atomic bool *finished, struct dp_port_rx_monitor *rx_monitor)
{
    struct dp_mgmt_core_src *core;

    if (mgmt == NULL || stats == NULL || rt == NULL || finished == NULL ||
        mgmt->core_count >= DP_CONF_MAX_LCORES) {
        return -1;
    }
    core = &mgmt->cores[mgmt->core_count++];
    memset(core, 0, sizeof(*core));
    core->lcore = lcore;
    core->role = role;
    core->stats = stats;
    core->rt = rt;
    core->finished = finished;
    core->rx_monitor = rx_monitor;
    if (rx_monitor != NULL) {
        rx_monitor->request = &mgmt->rx_sample_request;
        rx_monitor->ports = mgmt->params.ports;
        rx_monitor->seen = 0U;
        atomic_init(&rx_monitor->result, 0U);
    }
    core->last_change_ms = clock_ms(CLOCK_MONOTONIC);
    return 0;
}

bool dp_mgmt_stop_requested(const struct dp_mgmt *mgmt)
{
    return mgmt != NULL && mgmt->stop_requested;
}

void dp_mgmt_snapshot(struct dp_mgmt *mgmt, struct dp_mgmt_snapshot *snap)
{
    const struct dp_cfgsw *sw = mgmt->params.cfgsw;
    uint64_t now = clock_ms(CLOCK_MONOTONIC);
    uint32_t min_version = UINT32_MAX;
    uint16_t i;

    memset(snap, 0, sizeof(*snap));
    snap->magic = DP_MGMT_SNAP_MAGIC;
    snap->layout = DP_MGMT_SNAP_LAYOUT;
    snap->heartbeat = mgmt->heartbeat;
    snap->updated_ns = realtime_ns();
    snap->uptime_ms = now - mgmt->start_ms;
    snap->pid = (uint32_t)getpid();
    snap->instance_id = mgmt->params.instance_id;
    snap->sched_mode = mgmt->params.sched_mode;
    snap->config_version = dp_cfgsw_current(sw)->version;
    snap->core_count = mgmt->core_count;
    snap->port_count = mgmt->params.port_count;
    snap->state = mgmt->state;
    snap->cfg_switches = sw->switches;
    snap->cfg_failures = sw->failures;
    snap->cfg_pending = dp_cfgsw_pending(sw);
    snap->requests = mgmt->requests;
    snap->overload_level = dp_overload_level(&mgmt->overload);
    snap->overload_signals = mgmt->overload_signals;
    snap->overload_transitions = mgmt->overload.transitions;
    for (i = 0U; i < mgmt->core_count; i++) {
        struct dp_mgmt_core_src *src = &mgmt->cores[i];
        struct dp_mgmt_core_snap *core = &snap->cores[i];
        bool finished = atomic_load_explicit(src->finished, memory_order_acquire);

        core->lcore = src->lcore;
        core->role = src->role;
        core->config_version = atomic_load_explicit(&src->rt->version_seen, memory_order_relaxed);
        core->heartbeat = atomic_load_explicit(&src->rt->heartbeat, memory_order_relaxed);
        core->packets = dp_stats_read(src->stats, DP_STAT_PACKETS);
        core->drops = dp_stats_read(src->stats, DP_STAT_DROPS);
        core->ring_full = dp_stats_read(src->stats, DP_STAT_RING_FULL);
        if (core->heartbeat != src->last_heartbeat) {
            src->last_heartbeat = core->heartbeat;
            src->last_change_ms = now;
        }
        if (finished) {
            core->flags |= DP_MGMT_CORE_FINISHED;
            snap->finished_cores++;
        } else {
            if (now - src->last_change_ms > DP_MGMT_STALL_MS) {
                core->flags |= DP_MGMT_CORE_STALLED;
                snap->stalled_cores++;
            }
            min_version = core->config_version < min_version ? core->config_version : min_version;
        }
        /* pipeline 每级都计包，总包数只取末级（RTC Worker / pipeline2 Worker / 检测核）。 */
        if (src->role == DP_LCORE_ROLE_RTC_WORKER || src->role == DP_LCORE_ROLE_WORKER ||
            src->role == DP_LCORE_ROLE_DETECT) {
            snap->packets += core->packets;
        }
        snap->drops += core->drops;
        snap->ring_full += core->ring_full;
        snap->mempool_exhausted += dp_stats_read(src->stats, DP_STAT_MEMPOOL_EXHAUSTED);
        snap->events += dp_stats_read(src->stats, DP_STAT_EVENTS);
    }
    snap->min_config_version = min_version == UINT32_MAX ? snap->config_version : min_version;
    for (i = 0U; i < mgmt->params.port_count; i++) {
        struct dp_port_counters counters;

        memset(&counters, 0, sizeof(counters));
        (void)dp_port_read_counters(mgmt->params.ports[i].port_id, &counters);
        snap->ports[i].ipackets = counters.ipackets;
        snap->ports[i].ibytes = counters.ibytes;
        snap->ports[i].imissed = counters.imissed;
        snap->ports[i].ierrors = counters.ierrors;
        snap->ports[i].rx_nombuf = counters.rx_nombuf;
    }
}

static const char *state_name(uint32_t state)
{
    return state == DP_MGMT_STATE_STOPPING ? "stopping" : "running";
}

static void print_overload(const struct dp_mgmt_snapshot *snap, struct dp_mgmt_out *out)
{
    dp_mgmt_out_printf(out,
                       ",\"overload_level\":%u,\"overload_signals\":%u"
                       ",\"overload_transitions\":%" PRIu64,
                       snap->overload_level, snap->overload_signals, snap->overload_transitions);
}

static void print_cores(const struct dp_mgmt *mgmt, struct dp_mgmt_out *out)
{
    const struct dp_mgmt_snapshot *snap = &mgmt->snap;
    uint16_t i;

    for (i = 0U; i < snap->core_count; i++) {
        const struct dp_mgmt_core_snap *core = &snap->cores[i];
        const struct dp_cfgsw_reader *reader = mgmt->cores[i].rt;

        dp_mgmt_out_printf(out,
                           "%s{\"lcore\":%u,\"role\":\"%s\",\"config_version\":%u"
                           ",\"heartbeat\":%" PRIu64 ",\"packets\":%" PRIu64 ",\"drops\":%" PRIu64
                           ",\"ring_full\":%" PRIu64 ",\"finished\":%s,\"stalled\":%s",
                           i == 0U ? "" : ",", core->lcore,
                           dp_lcore_role_name((enum dp_lcore_role)core->role), core->config_version,
                           core->heartbeat, core->packets, core->drops, core->ring_full,
                           (core->flags & DP_MGMT_CORE_FINISHED) != 0U ? "true" : "false",
                           (core->flags & DP_MGMT_CORE_STALLED) != 0U ? "true" : "false");
        if (reader->measure_busy) {
            dp_mgmt_out_printf(out, ",\"busy_tsc\":%" PRIu64,
                               atomic_load_explicit(&reader->busy_tsc, memory_order_relaxed));
        }
        dp_mgmt_out_printf(out, "}");
    }
}

static void handle_status(struct dp_mgmt *mgmt, struct dp_mgmt_out *out)
{
    struct dp_mgmt_snapshot *snap = &mgmt->snap;

    dp_mgmt_snapshot(mgmt, snap);
    dp_mgmt_out_printf(out, "{\"ok\":true,\"state\":\"%s\",\"instance\":%u,\"pid\":%u,\"mode\":",
                       state_name(snap->state), snap->instance_id, snap->pid);
    dp_mgmt_out_json_string(out, mgmt->params.sched_name);
    dp_mgmt_out_printf(out,
                       ",\"uptime_ms\":%" PRIu64 ",\"heartbeat\":%" PRIu64
                       ",\"config_version\":%u,\"min_config_version\":%u,\"cores\":%u"
                       ",\"finished_cores\":%u,\"stalled_cores\":%u,\"config_pending\":%" PRIu64,
                       snap->uptime_ms, snap->heartbeat, snap->config_version,
                       snap->min_config_version, snap->core_count, snap->finished_cores,
                       snap->stalled_cores, snap->cfg_pending);
    print_overload(snap, out);
    dp_mgmt_out_printf(out, ",\"core_status\":[");
    print_cores(mgmt, out);
    dp_mgmt_out_printf(out, "]}");
}

static void handle_stats(struct dp_mgmt *mgmt, struct dp_mgmt_out *out)
{
    struct dp_mgmt_snapshot *snap = &mgmt->snap;
    uint16_t i;

    dp_mgmt_snapshot(mgmt, snap);
    dp_mgmt_out_printf(out,
                       "{\"ok\":true,\"heartbeat\":%" PRIu64 ",\"uptime_ms\":%" PRIu64
                       ",\"packets\":%" PRIu64 ",\"drops\":%" PRIu64 ",\"ring_full\":%" PRIu64
                       ",\"mempool_exhausted\":%" PRIu64 ",\"events\":%" PRIu64
                       ",\"requests\":%" PRIu64 ",\"processing_drops\":%" PRIu64,
                       snap->heartbeat, snap->uptime_ms, snap->packets, snap->drops,
                       snap->ring_full, snap->mempool_exhausted, snap->events, snap->requests,
                       snap->drops >= snap->ring_full ? snap->drops - snap->ring_full : 0U);
    print_overload(snap, out);
    if (mgmt->core_count != 0U && mgmt->cores[0].rt->measure_busy) {
        dp_mgmt_out_printf(out, ",\"tsc_hz\":%" PRIu64, rte_get_tsc_hz());
    }
    dp_mgmt_out_printf(out, ",\"ports\":[");
    for (i = 0U; i < snap->port_count; i++) {
        const struct dp_mgmt_port_snap *port = &snap->ports[i];
        struct dp_port_link link;
        const uint16_t port_id = mgmt->params.ports[i].port_id;
        static const char *const xstats[] = {"mac_rx_send_app_good_pkt_num", "mac_rx_good_pkt_num",
                                             "mac_rx_send_app_bad_pkt_num"};

        dp_mgmt_out_printf(out,
                           "%s{\"index\":%u,\"ipackets\":%" PRIu64 ",\"ibytes\":%" PRIu64
                           ",\"imissed\":%" PRIu64 ",\"ierrors\":%" PRIu64
                           ",\"rx_nombuf\":%" PRIu64,
                           i == 0U ? "" : ",", i, port->ipackets, port->ibytes, port->imissed,
                           port->ierrors, port->rx_nombuf);
        if (mgmt->core_count != 0U && mgmt->cores[0].rt->measure_busy) {
            uint64_t ids[RTE_DIM(xstats)], values[RTE_DIM(xstats)];
            unsigned count = 0U;
            const char *names[RTE_DIM(xstats)];
            for (unsigned x = 0U; x < RTE_DIM(xstats); x++) {
                if (rte_eth_xstats_get_id_by_name(port_id, xstats[x], &ids[count]) == 0) {
                    names[count++] = xstats[x];
                }
            }
            if (count != 0U &&
                rte_eth_xstats_get_by_id(port_id, ids, values, count) == (int)count) {
                for (unsigned x = 0U; x < count; x++) {
                    dp_mgmt_out_printf(out, ",\"%s\":%" PRIu64, names[x], values[x]);
                }
            }
        }
        dp_mgmt_out_printf(out, ",\"link\":");
        if (dp_port_read_link(port_id, &link) != 0) {
            dp_mgmt_out_printf(out, "null,\"link_speed\":null}");
        } else {
            dp_mgmt_out_printf(out, "%s,\"link_speed\":", link.up ? "true" : "false");
            if (link.up && link.speed_mbps == 0U) {
                dp_mgmt_out_printf(out, "null}");
            } else {
                dp_mgmt_out_printf(out, "%" PRIu32 "}", link.speed_mbps);
            }
        }
    }
    dp_mgmt_out_printf(out, "],\"cores\":[");
    print_cores(mgmt, out);
    dp_mgmt_out_printf(out, "]}");
}

static void print_config(struct dp_mgmt_out *out, const struct dp_config *config)
{
    dp_mgmt_out_printf(out,
                       "\"version\":%u,\"flow_timeout_s\":%u,\"max_parse_bytes\":%u"
                       ",\"max_event_tlvs\":%u,\"flags\":%u",
                       config->version, config->flow_timeout_seconds, config->max_parse_bytes,
                       config->max_event_tlvs, config->flags);
}

static void handle_config_load(struct dp_mgmt *mgmt, const struct dp_mgmt_request *request,
                               struct dp_mgmt_out *out)
{
    struct dp_cfgsw *sw = mgmt->params.cfgsw;
    char error[DP_CFGSW_ERR_MAX];
    enum dp_cfgsw_status status;

    error[0] = '\0';
    status = dp_cfgsw_load_text(sw, request->payload, request->payload_len,
                                (uint64_t)mgmt->params.cfg_wait_ms * 1000U, error, sizeof(error));
    if (status == DP_CFGSW_OK || status == DP_CFGSW_OK_PENDING) {
        dp_mgmt_out_printf(out, "{\"ok\":true,\"status\":\"%s\",", dp_cfgsw_status_name(status));
        print_config(out, dp_cfgsw_current(sw));
        dp_mgmt_out_printf(out, "}");
        return;
    }
    dp_mgmt_out_printf(out,
                       "{\"ok\":false,\"status\":\"%s\",\"error\":", dp_cfgsw_status_name(status));
    dp_mgmt_out_json_string(out, error);
    dp_mgmt_out_printf(out, ",\"version\":%u}", dp_cfgsw_current(sw)->version);
}

void dp_mgmt_handle(struct dp_mgmt *mgmt, const struct dp_mgmt_request *request,
                    struct dp_mgmt_out *out)
{
    const struct dp_cfgsw *sw = mgmt->params.cfgsw;

    mgmt->requests++;
    switch (request->cmd) {
    case DP_MGMT_CMD_PING:
        dp_mgmt_out_printf(out, "{\"ok\":true,\"pong\":true,\"heartbeat\":%" PRIu64 "}",
                           mgmt->heartbeat);
        break;
    case DP_MGMT_CMD_VERSION:
        dp_mgmt_out_printf(out,
                           "{\"ok\":true,\"name\":\"probe-dp\",\"version\":\"%s\",\"protocol\":%u"
                           ",\"snapshot_layout\":%u,\"max_cores\":%u,\"max_ports\":%u"
                           ",\"max_clients\":%u,\"max_payload\":%u,\"config_slots\":%u}",
                           PROBE_DP_VERSION, DP_MGMT_PROTO_VERSION, DP_MGMT_SNAP_LAYOUT,
                           DP_CONF_MAX_LCORES, DP_CONF_MAX_PORTS, DP_MGMT_MAX_CLIENTS,
                           DP_MGMT_MAX_PAYLOAD, DP_CFGSW_SLOTS);
        break;
    case DP_MGMT_CMD_STATUS:
        handle_status(mgmt, out);
        break;
    case DP_MGMT_CMD_STATS:
        handle_stats(mgmt, out);
        break;
    case DP_MGMT_CMD_CONFIG_SHOW:
        dp_mgmt_out_printf(out, "{\"ok\":true,");
        print_config(out, dp_cfgsw_current(sw));
        dp_mgmt_out_printf(out,
                           ",\"switches\":%" PRIu64 ",\"failures\":%" PRIu64 ",\"pending\":%u}",
                           sw->switches, sw->failures, dp_cfgsw_pending(sw));
        break;
    case DP_MGMT_CMD_CONFIG_LOAD:
        handle_config_load(mgmt, request, out);
        break;
    case DP_MGMT_CMD_STOP:
        mgmt->stop_requested = true;
        dp_mgmt_out_printf(out, "{\"ok\":true,\"stopping\":true}");
        break;
    default:
        dp_mgmt_out_error(out, "unknown command");
        break;
    }
}

static void client_respond(struct dp_mgmt_client *client, struct dp_mgmt_out *out)
{
    dp_mgmt_out_finish(out);
    client->out_len = out->length;
    client->out_off = 0U;
}

/* 发送待发响应；返回 -1 表示连接已失效。 */
static int client_flush(struct dp_mgmt_client *client)
{
    while (client->out_off < client->out_len) {
        ssize_t sent = send(client->fd, client->out + client->out_off,
                            client->out_len - client->out_off, MSG_NOSIGNAL | MSG_DONTWAIT);

        if (sent < 0) {
            return errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR ? 0 : -1;
        }
        client->out_off += (size_t)sent;
    }
    client->out_len = 0U;
    client->out_off = 0U;
    return 0;
}

/* 每次最多处理一个请求：上一个响应发完前不读下一个请求（背压）。 */
static void client_process(struct dp_mgmt *mgmt, struct dp_mgmt_client *client)
{
    struct dp_mgmt_request request;
    struct dp_mgmt_out out;
    char error[DP_MGMT_ERR_MAX];
    enum dp_mgmt_parse parsed;
    size_t consumed = 0U;

    if (client->out_len > 0U || client->closing) {
        return;
    }
    parsed = dp_mgmt_parse_request(client->in, client->in_len, &request, &consumed, error,
                                   sizeof(error));
    if (parsed == DP_MGMT_PARSE_MORE) {
        return;
    }
    dp_mgmt_out_init(&out, client->out, DP_MGMT_MAX_RESPONSE);
    if (parsed == DP_MGMT_PARSE_OK) {
        dp_mgmt_handle(mgmt, &request, &out);
    } else {
        mgmt->requests++;
        dp_mgmt_out_error(&out, error);
    }
    client_respond(client, &out);
    if (parsed == DP_MGMT_PARSE_FATAL) {
        client->closing = true;
        client->in_len = 0U;
        return;
    }
    memmove(client->in, client->in + consumed, client->in_len - consumed);
    client->in_len -= consumed;
}

static void client_read(struct dp_mgmt *mgmt, struct dp_mgmt_client *client, uint64_t now)
{
    ssize_t got;

    if (client->closing || client->eof || client->in_len >= DP_MGMT_MAX_REQUEST) {
        return;
    }
    got = recv(client->fd, client->in + client->in_len, DP_MGMT_MAX_REQUEST - client->in_len,
               MSG_DONTWAIT);
    if (got == 0) {
        client->eof = true;
        return;
    }
    if (got < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) {
        client_reset(client);
        return;
    }
    if (got > 0) {
        client->in_len += (size_t)got;
        client->last_ms = now;
    }
    (void)mgmt;
}

static void accept_clients(struct dp_mgmt *mgmt, uint64_t now)
{
    for (;;) {
        int fd = accept(mgmt->listen_fd, NULL, NULL);
        uint32_t i;

        if (fd < 0) {
            return;
        }
        if (fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) | O_NONBLOCK) != 0 ||
            fcntl(fd, F_SETFD, FD_CLOEXEC) != 0) {
            (void)close(fd);
            continue;
        }
        for (i = 0U; i < DP_MGMT_MAX_CLIENTS; i++) {
            if (mgmt->clients[i].fd < 0) {
                break;
            }
        }
        if (i == DP_MGMT_MAX_CLIENTS) {
            static const char busy[] = "{\"ok\":false,\"error\":\"too many clients\"}\n";

            (void)send(fd, busy, sizeof(busy) - 1U, MSG_NOSIGNAL | MSG_DONTWAIT);
            (void)close(fd);
            mgmt->rejected_clients++;
            continue;
        }
        mgmt->clients[i].fd = fd;
        mgmt->clients[i].closing = false;
        mgmt->clients[i].in_len = 0U;
        mgmt->clients[i].out_len = 0U;
        mgmt->clients[i].out_off = 0U;
        mgmt->clients[i].last_ms = now;
    }
}

static void serve(struct dp_mgmt *mgmt, int timeout_ms)
{
    struct pollfd fds[DP_MGMT_MAX_CLIENTS + 1U];
    uint32_t map[DP_MGMT_MAX_CLIENTS + 1U];
    nfds_t count = 0U;
    uint64_t now;
    uint32_t i;

    if (mgmt->listen_fd < 0) {
        (void)poll(NULL, 0U, timeout_ms);
        return;
    }
    fds[count].fd = mgmt->listen_fd;
    fds[count].events = POLLIN;
    fds[count].revents = 0;
    count++;
    for (i = 0U; i < DP_MGMT_MAX_CLIENTS; i++) {
        struct dp_mgmt_client *client = &mgmt->clients[i];

        if (client->fd < 0) {
            continue;
        }
        fds[count].fd = client->fd;
        fds[count].events = (short)(client->out_len > 0U ? POLLOUT : client->eof ? 0 : POLLIN);
        fds[count].revents = 0;
        map[count] = i;
        count++;
    }
    if (poll(fds, count, timeout_ms) < 0) {
        return;
    }
    now = clock_ms(CLOCK_MONOTONIC);
    for (i = 1U; i < count; i++) {
        struct dp_mgmt_client *client = &mgmt->clients[map[i]];

        if ((fds[i].revents & (POLLERR | POLLNVAL)) != 0 ||
            ((fds[i].revents & POLLHUP) != 0 && (fds[i].revents & POLLIN) == 0)) {
            client_reset(client);
            continue;
        }
        if ((fds[i].revents & POLLIN) != 0) {
            client_read(mgmt, client, now);
        }
        if (client->fd < 0) {
            continue;
        }
        /* 流水线请求：响应发完就继续处理缓冲中的下一条；发送阻塞或无完整请求时停止。 */
        for (;;) {
            size_t before = client->in_len;

            client_process(mgmt, client);
            if (client_flush(client) != 0 || client->out_len > 0U || client->closing ||
                client->in_len == before) {
                break;
            }
        }
        if (client->fd >= 0 && (client_flush(client) != 0 ||
                                (client->out_len == 0U && (client->closing || client->eof)) ||
                                now - client->last_ms > DP_MGMT_CLIENT_IDLE_MS)) {
            client_reset(client);
        }
    }
    if ((fds[0].revents & POLLIN) != 0) {
        accept_clients(mgmt, now);
    }
}

static void publish(struct dp_mgmt *mgmt)
{
    mgmt->heartbeat++;
    dp_mgmt_snapshot(mgmt, &mgmt->snap);
    if (mgmt->shm != NULL) {
        dp_mgmt_shm_write(mgmt->shm, &mgmt->snap);
    }
}

static void sample_overload(struct dp_mgmt *mgmt, uint64_t now)
{
    uint64_t request = atomic_load_explicit(&mgmt->rx_sample_request, memory_order_relaxed);
    uint32_t signals = 0U;
    bool complete = true;
    bool rings_complete = true;
    uint16_t i;

    for (i = 0U; i < mgmt->params.port_count; i++) {
        struct dp_port_counters counters = {0};
        bool valid = dp_port_read_counters(mgmt->params.ports[i].port_id, &counters) == 0;

        if (dp_overload_rx_missed(&mgmt->overload_rx[i], valid, counters.imissed)) {
            signals |= DP_OVERLOAD_RX_MISSED;
        }
        complete = complete && valid;
    }
    for (i = 0U; i < mgmt->core_count; i++) {
        const struct dp_mgmt_core_src *core = &mgmt->cores[i];

        if (core->rx_monitor != NULL &&
            !atomic_load_explicit(core->finished, memory_order_acquire)) {
            uint64_t result = atomic_load_explicit(&core->rx_monitor->result, memory_order_acquire);

            if ((result & ~UINT64_C(1)) != request) {
                complete = false;
            } else if ((result & 1U) != 0U) {
                signals |= DP_OVERLOAD_RX_BACKLOG;
            }
        }
    }
    atomic_store_explicit(&mgmt->rx_sample_request, request + 2U, memory_order_release);
    if (mgmt->params.pipeline != NULL &&
        dp_pipeline_pressure(mgmt->params.pipeline, &rings_complete) != 0U) {
        signals |= DP_OVERLOAD_RING_BACKLOG;
    }
    if (!rings_complete && complete && signals == 0U) {
        dp_overload_pause(&mgmt->overload);
    } else {
        dp_overload_update(&mgmt->overload, now, signals, complete);
    }
    mgmt->overload_signals = signals;
}

void dp_mgmt_tick(struct dp_mgmt *mgmt, int timeout_ms)
{
    uint64_t now;

    if (mgmt == NULL) {
        return;
    }
    serve(mgmt, timeout_ms);
    (void)dp_cfgsw_poll(mgmt->params.cfgsw);
    now = clock_ms(CLOCK_MONOTONIC);
    if (now >= mgmt->next_overload_ms) {
        sample_overload(mgmt, now);
        mgmt->next_overload_ms = now + DP_OVERLOAD_SAMPLE_MS;
    }
    if (now >= mgmt->next_publish_ms) {
        publish(mgmt);
        mgmt->next_publish_ms = now + mgmt->params.stats_interval_ms;
    }
}

void dp_mgmt_close(struct dp_mgmt *mgmt)
{
    uint32_t i;

    if (mgmt == NULL) {
        return;
    }
    for (i = 0U; i < DP_MGMT_MAX_CLIENTS; i++) {
        client_reset(&mgmt->clients[i]);
        free(mgmt->clients[i].in);
        free(mgmt->clients[i].out);
        mgmt->clients[i].in = NULL;
        mgmt->clients[i].out = NULL;
    }
    if (mgmt->listen_fd >= 0) {
        (void)close(mgmt->listen_fd);
        mgmt->listen_fd = -1;
        (void)unlink(mgmt->ctl_socket);
    }
    if (mgmt->shm != NULL) {
        mgmt->state = DP_MGMT_STATE_STOPPING;
        publish(mgmt);
        (void)munmap(mgmt->shm, mgmt->shm_size);
        mgmt->shm = NULL;
        (void)unlink(mgmt->stats_shm);
    }
}
