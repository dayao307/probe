#ifndef PROBE_DP_MGMT_H
#define PROBE_DP_MGMT_H

/*
 * T20 管理线程（实现方案 3.1、3.14 节；DP-IF-01/02/04）。运行在主 lcore（管理核），全部为冷路径：
 *   - Unix Socket 控制协议（dp_mgmt_proto.h）：非阻塞 poll，最多 DP_MGMT_MAX_CLIENTS 个连接，
 *     每连接收发缓冲在初始化时一次性分配，请求/响应均有长度上限；套接字权限 0600。
 *   - RCU 配置切换：config load 交给 dp_cfgsw；失败保持旧版本并回报。
 *   - 统计汇总：只读各核 cache line 对齐的原子计数器与端口计数，不在热路径加锁。
 *   - 心跳：每 stats_interval_ms 生成一次快照写入共享内存（seqlock），heartbeat 加一、
 *     updated_ns 为 CLOCK_REALTIME；控制面据 updated_ns 判定数据面存活。各核心跳
 *     （dp_cfgsw_reader.heartbeat）超过 DP_MGMT_STALL_MS 不变且未退出即记为卡死。
 *
 * T20 management thread on the main lcore (cold path only): Unix socket control protocol with
 * non-blocking poll, at most DP_MGMT_MAX_CLIENTS connections, buffers allocated once at init and
 * bounded requests/responses, socket mode 0600; RCU config switching via dp_cfgsw (failure keeps
 * the old version); stats aggregation that only reads per-core cache-aligned atomic counters and
 * port counters; heartbeat: every stats_interval_ms a snapshot is published to shared memory
 * (seqlock) with heartbeat + 1 and updated_ns (CLOCK_REALTIME). A core whose heartbeat does not
 * change for DP_MGMT_STALL_MS while not finished is reported as stalled.
 */

#include <stdatomic.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "dp_cfgsw.h"
#include "dp_conf.h"
#include "dp_mgmt_proto.h"
#include "dp_overload.h"
#include "stats.h"

struct dp_pipeline;
struct dp_port_info;
struct dp_port_rx_monitor;

#ifndef PROBE_DP_VERSION
#define PROBE_DP_VERSION "0.1.0"
#endif

#define DP_MGMT_MAX_CLIENTS 8U
#define DP_MGMT_STALL_MS 2000U
#define DP_MGMT_CLIENT_IDLE_MS 30000U
#define DP_MGMT_ERR_MAX 160U
/* 共享内存快照魔数 "PDST"（小端）与布局版本 / Snapshot magic "PDST" and layout version. */
#define DP_MGMT_SNAP_MAGIC 0x54534450U
#define DP_MGMT_SNAP_LAYOUT 2U

/* 快照状态 / Snapshot state. */
enum dp_mgmt_state {
    DP_MGMT_STATE_RUNNING = 1,
    DP_MGMT_STATE_STOPPING = 2,
};

/* 每核快照标志 / Per-core snapshot flags. */
#define DP_MGMT_CORE_FINISHED 0x01U
#define DP_MGMT_CORE_STALLED 0x02U

/* 每核快照（40 字节）/ Per-core snapshot (40 bytes). */
struct dp_mgmt_core_snap {
    uint16_t lcore;
    uint8_t role;
    uint8_t flags;
    uint32_t config_version;
    uint64_t heartbeat;
    uint64_t packets;
    uint64_t drops;
    uint64_t ring_full;
};

/* 每端口快照 / Per-port snapshot. */
struct dp_mgmt_port_snap {
    uint64_t ipackets;
    uint64_t ibytes;
    uint64_t imissed;
    uint64_t ierrors;
    uint64_t rx_nombuf;
};

/*
 * 统计快照：共享内存布局 v2，全部字段小端、自然对齐、总长为 8 的倍数（布局见 dp/core/README）。
 * Stats snapshot: shared-memory layout v2, little-endian, naturally aligned, size multiple of 8.
 */
struct dp_mgmt_snapshot {
    uint32_t magic;
    uint32_t layout;
    uint64_t heartbeat;
    uint64_t updated_ns;
    uint64_t uptime_ms;
    uint32_t pid;
    uint16_t instance_id;
    uint16_t sched_mode;
    uint32_t config_version;
    uint16_t core_count;
    uint16_t port_count;
    uint32_t state;
    uint32_t stalled_cores;
    uint32_t finished_cores;
    uint32_t min_config_version;
    uint64_t packets;
    uint64_t drops;
    uint64_t ring_full;
    uint64_t mempool_exhausted;
    uint64_t events;
    uint64_t cfg_switches;
    uint64_t cfg_failures;
    uint64_t cfg_pending;
    uint64_t requests;
    struct dp_mgmt_port_snap ports[DP_CONF_MAX_PORTS];
    struct dp_mgmt_core_snap cores[DP_CONF_MAX_LCORES];
    uint32_t overload_level;
    uint32_t overload_signals;
    uint64_t overload_transitions;
};

#define DP_MGMT_SNAP_WORDS (sizeof(struct dp_mgmt_snapshot) / sizeof(uint64_t))

/*
 * 共享内存段：seq 为奇数表示写入中（seqlock）；读者重读 seq 一致且为偶数才采用。
 * Shared-memory segment: odd seq means a write is in progress; readers accept a copy only when
 * seq is even and unchanged across the copy.
 */
struct dp_mgmt_shm {
    _Atomic uint64_t seq;
    _Atomic uint64_t words[DP_MGMT_SNAP_WORDS];
};

/* 写快照（唯一写者）/ Publish a snapshot (single writer). */
void dp_mgmt_shm_write(struct dp_mgmt_shm *shm, const struct dp_mgmt_snapshot *snap);
/* 读快照，最多重试 retries 次；成功返回 0 / Read a consistent copy; 0 on success. */
int dp_mgmt_shm_read(const struct dp_mgmt_shm *shm, struct dp_mgmt_snapshot *snap,
                     uint32_t retries);

/* 被汇总的数据面核 / A data-plane core being aggregated. */
struct dp_mgmt_core_src {
    uint16_t lcore;
    uint8_t role;
    const struct dp_stats *stats;
    const struct dp_cfgsw_reader *rt;
    const _Atomic bool *finished;
    const struct dp_port_rx_monitor *rx_monitor;
    uint64_t last_heartbeat;
    uint64_t last_change_ms;
};

/* 管理线程参数 / Management thread parameters. */
struct dp_mgmt_params {
    uint16_t instance_id;
    uint16_t sched_mode;
    const char *sched_name;
    /* NULL 或空串表示关闭 / NULL or empty disables. */
    const char *ctl_socket;
    const char *stats_shm;
    uint32_t stats_interval_ms;
    uint32_t cfg_wait_ms;
    uint16_t port_count;
    struct dp_cfgsw *cfgsw;
    const struct dp_port_info *ports;
    const struct dp_pipeline *pipeline;
};

/* 一个控制连接 / One control connection. */
struct dp_mgmt_client {
    int fd;
    bool closing;
    /* 对端已半关闭写端：处理完缓冲中的请求后关闭 / Peer shut down writing; close after draining. */
    bool eof;
    char *in;
    size_t in_len;
    char *out;
    size_t out_len;
    size_t out_off;
    uint64_t last_ms;
};

/* 管理线程状态，只由管理线程访问 / Management state, accessed by the management thread only. */
struct dp_mgmt {
    struct dp_mgmt_params params;
    char ctl_socket[DP_CONF_SOCK_PATH_MAX];
    char stats_shm[DP_CONF_PATH_MAX];
    int listen_fd;
    struct dp_mgmt_client clients[DP_MGMT_MAX_CLIENTS];
    struct dp_mgmt_shm *shm;
    size_t shm_size;
    struct dp_mgmt_core_src cores[DP_CONF_MAX_LCORES];
    uint16_t core_count;
    uint64_t start_ms;
    uint64_t next_publish_ms;
    uint64_t heartbeat;
    uint64_t requests;
    uint64_t rejected_clients;
    uint32_t state;
    bool stop_requested;
    struct dp_overload overload;
    struct dp_overload_rx overload_rx[DP_CONF_MAX_PORTS];
    uint64_t next_overload_ms;
    _Atomic uint64_t rx_sample_request;
    uint32_t overload_signals;
    struct dp_mgmt_snapshot snap;
};

/* 打开套接字与共享内存、分配连接缓冲 / Open socket and shm, allocate client buffers. */
int dp_mgmt_init(struct dp_mgmt *mgmt, const struct dp_mgmt_params *params, char *error,
                 size_t capacity);
/* 登记一个数据面核（启动 Worker 前）/ Register a data-plane core (before launch). */
int dp_mgmt_add_core(struct dp_mgmt *mgmt, uint16_t lcore, uint8_t role,
                     const struct dp_stats *stats, const struct dp_cfgsw_reader *rt,
                     const _Atomic bool *finished, struct dp_port_rx_monitor *rx_monitor);
/*
 * 一个管理周期：最多等待 timeout_ms 处理控制连接，回收旧配置，到期则发布快照与心跳。
 * One management round: serve connections for up to timeout_ms, reclaim old configs, and publish
 * the snapshot and heartbeat when due.
 */
void dp_mgmt_tick(struct dp_mgmt *mgmt, int timeout_ms);
/* 收到 stop 命令后为真 / True once a stop command was received. */
bool dp_mgmt_stop_requested(const struct dp_mgmt *mgmt);
/* 生成当前快照（同时更新卡死判定）/ Build the current snapshot (updates stall detection). */
void dp_mgmt_snapshot(struct dp_mgmt *mgmt, struct dp_mgmt_snapshot *snap);
/* 处理一个已解析请求，响应写入 out（不含 finish）/ Handle one request into out. */
void dp_mgmt_handle(struct dp_mgmt *mgmt, const struct dp_mgmt_request *request,
                    struct dp_mgmt_out *out);
/* 发布最终快照（STOPPING）、关闭连接、删除套接字与共享内存文件 / Final snapshot and cleanup. */
void dp_mgmt_close(struct dp_mgmt *mgmt);

#endif
