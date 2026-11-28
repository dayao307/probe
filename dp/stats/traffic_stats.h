#ifndef PROBE_TRAFFIC_STATS_H
#define PROBE_TRAFFIC_STATS_H

#include <stdio.h>

#include "dp_stage.h"
#include "stats.h"

#define TRAFFIC_STATS_PORTS 32U
#define TRAFFIC_STATS_WORKERS 128U
#define TRAFFIC_STATS_SLOTS 4U
#define TRAFFIC_STATS_KEYS 1024U
#define TRAFFIC_STATS_UNKNOWN_L2 UINT32_C(65536)

struct dp_port_counters;
struct flow_session_record;
struct traffic_stats_worker;

/* 频数与总量，允许从整数原值精确重算比率。 / Counts and totals preserve exact ratios. */
struct traffic_volume {
    uint64_t packets;
    uint64_t bytes;
    uint64_t sessions;
};

struct traffic_key_count {
    struct traffic_volume volume;
    uint32_t key;
    bool used;
};

struct traffic_distribution {
    struct traffic_key_count keys[TRAFFIC_STATS_KEYS];
    struct traffic_volume other;
};

struct traffic_latency {
    uint64_t count;
    uint64_t sum_us;
    uint64_t max_us;
};

/* 完整的固定分钟窗口；归并结果为管理线程私有。 / Complete fixed-minute, management-owned result. */
struct traffic_minute {
    uint64_t start_unix_s;
    struct traffic_volume total;
    struct traffic_volume ports[TRAFFIC_STATS_PORTS];
    struct traffic_volume other_port;
    struct traffic_distribution l2;
    struct traffic_volume l3[3];
    struct traffic_volume l4[256];
    struct traffic_distribution app;
    uint64_t lengths[7];
    uint64_t tcp_flags[256];
    uint64_t missing_tcp_flags;
    uint64_t tcp_attempts;
    uint64_t tcp_success;
    uint64_t tcp_packets;
    uint64_t tcp_retransmits;
    uint64_t tcp_zero_windows;
    uint64_t tcp_delta_records;
    struct traffic_latency tcp_rtt[2];
    struct traffic_latency http;
    uint64_t http_status[500];
    struct traffic_latency dns;
    uint64_t dns_failures;
} __rte_cache_aligned;

/* 秒级端口快照差值；单位分别为包/秒及比特/秒。 / Port sample deltas; rates in packets/s and bits/s.
 */
struct traffic_port_second {
    uint64_t packets;
    uint64_t bytes;
    uint64_t errors;
    uint64_t hardware_drops;
    uint64_t no_buffer;
    uint64_t queue_drops;
    uint64_t processing_drops;
    uint64_t pps;
    uint64_t bps;
};

/* 每项都是单调累计值；queue/processing 由按端口归因的 T20 计数器提供。
 * All fields are cumulative; T20 supplies per-port queue and processing counters. */
struct traffic_port_sample {
    uint64_t unix_s;
    uint64_t packets;
    uint64_t bytes;
    uint64_t errors;
    uint64_t hardware_drops;
    uint64_t no_buffer;
    uint64_t queue_drops;
    uint64_t processing_drops;
};

/* 初始化预分配；原点对应 UTC 分钟边界。 / Preallocate at init; anchor TSC to a UTC minute. */
struct traffic_stats_worker *traffic_stats_create(int socket, uint64_t origin_tsc, uint64_t tsc_hz,
                                                  uint64_t origin_unix_s);
void traffic_stats_destroy(struct traffic_stats_worker *worker);

/* 阶段 ctx.user_data 指向本执行核的统计块。 / Point ctx.user_data at this core's worker. */
extern const struct dp_stage traffic_stats_stage;

/* 空闲核也要推进时钟；生产者不再提交早于水位的观测。
 * Advance idle producers as well; observations before the watermark are late. */
void traffic_stats_tick(struct traffic_stats_worker *worker, uint64_t now_tsc);
const struct dp_stats *traffic_stats_health(const struct traffic_stats_worker *worker);

/* T22 最终话单适配；调用方须提供会话的 L2 类型或 UNKNOWN_L2。
 * Adapt final T22 records; caller supplies the session EtherType or UNKNOWN_L2. */
void traffic_stats_session(struct traffic_stats_worker *worker, uint64_t now_tsc, uint32_t l2,
                           const struct flow_session_record *record);

/* 解析器每个完成的事务仅调用一次；DNS rcode 为 12 位，时延单位微秒。
 * Parser calls once per completed transaction; DNS rcode is 12-bit, latency in microseconds. */
bool traffic_stats_http(struct traffic_stats_worker *worker, uint64_t now_tsc, uint16_t status,
                        uint64_t latency_us);
bool traffic_stats_dns(struct traffic_stats_worker *worker, uint64_t now_tsc, uint16_t rcode,
                       uint64_t latency_us);

/* 所有生产者已封口才消费；管理线程按分钟递增调用，每窗只消费一次。
 * Consume once in ascending minute order after every producer seals the window. */
bool traffic_stats_collect(struct traffic_stats_worker *const workers[], size_t count,
                           uint64_t start_unix_s, struct traffic_minute *out);

/* 在管理线程输出一条本地版本化 JSON 行。 / Write one versioned JSON line on management. */
bool traffic_stats_write(FILE *out, const struct traffic_minute *minute);

/* 读取 T20 硬件口径，并计算样本间差值；拒绝空区间、重置和倒序。
 * Adapt T20 counters; reject zero-length, reset and reversed intervals. */
void traffic_stats_port_sample(struct traffic_port_sample *out, uint64_t unix_s,
                               const struct dp_port_counters *nic, uint64_t queue_drops,
                               uint64_t processing_drops);
bool traffic_stats_port_delta(const struct traffic_port_sample *before,
                              const struct traffic_port_sample *after,
                              struct traffic_port_second *out);

#endif
