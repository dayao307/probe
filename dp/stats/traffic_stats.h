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
#define TRAFFIC_TOPN_CAPACITY 256U
#define TRAFFIC_TOPN_INDEX 512U
#define TRAFFIC_TOPN_KEY_MAX 64U
#define TRAFFIC_TOPN_DEFAULT 100U
#define TRAFFIC_HLL_PRECISION 8U
#define TRAFFIC_HLL_REGISTERS 256U
#define TRAFFIC_HLL_SOURCES TRAFFIC_TOPN_CAPACITY
#define TRAFFIC_CMS_DEPTH 4U
#define TRAFFIC_CMS_WIDTH 1024U
#define TRAFFIC_HASH_SEED UINT64_C(0x50524f4245543237)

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

/* TopN 维度；端口键含 L4 协议。 / TopN dimensions; port keys include the L4 protocol. */
enum traffic_topn_kind {
    TRAFFIC_TOPN_SRC_IP,
    TRAFFIC_TOPN_DST_IP,
    TRAFFIC_TOPN_SRC_PORT,
    TRAFFIC_TOPN_DST_PORT,
    TRAFFIC_TOPN_SESSION,
    TRAFFIC_TOPN_DOMAIN,
    TRAFFIC_TOPN_KINDS,
};

/* 规范键字节，hash 为全长原值的哈希；域名超长时 data 只保留前缀。
 * Canonical key bytes; hash covers the full input, long domains keep a prefix only. */
struct traffic_topn_key {
    uint64_t hash;
    uint8_t len;
    uint8_t truncated;
    uint8_t data[TRAFFIC_TOPN_KEY_MAX];
};

/* 有界键表：开放寻址索引 + 按 score 的最小堆。 / Bounded keyed table: probe index plus min-heap. */
struct traffic_table {
    uint32_t used;
    uint16_t heap[TRAFFIC_TOPN_CAPACITY];
    uint16_t pos[TRAFFIC_TOPN_CAPACITY];
    uint16_t index[TRAFFIC_TOPN_INDEX];
    uint64_t score[TRAFFIC_TOPN_CAPACITY];
    struct traffic_topn_key keys[TRAFFIC_TOPN_CAPACITY];
};

/* Space-Saving 摘要：score 为估计上界，error 为可能多计的量。归并结果按估计降序排列。
 * Space-Saving summary: score is the upper estimate, error the possible overcount. The merged
 * result is sorted by descending estimate and min_bound bounds any key not listed. */
struct traffic_topn {
    uint64_t total;
    uint64_t replaced;
    uint64_t min_bound;
    uint64_t error[TRAFFIC_TOPN_CAPACITY];
    uint64_t packets[TRAFFIC_TOPN_CAPACITY];
    struct traffic_table table;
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
    struct traffic_topn topn[TRAFFIC_TOPN_KINDS];
} __rte_cache_aligned;

/* 每源 IP 的两个 HLL（目的 IP、目的协议+端口）与失败连接数。
 * Per-source HLLs of destination IPs and protocol+ports, plus failed connections. */
struct traffic_hll_source {
    uint64_t failures;
    uint64_t packets;
    bool partial;
    uint8_t dst_ip[TRAFFIC_HLL_REGISTERS];
    uint8_t dst_port[TRAFFIC_HLL_REGISTERS];
};

/* 按目的 IP 的 Count-Min Sketch：包数、字节数、SYN 数。 / Count-Min Sketch keyed by destination IP.
 */
struct traffic_cms {
    uint64_t total[3];
    uint64_t cells[TRAFFIC_CMS_DEPTH][TRAFFIC_CMS_WIDTH][3];
};

enum traffic_cms_counter {
    TRAFFIC_CMS_PACKETS,
    TRAFFIC_CMS_BYTES,
    TRAFFIC_CMS_SYN,
};

/* 管理线程合并后的摘要窗口，供 probe-ana 消费。 / Merged summary window for probe-ana. */
struct traffic_sketch_result {
    uint64_t start_unix_s;
    uint32_t duration_s;
    uint32_t capacity;
    uint32_t used;
    uint32_t index_mask;
    uint64_t evicted;
    uint64_t hll_packets;
    struct traffic_cms cms;
    uint32_t *index;
    struct traffic_topn_key *keys;
    struct traffic_hll_source *sources;
};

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
/* sketch_s 为 HLL/CMS 窗口秒数，须整除 60。 / sketch_s is the HLL/CMS window and divides 60. */
struct traffic_stats_worker *traffic_stats_create(int socket, uint64_t origin_tsc, uint64_t tsc_hz,
                                                  uint64_t origin_unix_s, uint32_t sketch_s);
void traffic_stats_destroy(struct traffic_stats_worker *worker);

/* 阶段 ctx.user_data 指向本执行核的统计块。 / Point ctx.user_data at this core's worker. */
extern const struct dp_stage traffic_stats_stage;

/* 空闲核也要推进时钟；生产者不再提交早于水位的观测。
 * Advance idle producers as well; observations before the watermark are late. */
void traffic_stats_tick(struct traffic_stats_worker *worker, uint64_t now_tsc);
const struct dp_stats *traffic_stats_health(const struct traffic_stats_worker *worker);
const struct dp_stats *traffic_stats_sketch_health(const struct traffic_stats_worker *worker);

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

/* 每次 DNS 查询、HTTP Host 或 TLS SNI 调用一次；按 ASCII 小写并去掉末尾点。
 * Call once per DNS query, HTTP Host or TLS SNI; ASCII-lowercased without a trailing dot. */
bool traffic_stats_domain(struct traffic_stats_worker *worker, uint64_t now_tsc, const char *name,
                          size_t len);

/* 所有生产者已封口才消费；管理线程按分钟递增调用，每窗只消费一次。
 * Consume once in ascending minute order after every producer seals the window. */
bool traffic_stats_collect(struct traffic_stats_worker *const workers[], size_t count,
                           uint64_t start_unix_s, struct traffic_minute *out);

/* 在管理线程输出一条本地版本化 JSON 行；topn 为 1..CAPACITY。
 * Write one versioned JSON line on management; topn is 1..CAPACITY. */
bool traffic_stats_write(FILE *out, const struct traffic_minute *minute, uint32_t topn);

/* 合并结果由管理线程创建，可容纳 workers 个 Worker 的全部源。
 * Management-owned merge target sized for every source of `workers` workers. */
struct traffic_sketch_result *traffic_sketch_result_create(uint32_t workers);
void traffic_sketch_result_destroy(struct traffic_sketch_result *result);

/* 与分钟窗口相同的封口约定，start 对齐 sketch_s。 / Same sealing rule; start aligns to sketch_s. */
bool traffic_stats_sketch_collect(struct traffic_stats_worker *const workers[], size_t count,
                                  uint64_t start_unix_s, struct traffic_sketch_result *out);

/* 仅输出任一基数估计或失败数不小于 min_spread 的源。 / Emit sources reaching min_spread only. */
bool traffic_stats_sketch_write(FILE *out, const struct traffic_sketch_result *result,
                                uint64_t min_spread);

/* HLL 基数估计及 CMS 点查询（version 4/6，地址网络序）。
 * HLL cardinality and CMS point query (version 4/6, address in network order). */
uint64_t traffic_hll_estimate(const uint8_t registers[TRAFFIC_HLL_REGISTERS]);
uint64_t traffic_cms_estimate(const struct traffic_cms *cms, enum traffic_cms_counter counter,
                              uint8_t version, const void *address);

/* 读取 T20 硬件口径，并计算样本间差值；拒绝空区间、重置和倒序。
 * Adapt T20 counters; reject zero-length, reset and reversed intervals. */
void traffic_stats_port_sample(struct traffic_port_sample *out, uint64_t unix_s,
                               const struct dp_port_counters *nic, uint64_t queue_drops,
                               uint64_t processing_drops);
bool traffic_stats_port_delta(const struct traffic_port_sample *before,
                              const struct traffic_port_sample *after,
                              struct traffic_port_second *out);

#endif
