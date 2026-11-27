#ifndef PROBE_OUTPUT_H
#define PROBE_OUTPUT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "dp_common.h"
#include "event.h"

#define DP_OUTPUT_MAX_WORKERS 128U
#define DP_OUTPUT_TYPE_MASK(type) (UINT32_C(1) << ((type)-1U))
#define DP_OUTPUT_ALL_TYPES ((UINT32_C(1) << DP_EVENT_STAT) - 1U)

/* 每个 Worker 独占生产权；归还环由输出线程生产。 / One producing Worker; output produces recycling
 * entries. */
struct dp_output_queue {
    struct dp_event_spsc_ring ready __rte_cache_aligned;
    struct dp_event_spsc_ring free __rte_cache_aligned;
    uint32_t stride;
    _Atomic uint64_t full __rte_cache_aligned;
    _Atomic uint64_t invalid;
} __rte_cache_aligned;

/* 调用方预分配两个槽数组和 capacity * stride 字节，直到线程停止。 / Caller owns preallocated
 * storage through stop. */
bool dp_output_queue_init(struct dp_output_queue *queue, struct dp_event_slot *ready,
                          struct dp_event_slot *recycle, uint8_t *arena, size_t arena_size,
                          uint32_t capacity, uint32_t stride);

/* 复制二进制事件；满则立即计数并返回。 / Copy a binary event; count and return immediately if full.
 */
bool dp_output_submit(struct dp_output_queue *queue, const uint8_t *event, uint32_t length);

/* 消费者取出并归还槽；归还后不得再读。 / Consumer takes and releases slots; no reads after release.
 */
bool dp_output_take(struct dp_output_queue *queue, struct dp_event_slot *slot);
void dp_output_release(struct dp_output_queue *queue, const struct dp_event_slot *slot);

/* JSON 与元数据由输出线程持有；使用 dp_output_json_clear 释放。 / Output owns JSON and metadata;
 * release with dp_output_json_clear. */
struct dp_output_json {
    char *data;
    size_t length;
    uint64_t session_id;
    uint64_t ts_ns;
    uint16_t type;
};

bool dp_output_serialize(const uint8_t *data, size_t length, struct dp_output_json *result);
void dp_output_json_clear(struct dp_output_json *json);

enum dp_output_syslog_format { DP_OUTPUT_RFC5424, DP_OUTPUT_RFC3164 };
enum dp_output_syslog_transport { DP_OUTPUT_UDP, DP_OUTPUT_TCP, DP_OUTPUT_TLS };

/* mask 为 0 禁用目的地；Kafka topics 以 dp_event_type 为下标。 / Zero mask disables a sink; Kafka
 * topics are indexed by event type. */
struct dp_output_config {
    uint32_t file_mask;
    const char *file_path;
    struct {
        uint32_t mask;
        enum dp_output_syslog_format format;
        enum dp_output_syslog_transport transport;
        const char *host;
        const char *port;
        const char *hostname;
        const char *ca_file;
        unsigned priority;
    } syslog;
    struct {
        uint32_t mask;
        const char *brokers;
        const char *topics[DP_EVENT_STAT + 1U];
        const char *compression;
        const char *security_protocol;
        const char *ca_file;
        const char *sasl_mechanism;
        const char *sasl_username;
        const char *sasl_password;
    } kafka;
};

struct dp_output_stats {
    uint64_t processed;
    uint64_t invalid;
    uint64_t file_errors;
    uint64_t syslog_errors;
    uint64_t kafka_errors;
    uint64_t kafka_delivered;
};

struct dp_output;

/* 队列数组与存储保持有效；配置只在 start 期间读取。 / Queues must outlive the thread; configuration
 * is read during start. */
struct dp_output *dp_output_start(const struct dp_output_config *config,
                                  struct dp_output_queue *const *queues, size_t count);

/* 先停止生产，再排空、等待线程并取最终计数。 / Stop producers first, then drain, join and take
 * final counters. */
void dp_output_stop(struct dp_output *output, struct dp_output_stats *stats);

#endif
