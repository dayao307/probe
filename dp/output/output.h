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
#define DP_OUTPUT_SPOOL_DEFAULT_BYTES (UINT64_C(50) * 1000U * 1000U * 1000U)
#define DP_OUTPUT_SPOOL_DEFAULT_DIRECTORY "/data/spool"
#define DP_OUTPUT_MAX_PLUGINS 8U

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

/* 仅在 write 调用内有效的事件视图。 / Event view borrowed only for the write call. */
struct dp_output_event_view {
    const uint8_t *event;
    size_t length;
    const struct dp_output_json *json;
};

/* 调用方拥有 context；open 在启动时调用，write/flush 在输出线程调用，close 在停止或启动失败
 * 时调用。返回 false 计为失败；插件自行管理重试。 / Caller owns context; open runs during
 * startup, write/flush on the output thread, and close on stop or startup rollback. False counts
 * as a failure; plugins own retry policy. */
struct dp_output_plugin {
    uint32_t mask;
    void *context;
    bool (*open)(void *context);
    bool (*write)(void *context, const struct dp_output_event_view *event);
    bool (*flush)(void *context);
    void (*close)(void *context);
};

/* 准备器可不发射（策略丢弃），或同步发射一次有效记录；不得保留指针。
 * A preparer may drop a record or emit it once synchronously; pointers are borrowed. */
typedef bool (*dp_output_emit_prepared_fn)(void *context, const struct dp_output_json *json);

struct dp_output_prepare {
    uint32_t mask;
    void *context;
    bool (*process)(void *context, const struct dp_output_event_view *event,
                    dp_output_emit_prepared_fn emit, void *emit_context);
};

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
    /* 本地 HTTP 端点；mask 仅支持有 T12 话单表的事件。 / Local HTTP endpoint; select only
     * events with T12 record tables. */
    struct {
        uint32_t mask;
        const char *host;
        const char *port;
    } clickhouse;
    /* 每个输出实例独占目录；NULL 和 0 使用默认值。 / Exclusive per output instance;
     * NULL and zero select the defaults. */
    struct {
        const char *directory;
        uint64_t max_bytes;
    } spool;
    /* 非空 host 开启会话 IPFIX/UDP 导出；NULL port 使用 4739。 / A non-NULL host enables
     * session export over IPFIX/UDP; a NULL port selects 4739. */
    struct {
        const char *host;
        const char *port;
        uint32_t observation_domain;
    } ipfix;
    const struct dp_output_plugin *plugins;
    size_t plugin_count;
    struct dp_output_prepare prepare;
};

/* 停止时获取的目的地计数。 / Destination counters collected at stop. */
struct dp_output_stats {
    uint64_t processed;
    uint64_t invalid;
    uint64_t file_errors;
    uint64_t syslog_errors;
    uint64_t kafka_errors;
    uint64_t kafka_delivered;
    uint64_t clickhouse_errors;
    uint64_t clickhouse_delivered;
    uint64_t spool_errors;
    uint64_t spool_pending;
    uint64_t spool_dropped[DP_EVENT_STAT + 1U];
    uint64_t ipfix_exported;
    uint64_t ipfix_errors;
    uint64_t ipfix_skipped;
    uint64_t plugin_errors[DP_OUTPUT_MAX_PLUGINS];
    uint64_t prepare_errors;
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
