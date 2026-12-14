#ifndef PROBE_OUTPUT_SINKS_H
#define PROBE_OUTPUT_SINKS_H

#include <stdio.h>

#include "output.h"
#include "spool.h"

struct output_kafka;
struct output_syslog;
struct output_clickhouse;
struct output_ipfix;

/* 初始化可以读取配置或解析地址，发送只由输出线程调用。 / Setup may read config or resolve
 * addresses; only output sends. */
struct output_kafka *output_kafka_open(const struct dp_output_config *config,
                                       struct dp_output_stats *stats, struct output_spool *spool);
void output_kafka_send(struct output_kafka *sink, const struct dp_output_json *json);
void output_kafka_poll(struct output_kafka *sink);
void output_kafka_close(struct output_kafka *sink);

uint64_t output_now_ms(void);

struct output_clickhouse *output_clickhouse_open(const struct dp_output_config *config,
                                                 struct dp_output_stats *stats,
                                                 struct output_spool *spool);
void output_clickhouse_add(struct output_clickhouse *sink, uint16_t type, const uint8_t *data,
                           size_t length);
bool output_clickhouse_add_prepared(struct output_clickhouse *sink,
                                    const struct dp_output_json *json);
void output_clickhouse_poll(struct output_clickhouse *sink, bool stopping);
void output_clickhouse_close(struct output_clickhouse *sink);

struct output_ipfix *output_ipfix_open(const struct dp_output_config *config,
                                       struct dp_output_stats *stats);
void output_ipfix_send(struct output_ipfix *sink, const uint8_t *data, size_t length);
void output_ipfix_close(struct output_ipfix *sink);

struct output_syslog *output_syslog_open(const struct dp_output_config *config);
bool output_syslog_send(struct output_syslog *sink, const struct dp_output_json *json);
void output_syslog_close(struct output_syslog *sink);

/* 在调用方缓冲区格式化报头。 / Format a header in caller-provided storage. */
size_t output_syslog_header(enum dp_output_syslog_format format, const char *host,
                            unsigned priority, uint64_t ts_ns, char *buffer, size_t capacity);

#endif
