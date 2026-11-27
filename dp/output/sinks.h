#ifndef PROBE_OUTPUT_SINKS_H
#define PROBE_OUTPUT_SINKS_H

#include <stdio.h>

#include "output.h"

struct output_kafka;
struct output_syslog;

/* 初始化可以读取配置或解析地址，发送只由输出线程调用。 / Setup may read config or resolve
 * addresses; only output sends. */
struct output_kafka *output_kafka_open(const struct dp_output_config *config,
                                       struct dp_output_stats *stats);
void output_kafka_send(struct output_kafka *sink, const struct dp_output_json *json);
void output_kafka_poll(struct output_kafka *sink);
void output_kafka_close(struct output_kafka *sink);

struct output_syslog *output_syslog_open(const struct dp_output_config *config);
bool output_syslog_send(struct output_syslog *sink, const struct dp_output_json *json);
void output_syslog_close(struct output_syslog *sink);

/* 在调用方缓冲区格式化报头。 / Format a header in caller-provided storage. */
size_t output_syslog_header(enum dp_output_syslog_format format, const char *host,
                            unsigned priority, uint64_t ts_ns, char *buffer, size_t capacity);

#endif
