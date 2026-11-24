#ifndef PROBE_LOG_H
#define PROBE_LOG_H

#include <stdint.h>

enum dp_log_level {
    DP_LOG_LEVEL_ERROR = 0,
    DP_LOG_LEVEL_WARN,
    DP_LOG_LEVEL_INFO,
    DP_LOG_LEVEL_DEBUG,
};

typedef void (*dp_log_sink_fn)(void *context, enum dp_log_level level, const char *file,
                               uint32_t line, const char *message);

void dp_log_set_sink(dp_log_sink_fn sink, void *context);
void dp_log_emit(enum dp_log_level level, const char *file, uint32_t line, const char *message);

#define DP_LOG_ERROR(message) dp_log_emit(DP_LOG_LEVEL_ERROR, __FILE__, __LINE__, (message))
#define DP_LOG_WARN(message) dp_log_emit(DP_LOG_LEVEL_WARN, __FILE__, __LINE__, (message))
#define DP_LOG_INFO(message) dp_log_emit(DP_LOG_LEVEL_INFO, __FILE__, __LINE__, (message))
#define DP_LOG_DEBUG(message) dp_log_emit(DP_LOG_LEVEL_DEBUG, __FILE__, __LINE__, (message))

#endif
