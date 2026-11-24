#include "log.h"

#include <stddef.h>

static dp_log_sink_fn current_sink;
static void *current_context;

void dp_log_set_sink(dp_log_sink_fn sink, void *context)
{
    current_sink = sink;
    current_context = context;
}

void dp_log_emit(enum dp_log_level level, const char *file, uint32_t line, const char *message)
{
    if (current_sink != NULL && message != NULL) {
        current_sink(current_context, level, file, line, message);
    }
}
