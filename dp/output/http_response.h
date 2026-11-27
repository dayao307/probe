#ifndef PROBE_OUTPUT_HTTP_RESPONSE_H
#define PROBE_OUTPUT_HTTP_RESPONSE_H

#include <stdbool.h>
#include <stddef.h>

#define OUTPUT_HTTP_RESPONSE_MAX 8192U

/* 仅完整的空响应确认 ClickHouse 插入；response[length] 须为 NUL。 / Only a complete,
 * empty response acknowledges an insert; response[length] must be NUL. */
bool output_http_response_ok(const char *response, size_t length);

#endif
