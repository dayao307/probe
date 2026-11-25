/* T20 管理协议 v1 帧解析与有界 JSON 输出，设计见 dp_mgmt_proto.h。 */
#include "dp_mgmt_proto.h"

#include <stdarg.h>
#include <stdio.h>
#include <string.h>

static void proto_error(char *error, size_t capacity, const char *message)
{
    if (error != NULL && capacity > 0U) {
        (void)snprintf(error, capacity, "%s", message);
    }
}

static const struct {
    const char *name;
    enum dp_mgmt_cmd cmd;
} g_cmds[] = {
    {"ping", DP_MGMT_CMD_PING},
    {"version", DP_MGMT_CMD_VERSION},
    {"status", DP_MGMT_CMD_STATUS},
    {"stats", DP_MGMT_CMD_STATS},
    {"config show", DP_MGMT_CMD_CONFIG_SHOW},
    {"stop", DP_MGMT_CMD_STOP},
};

/* 解析 config load 的十进制长度，只接受 1~7 位数字。 */
static int parse_length(const char *text, size_t length, size_t *out)
{
    size_t value = 0U;
    size_t i;

    if (length == 0U || length > 7U) {
        return -1;
    }
    for (i = 0U; i < length; i++) {
        if (text[i] < '0' || text[i] > '9') {
            return -1;
        }
        value = value * 10U + (size_t)(text[i] - '0');
    }
    *out = value;
    return 0;
}

enum dp_mgmt_parse dp_mgmt_parse_request(const char *data, size_t length,
                                         struct dp_mgmt_request *request, size_t *consumed,
                                         char *error, size_t capacity)
{
    static const char load[] = "config load ";
    const char *newline;
    size_t scan;
    size_t line;
    size_t payload;
    size_t i;

    if (data == NULL || request == NULL || consumed == NULL) {
        proto_error(error, capacity, "invalid argument");
        return DP_MGMT_PARSE_FATAL;
    }
    *consumed = 0U;
    scan = length < DP_MGMT_MAX_LINE ? length : DP_MGMT_MAX_LINE;
    newline = memchr(data, '\n', scan);
    if (newline == NULL) {
        if (length >= DP_MGMT_MAX_LINE) {
            proto_error(error, capacity, "request line too long");
            return DP_MGMT_PARSE_FATAL;
        }
        return DP_MGMT_PARSE_MORE;
    }
    line = (size_t)(newline - data);
    if (memchr(data, '\0', line) != NULL) {
        proto_error(error, capacity, "NUL byte in request line");
        return DP_MGMT_PARSE_FATAL;
    }
    *consumed = line + 1U;
    if (line > 0U && data[line - 1U] == '\r') {
        line--;
    }
    memset(request, 0, sizeof(*request));
    if (line > sizeof(load) - 1U && memcmp(data, load, sizeof(load) - 1U) == 0) {
        if (parse_length(data + sizeof(load) - 1U, line - (sizeof(load) - 1U), &payload) != 0 ||
            payload > DP_MGMT_MAX_PAYLOAD) {
            proto_error(error, capacity, "invalid config load length");
            return DP_MGMT_PARSE_FATAL;
        }
        if (length - *consumed < payload) {
            *consumed = 0U;
            return DP_MGMT_PARSE_MORE;
        }
        request->cmd = DP_MGMT_CMD_CONFIG_LOAD;
        request->payload = data + *consumed;
        request->payload_len = payload;
        *consumed += payload;
        return DP_MGMT_PARSE_OK;
    }
    for (i = 0U; i < sizeof(g_cmds) / sizeof(g_cmds[0]); i++) {
        if (strlen(g_cmds[i].name) == line && memcmp(data, g_cmds[i].name, line) == 0) {
            request->cmd = g_cmds[i].cmd;
            return DP_MGMT_PARSE_OK;
        }
    }
    proto_error(error, capacity, "unknown command");
    return DP_MGMT_PARSE_BAD;
}

const char *dp_mgmt_cmd_name(enum dp_mgmt_cmd cmd)
{
    switch (cmd) {
    case DP_MGMT_CMD_PING:
        return "ping";
    case DP_MGMT_CMD_VERSION:
        return "version";
    case DP_MGMT_CMD_STATUS:
        return "status";
    case DP_MGMT_CMD_STATS:
        return "stats";
    case DP_MGMT_CMD_CONFIG_SHOW:
        return "config show";
    case DP_MGMT_CMD_CONFIG_LOAD:
        return "config load";
    case DP_MGMT_CMD_STOP:
        return "stop";
    }
    return "unknown";
}

void dp_mgmt_out_init(struct dp_mgmt_out *out, char *buf, size_t capacity)
{
    out->buf = buf;
    out->capacity = capacity;
    out->length = 0U;
    out->overflow = capacity < 2U;
    if (capacity > 0U) {
        buf[0] = '\0';
    }
}

void dp_mgmt_out_printf(struct dp_mgmt_out *out, const char *format, ...)
{
    va_list args;
    int written;
    size_t room;

    if (out->overflow) {
        return;
    }
    /* 预留 2 字节给 finish 追加的 '\n' 与结尾 NUL。 */
    room = out->capacity - out->length - 2U;
    va_start(args, format);
    written = vsnprintf(out->buf + out->length, room + 1U, format, args);
    va_end(args);
    if (written < 0 || (size_t)written > room) {
        out->overflow = true;
        out->buf[out->length] = '\0';
        return;
    }
    out->length += (size_t)written;
}

void dp_mgmt_out_json_string(struct dp_mgmt_out *out, const char *text)
{
    const unsigned char *p = (const unsigned char *)(text == NULL ? "" : text);

    dp_mgmt_out_printf(out, "\"");
    for (; *p != '\0' && !out->overflow; p++) {
        if (*p == '"' || *p == '\\') {
            dp_mgmt_out_printf(out, "\\%c", *p);
        } else if (*p < 0x20U || *p >= 0x7fU) {
            dp_mgmt_out_printf(out, "\\u%04x", *p);
        } else {
            dp_mgmt_out_printf(out, "%c", *p);
        }
    }
    dp_mgmt_out_printf(out, "\"");
}

void dp_mgmt_out_error(struct dp_mgmt_out *out, const char *message)
{
    out->length = 0U;
    out->overflow = out->capacity < 2U;
    dp_mgmt_out_printf(out, "{\"ok\":false,\"error\":");
    dp_mgmt_out_json_string(out, message);
    dp_mgmt_out_printf(out, "}");
}

void dp_mgmt_out_finish(struct dp_mgmt_out *out)
{
    if (out->capacity < 64U) {
        out->length = 0U;
        out->overflow = true;
        return;
    }
    if (out->overflow) {
        dp_mgmt_out_error(out, "response too large");
    }
    out->buf[out->length++] = '\n';
    out->buf[out->length] = '\0';
}
