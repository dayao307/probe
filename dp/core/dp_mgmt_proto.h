#ifndef PROBE_DP_MGMT_PROTO_H
#define PROBE_DP_MGMT_PROTO_H

/*
 * T20 管理协议 v1（probe-dp 管理线程 ↔ probe-ctl / probe-cli，Unix 流套接字）。
 *
 * 请求：一行 ASCII 命令，以 '\n' 结束，最长 DP_MGMT_MAX_LINE 字节（含 '\n'）：
 *   ping | version | status | stats | config show | stop | config load <N>
 * config load 的命令行之后紧跟 N 字节（N ≤ DP_CFGSW_MAX_TEXT）的 runtime.* 配置文本。
 * 响应：一行 JSON，以 '\n' 结束，最长 DP_MGMT_MAX_RESPONSE 字节；必含 "ok" 布尔字段，
 * 失败时带 "error" 字符串。同一连接可顺序发送多个请求（按序应答）。
 * 本模块只做无状态的帧解析与有界 JSON 输出，不依赖 DPDK，便于 fuzz。
 *
 * T20 management protocol v1 (probe-dp management thread <-> probe-ctl / probe-cli over a Unix
 * stream socket). Request: one ASCII command line terminated by '\n', at most DP_MGMT_MAX_LINE
 * bytes including '\n'. "config load <N>" is followed by exactly N bytes (N <= DP_CFGSW_MAX_TEXT)
 * of runtime.* configuration text. Response: one JSON line terminated by '\n', at most
 * DP_MGMT_MAX_RESPONSE bytes, always carrying a boolean "ok" and an "error" string on failure.
 * Requests on one connection are answered in order. This module only parses frames and emits
 * bounded JSON; it has no DPDK dependency so it can be fuzzed.
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define DP_MGMT_PROTO_VERSION 1U
#define DP_MGMT_MAX_LINE 256U
#define DP_MGMT_MAX_PAYLOAD 65536U
#define DP_MGMT_MAX_REQUEST (DP_MGMT_MAX_LINE + DP_MGMT_MAX_PAYLOAD)
#define DP_MGMT_MAX_RESPONSE 32768U

/* 命令 / Commands. */
enum dp_mgmt_cmd {
    DP_MGMT_CMD_PING = 0,
    DP_MGMT_CMD_VERSION,
    DP_MGMT_CMD_STATUS,
    DP_MGMT_CMD_STATS,
    DP_MGMT_CMD_CONFIG_SHOW,
    DP_MGMT_CMD_CONFIG_LOAD,
    DP_MGMT_CMD_STOP,
};

/* 解析出的请求，payload 指向输入缓冲区 / Parsed request; payload points into the input. */
struct dp_mgmt_request {
    enum dp_mgmt_cmd cmd;
    const char *payload;
    size_t payload_len;
};

/* 帧解析结果 / Frame parse result. */
enum dp_mgmt_parse {
    /* 数据不足，继续接收 / Need more bytes. */
    DP_MGMT_PARSE_MORE = 0,
    /* 得到一个完整请求 / One complete request. */
    DP_MGMT_PARSE_OK,
    /* 帧可定界但命令无效：应答错误后丢弃 consumed 字节，连接可继续。
     * Framed but invalid command: reply with an error, drop consumed bytes, keep the connection. */
    DP_MGMT_PARSE_BAD,
    /* 无法定界（行过长、长度越界、含 NUL）：应答错误后关闭连接。
     * Unframeable (line too long, bad length, NUL): reply with an error and close. */
    DP_MGMT_PARSE_FATAL,
};

/*
 * 从 data[0..length) 解析一个请求；返回 OK/BAD 时 *consumed 为该请求占用的字节数，
 * 出错时 error 写入英文原因。
 * Parse one request from data[0..length). On OK/BAD *consumed is the byte count of the request;
 * on BAD/FATAL error receives an English reason.
 */
enum dp_mgmt_parse dp_mgmt_parse_request(const char *data, size_t length,
                                         struct dp_mgmt_request *request, size_t *consumed,
                                         char *error, size_t capacity);

const char *dp_mgmt_cmd_name(enum dp_mgmt_cmd cmd);

/* 有界输出缓冲：溢出后不再写入并置 overflow / Bounded output; sets overflow once full. */
struct dp_mgmt_out {
    char *buf;
    size_t capacity;
    size_t length;
    bool overflow;
};

void dp_mgmt_out_init(struct dp_mgmt_out *out, char *buf, size_t capacity);
void dp_mgmt_out_printf(struct dp_mgmt_out *out, const char *format, ...)
    __attribute__((format(printf, 2, 3)));
/* 输出带引号并转义的 JSON 字符串 / Emit a quoted, escaped JSON string. */
void dp_mgmt_out_json_string(struct dp_mgmt_out *out, const char *text);
/* 写错误响应 {"ok":false,"error":"..."}\n（先清空）/ Reset and write an error response. */
void dp_mgmt_out_error(struct dp_mgmt_out *out, const char *message);
/*
 * 结束响应：追加 '\n'；溢出时改写为错误响应，保证输出总是一行合法 JSON。
 * Finish: append '\n'; on overflow rewrite as an error so the output is always valid JSON.
 */
void dp_mgmt_out_finish(struct dp_mgmt_out *out);

#endif
