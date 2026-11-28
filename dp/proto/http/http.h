#ifndef PROBE_PROTO_HTTP_H
#define PROBE_PROTO_HTTP_H

/*
 * T31 HTTP/1.x 流式解析器（第 1 部分）：请求/响应行、头部字段、chunked、
 * gzip/deflate 解压。会话上下文固定大小，由调用方从内存池分配；解压状态
 * 来自每 Worker 预分配的槽位池，热路径不调用 malloc/free、锁、系统调用或日志。
 */

#include <stdbool.h>
#include <stdint.h>

#include "flow.h"
#include "proto_parser.h"

/* 与 nDPI 6.0 NDPI_PROTOCOL_HTTP 取值一致；注册表（T30）落地后以其为准。 */
#define HTTP_APP_PROTO_ID 7U

#define HTTP_TXN_MAX 8U                     /* 每会话未完成事务上限（需求 3.16） */
#define HTTP_LINE_MAX 2304U                 /* 单行累积上限，超出部分截断 */
#define HTTP_REQ_ARENA 8192U                /* 请求字段环形区 */
#define HTTP_RESP_FIELD_MAX 2048U           /* 响应单字段存储上限 */
#define HTTP_MAX_HEADERS 128U               /* 单消息头部行数上限 */
#define HTTP_MAX_HEADER_BYTES (64U * 1024U) /* 单消息头部总字节上限 */
#define HTTP_RESYNC_MAX (64U * 1024U)       /* 缺口后重新同步的最大扫描字节 */
#define HTTP_MAX_BLANK_LINES 8U             /* 起始行前容忍的空行数 */
#define HTTP_INFLATE_SLOTS 16U              /* 每 Worker 并发解压槽位 */
#define HTTP_INFLATE_ARENA (96U * 1024U)    /* 每槽位 zlib 状态与窗口内存 */
#define HTTP_INFLATE_CHUNK (16U * 1024U)    /* 单次解压输出块 */
#define HTTP_INFLATE_SLACK 4096U            /* 解压比判定的固定余量 */
#define HTTP_DEFAULT_MAX_OUTPUT (8U * 1024U * 1024U)
#define HTTP_LIMIT_MAX_OUTPUT (64U * 1024U * 1024U)
#define HTTP_DEFAULT_MAX_RATIO 100U

enum http_field {
    HTTP_F_METHOD = 0,
    HTTP_F_HOST,
    HTTP_F_URI,
    HTTP_F_VERSION,
    HTTP_F_USER_AGENT,
    HTTP_F_REFERER,
    HTTP_F_XFF,
    HTTP_F_COOKIE,
    HTTP_F_REQ_CONTENT_TYPE,
    HTTP_F_AUTH_USER,
    HTTP_F_REQ_COUNT,
    HTTP_F_RESP_CONTENT_TYPE = HTTP_F_REQ_COUNT,
    HTTP_F_LOCATION,
    HTTP_F_SERVER,
    HTTP_F_COUNT,
};

enum http_txn_state {
    HTTP_TXN_COMPLETE = 0,
    HTTP_TXN_INCOMPLETE,
    HTTP_TXN_GAP,
    HTTP_TXN_TIMEOUT,
};

struct http_str {
    const uint8_t *data;
    uint16_t length;
    bool truncated;
};

/* 事务视图：仅在 emit 回调期间有效，字符串指向会话内部存储。 */
struct http_txn_view {
    uint64_t session_id;
    uint64_t req_tsc;
    uint32_t txn_seq;
    enum http_txn_state state;
    bool has_request;
    bool has_status;
    bool has_resp_time;
    uint16_t status;
    uint32_t resp_time_ms;
    uint64_t req_body_len;  /* 传输解码（去 chunked）后、内容解码前的字节数 */
    uint64_t resp_body_len; /* 同上 */
    struct http_str field[HTTP_F_COUNT];
};

#define HTTP_BODY_F_DECODED (1U << 0) /* 数据为 gzip/deflate 解压结果 */
#define HTTP_BODY_F_END (1U << 1)     /* 消息体结束（data 可能为空） */
#define HTTP_BODY_F_LIMIT (1U << 2)   /* 解压达到上限，后续输出被丢弃 */
#define HTTP_BODY_F_GAP (1U << 3)     /* 体内出现缺口 */
#define HTTP_BODY_F_ERROR (1U << 4)   /* 解压失败，已停止解码 */

/* 消息体分片：文件还原钩子（第 2 部分 / T44 使用）。 */
struct http_body_chunk {
    uint64_t session_id;
    uint32_t txn_seq;
    uint8_t direction; /* PKT_DIR_C2S 请求体，PKT_DIR_S2C 响应体 */
    uint8_t flags;
    const uint8_t *data;
    uint32_t length;
    uint64_t offset; /* 本分片在（解码后）消息体中的偏移 */
};

typedef void (*http_emit_fn)(void *arg, const struct http_txn_view *txn);
typedef void (*http_body_fn)(void *arg, const struct http_body_chunk *chunk);

struct http_config {
    uint16_t field_max[HTTP_F_COUNT]; /* 0 取默认值；上限受行缓冲限制 */
    uint32_t max_output;              /* 每消息解压输出上限；0 取默认值 */
    uint32_t max_ratio;               /* 解压输出/输入比上限；0 取默认值 */
    uint64_t tsc_hz;                  /* 计算 resp_time_ms；0 表示不输出 */
    http_emit_fn emit;
    http_body_fn body;
    void *arg;
};

struct http_stats {
    uint64_t sessions;
    uint64_t txns;
    uint64_t txn_incomplete;
    uint64_t txn_gap;
    uint64_t txn_evicted;
    uint64_t orphan_responses;
    uint64_t parse_errors;
    uint64_t line_truncated;
    uint64_t field_truncated;
    uint64_t header_limit;
    uint64_t anomalies;
    uint64_t gaps;
    uint64_t resync_ok;
    uint64_t resync_fail;
    uint64_t tunnels;
    uint64_t decomp_messages;
    uint64_t decomp_bytes;
    uint64_t decomp_limit;
    uint64_t decomp_error;
    uint64_t decomp_no_slot;
    uint64_t unsupported_encoding;
};

struct http_inflate_slot;

/* 每 Worker 私有，不跨核共享；包含解压槽位池（约 1.5 MiB），初始化时一次性分配。 */
struct http_worker {
    struct http_config config;
    struct http_stats stats;
    uint32_t free_count;
    uint8_t free_list[HTTP_INFLATE_SLOTS];
    struct http_inflate_slot *slots;
    uint8_t *out;
};

struct http_txn_slot {
    uint64_t req_tsc;
    uint64_t resp_tsc;
    uint64_t req_body_len;
    uint64_t resp_body_len;
    uint32_t arena_end;
    uint32_t txn_seq;
    uint32_t ident;
    uint16_t status;
    uint16_t offset[HTTP_F_REQ_COUNT];
    uint16_t length[HTTP_F_REQ_COUNT];
    uint16_t truncated;
    uint8_t flags;
    uint8_t method_kind;
};

struct http_dir {
    uint8_t state;
    uint8_t role; /* 0 未知，1 请求方，2 响应方 */
    uint8_t body_mode;
    uint8_t encoding;
    uint8_t line_trunc;
    uint8_t blank_lines;
    uint8_t msg_flags;
    int8_t slot; /* 解压槽位，-1 表示无 */
    uint16_t line_len;
    uint16_t header_count;
    uint16_t status; /* 响应方向：当前响应状态码 */
    uint32_t header_bytes;
    uint32_t resync_budget;
    uint32_t ident; /* 响应方向：当前响应所属事务 */
    uint64_t remaining;
    uint64_t body_offset;
    uint64_t decoded_offset;
    uint8_t line[HTTP_LINE_MAX];
};

struct http_session {
    struct http_worker *worker;
    struct dp_flow *flow;
    uint64_t session_id;
    uint32_t local_seq;
    uint32_t next_ident;
    uint32_t arena_head;
    uint32_t arena_tail;
    uint8_t txn_first;
    uint8_t txn_count;
    uint8_t dead;
    uint8_t ended;
    uint8_t resp_skip; /* 已淘汰且尚未收到响应的事务数，其响应到达时跳过不配对 */
    uint16_t resp_len[HTTP_F_COUNT - HTTP_F_REQ_COUNT];
    uint16_t resp_truncated;
    struct http_txn_slot txn[HTTP_TXN_MAX];
    struct http_dir dir[2];
    uint8_t resp_field[HTTP_F_COUNT - HTTP_F_REQ_COUNT][HTTP_RESP_FIELD_MAX];
    uint8_t arena[HTTP_REQ_ARENA];
};

/* Worker 初始化/销毁：控制面路径，允许分配内存。 */
bool http_worker_init(struct http_worker *worker, const struct http_config *config);
void http_worker_fini(struct http_worker *worker);
uint16_t http_field_limit(const struct http_worker *worker, enum http_field field);

/* 会话生命周期：session 内存由调用方从固定大小内存池取得。 */
void http_session_init(struct http_session *session, struct http_worker *worker,
                       struct dp_flow *flow, uint64_t session_id);
enum proto_parse_status http_session_parse(struct http_session *session, const uint8_t *data,
                                           uint32_t length, uint8_t direction, uint64_t tsc);
void http_session_gap(struct http_session *session, uint8_t direction, uint32_t length);
/* 会话结束：冲刷未完成事务、释放解压槽位；可重复调用。 */
void http_session_end(struct http_session *session);

/* 探测：前若干字节是否像 HTTP/1.x 起始行。 */
bool http_probe(const uint8_t *data, uint32_t length);

/* 将事务编码为 T11 事件（DP_EVENT_XDR + TLV，字段 ID 来自 schema 生成头）。 */
bool http_txn_encode(const struct http_txn_view *txn, uint64_t ts_ns, uint8_t *out,
                     uint32_t capacity, uint32_t *written);

/* 解析器接口适配：冻结的 proto_parser 只有 parse/reset，扩展回调见 T31 接口变更申请。 */
struct http_parser_ops {
    const struct proto_parser *base;
    bool (*probe)(const uint8_t *data, uint32_t length);
    void (*session_init)(struct http_session *session, struct http_worker *worker,
                         struct dp_flow *flow, uint64_t session_id);
    void (*gap)(struct proto_parse_ctx *ctx, uint8_t direction, uint32_t seq, uint32_t length);
    void (*session_free)(struct proto_parse_ctx *ctx);
    uint32_t session_size;
};

extern const struct proto_parser http_proto_parser;
extern const struct http_parser_ops http_parser_ops;

#endif
