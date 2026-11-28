#ifndef PROBE_PROTO_HTTP_H
#define PROBE_PROTO_HTTP_H

/*
 * T31 HTTP/1.x 流式解析器：请求/响应行、头部字段、chunked、gzip/deflate 解压（第 1 部分）；
 * URI 多重解码与路径归一化、http.* 检测缓冲区、文件还原钩子（第 2 部分）。会话上下文固定
 * 大小，由调用方从内存池分配；解压状态来自每 Worker 预分配的槽位池，热路径不调用
 * malloc/free、锁、系统调用或日志。
 */

#include <stdbool.h>
#include <stdint.h>

#include "detect_buf.h"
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
#define HTTP_URI_DECODE_ROUNDS 3U              /* URI 百分号解码最多轮数 */
#define HTTP_HDR_DETECT_MAX 4096U              /* http.header 检测缓冲区上限 */
#define HTTP_HOST_NORM_MAX 512U                /* http.host 归一化缓冲区上限 */
#define HTTP_FILENAME_MAX 256U                 /* Content-Disposition 文件名上限 */
#define HTTP_DEFAULT_BODY_DETECT (64U * 1024U) /* 每消息体送检测的默认字节数 */
#define HTTP_FILE_IDS_MAX 2U                   /* 每事务文件数：请求体 + 响应体 */

/* URI 归一化结果标志（http_uri_norm.flags / http_txn_view.uri_flags）。 */
#define HTTP_URI_F_MULTI_ENCODED (1U << 0) /* 第 2 轮及以后仍有可解码转义：多重编码 */
#define HTTP_URI_F_UNICODE (1U << 1)       /* %uXXXX 或全角 ASCII */
#define HTTP_URI_F_OVERLONG (1U << 2)      /* overlong UTF-8 */
#define HTTP_URI_F_BACKSLASH (1U << 3)     /* '\' 按 '/' 处理 */
#define HTTP_URI_F_DOT_SEGMENT (1U << 4)    /* 含 "." 或 ".." 段 */
#define HTTP_URI_F_TRAVERSAL_ROOT (1U << 5) /* ".." 越过根目录 */
#define HTTP_URI_F_NUL (1U << 6)            /* 解码出 NUL */
#define HTTP_URI_F_BAD_ESCAPE (1U << 7)     /* 非法或截断的 '%' 转义 */
#define HTTP_URI_F_SLASHES (1U << 8)        /* 连续 '/' 已合并 */
#define HTTP_URI_F_ENCODED_SLASH (1U << 9)  /* 编码的 '/' 或 '\' */
#define HTTP_URI_F_ROUND_LIMIT (1U << 10)   /* 达到解码轮数上限仍有转义 */
#define HTTP_URI_F_ABSOLUTE (1U << 11)      /* absolute-form（scheme://authority/path） */
#define HTTP_URI_F_TRUNCATED (1U << 12)     /* 输出缓冲不足或原始 URI 被截断 */
/* 计入 uri_evasion 统计的逃逸类标志。 */
#define HTTP_URI_F_EVASION                                                                         \
    (HTTP_URI_F_MULTI_ENCODED | HTTP_URI_F_UNICODE | HTTP_URI_F_OVERLONG | HTTP_URI_F_BACKSLASH |  \
     HTTP_URI_F_TRAVERSAL_ROOT | HTTP_URI_F_NUL | HTTP_URI_F_ENCODED_SLASH |                       \
     HTTP_URI_F_ROUND_LIMIT)

enum http_field {
    HTTP_F_METHOD = 0,
    HTTP_F_HOST,
    HTTP_F_URI,
    HTTP_F_URI_PATH, /* 解码并归一化后的路径（不含查询） */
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
    uint32_t uri_flags;     /* HTTP_URI_F_* */
    uint32_t file_count;
    uint64_t file_id[HTTP_FILE_IDS_MAX]; /* 文件还原钩子返回的文件 ID */
    struct http_str field[HTTP_F_COUNT];
};

/* 检测缓冲区 ID：高字节为应用协议 ID，低字节为序号；名称见 http_buffer_descs。 */
enum http_buf {
    HTTP_BUF_METHOD = (HTTP_APP_PROTO_ID << 8) | 1U,
    HTTP_BUF_URI,      /* 归一化路径 + '?' + 解码查询 */
    HTTP_BUF_URI_RAW,  /* 原始请求目标 */
    HTTP_BUF_URI_PATH, /* 归一化路径 */
    HTTP_BUF_HOST,     /* 小写、去端口与末尾 '.' */
    HTTP_BUF_HOST_RAW,
    HTTP_BUF_USER_AGENT,
    HTTP_BUF_COOKIE,
    HTTP_BUF_REFERER,
    HTTP_BUF_CONTENT_TYPE, /* 请求/响应两个方向 */
    HTTP_BUF_HEADER,       /* 两个方向的头部（不含 Cookie），"name: value\r\n" */
    HTTP_BUF_REQUEST_BODY, /* 传输解码与内容解码后 */
    HTTP_BUF_STAT_CODE,
    HTTP_BUF_SERVER,
    HTTP_BUF_LOCATION,
    HTTP_BUF_RESPONSE_BODY, /* 同 REQUEST_BODY */
    HTTP_BUF_END,
};

#define HTTP_BUF_COUNT ((uint32_t)(HTTP_BUF_END - HTTP_BUF_METHOD))
#define HTTP_BUF_SNAPSHOT_MAX 12U /* 单方向头部阶段缓冲区数上限 */

struct http_buffer_desc {
    uint16_t id;
    uint8_t direction_mask; /* bit0 请求方向，bit1 响应方向 */
    const char *name;
};

extern const struct http_buffer_desc http_buffer_descs[];
extern const uint32_t http_buffer_desc_count;

enum http_detect_kind {
    HTTP_DETECT_HEADERS = 0, /* 头部结束：本方向全部头部类缓冲区 */
    HTTP_DETECT_BODY,        /* 消息体分片：单个 *_BODY 缓冲区 */
};

/* 检测回调上下文：缓冲区指向会话或分片内存，仅在回调期间有效。 */
struct http_detect_ctx {
    uint64_t session_id;
    uint32_t txn_seq;
    uint8_t direction;
    uint8_t kind; /* enum http_detect_kind */
    uint16_t count;
    uint32_t uri_flags; /* 请求方向：HTTP_URI_F_* */
    uint64_t offset;    /* BODY：分片在解码后消息体中的偏移 */
    const struct detect_buf *bufs;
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

enum http_file_event_type {
    HTTP_FILE_BEGIN = 0,
    HTTP_FILE_DATA,
    HTTP_FILE_END,
};

#define HTTP_FILE_F_DECODED (1U << 0) /* 数据为解压结果 */
#define HTTP_FILE_F_LIMIT (1U << 1)   /* 解压达到上限，文件不完整 */
#define HTTP_FILE_F_GAP (1U << 2)     /* 含缺口，偏移跳跃处数据缺失 */
#define HTTP_FILE_F_ERROR (1U << 3)   /* 解压失败 */
#define HTTP_FILE_F_TRUNCATED (1U << 4) /* 消息未正常结束（缺口重同步、解析错误、会话结束） */
#define HTTP_FILE_F_UNDECODED (1U << 5) /* 压缩体无解压槽位或编码不支持，未交付数据 */
#define HTTP_FILE_F_RANGE (1U << 6)      /* 206 部分内容，range_* 有效 */
#define HTTP_FILE_F_HAS_LENGTH (1U << 7) /* content_length 有效 */

/*
 * 文件还原钩子事件（T44 消费）。BEGIN 在头部结束且存在消息体时发出，回调返回非 0 文件 ID
 * 表示接收，返回 0 表示放弃该消息体；之后 DATA 按解码后偏移递增交付，END 携带总字节数。
 * 字符串和数据仅在回调期间有效。
 */
struct http_file_event {
    uint64_t session_id;
    uint64_t file_id; /* DATA/END：BEGIN 返回值 */
    uint32_t txn_seq;
    uint8_t direction;
    uint8_t type; /* enum http_file_event_type */
    uint16_t flags;
    uint16_t status; /* 响应方向的状态码，请求方向为 0 */
    struct http_str content_type;
    struct http_str filename; /* Content-Disposition 的 filename* 或 filename */
    struct http_str uri_path; /* 所属请求的归一化路径 */
    struct http_str host;
    uint64_t content_length;
    uint64_t range_start;
    uint64_t range_end;
    uint64_t range_total; /* UINT64_MAX 表示 '*' */
    const uint8_t *data;
    uint32_t length;
    uint64_t offset; /* DATA：解码后偏移 */
    uint64_t size;   /* END：已交付字节数 */
};

typedef void (*http_emit_fn)(void *arg, const struct http_txn_view *txn);
typedef void (*http_body_fn)(void *arg, const struct http_body_chunk *chunk);
typedef void (*http_detect_fn)(void *arg, const struct http_detect_ctx *ctx);
typedef uint64_t (*http_file_fn)(void *arg, const struct http_file_event *event);

struct http_config {
    uint16_t field_max[HTTP_F_COUNT]; /* 0 取默认值；上限受行缓冲限制 */
    uint32_t max_output;              /* 每消息解压输出上限；0 取默认值 */
    uint32_t max_ratio;               /* 解压输出/输入比上限；0 取默认值 */
    uint64_t tsc_hz;                  /* 计算 resp_time_ms；0 表示不输出 */
    uint32_t body_detect_max; /* 每消息体送检测字节数；0 取默认，上限 DETECT_BUF_MAX_SIZE */
    http_emit_fn emit;
    http_body_fn body;
    http_detect_fn detect;
    http_file_fn file;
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
    uint64_t uri_normalized;
    uint64_t uri_evasion;
    uint64_t uri_multi_decode;
    uint64_t uri_traversal;
    uint64_t detect_headers;
    uint64_t detect_body;
    uint64_t file_begin;
    uint64_t file_end;
    uint64_t file_truncated;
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
    uint8_t norm[HTTP_LINE_MAX];     /* URI 归一化工作区 */
    uint8_t emit_buf[HTTP_LINE_MAX]; /* 事务输出时的 UTF-8 整理区 */
    uint8_t emit_uri[HTTP_LINE_MAX]; /* http_uri 输出时的 UTF-8 整理区 */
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
    uint16_t uri_path_len; /* HTTP_F_URI_PATH 中路径部分长度，其后为 '?' + 查询 */
    uint32_t uri_flags;
    uint64_t file_id[HTTP_FILE_IDS_MAX]; /* [0] 请求体，[1] 响应体 */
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
    uint64_t file_id; /* 当前消息体文件 ID，0 表示无 */
    uint64_t range_start;
    uint64_t range_end;
    uint64_t range_total;
    uint32_t detect_body; /* 本消息已送检测的体字节数 */
    uint32_t file_seq;    /* 当前文件所属事务序号 */
    uint16_t fname_len;
    uint16_t hdr_len;
    uint8_t has_range;
    uint8_t fname_trunc;
    uint8_t hdr_trunc;
    uint8_t decode_done;  /* 解压器已到流结束 */
    uint8_t detect_trunc; /* 消息体检测预算耗尽已上报 */
    uint8_t ready_count;  /* 头部阶段检测缓冲区快照数 */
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
    /* 以下按长度读取，会话初始化不清零。 */
    struct detect_buf ready[2][HTTP_BUF_SNAPSHOT_MAX];
    uint8_t hdr[2][HTTP_HDR_DETECT_MAX];
    uint8_t fname[2][HTTP_FILENAME_MAX];
    uint8_t host_norm[HTTP_HOST_NORM_MAX];
    uint8_t stat_code[4];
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

/*
 * 头部阶段检测缓冲区快照（拉取方式）：返回 direction 方向最近一次头部结束时的缓冲区，
 * 有效期至下一次对该会话调用 parse/gap/end。消息体缓冲区只通过 detect 回调推送。
 */
uint32_t http_session_buffers(const struct http_session *session, uint8_t direction,
                              struct detect_buf *out, uint32_t capacity);

struct http_uri_norm {
    uint32_t path_len; /* 输出中路径部分长度 */
    uint32_t length;   /* 输出总长度（路径 + '?' + 查询） */
    uint32_t flags;    /* HTTP_URI_F_* */
    uint8_t rounds;    /* 实际发生变化的解码轮数 */
};

/*
 * URI 多重解码与路径归一化：out 至少 2 字节；返回 false 表示无路径（authority-form 等）。
 * 原地处理，无分配；循环次数受 n 与 HTTP_URI_DECODE_ROUNDS 约束。
 */
bool http_uri_normalize(const uint8_t *uri, uint32_t n, uint8_t *out, uint32_t cap,
                        struct http_uri_norm *res);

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
    uint32_t (*buffers)(struct proto_parse_ctx *ctx, uint8_t direction, struct detect_buf *out,
                        uint32_t capacity);
    const struct http_buffer_desc *buffer_descs;
    uint32_t buffer_desc_count;
    uint32_t session_size;
};

extern const struct proto_parser http_proto_parser;
extern const struct http_parser_ops http_parser_ops;

#endif
