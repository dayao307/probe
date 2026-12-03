/* author : devin_ai */
#ifndef PROBE_HTTP2_H
#define PROBE_HTTP2_H

#include "dp_stage.h"
#include "hpack.h"
#include "http.h"

#define HTTP2_APP_PROTO_ID 349U
#define HTTP2_STREAM_MAX 8U
#define HTTP2_FIELD_ARENA 12288U
#define HTTP2_HEADER_CAP 4096U
#define HTTP2_BODY_CAP 4096U
#define HTTP2_SETTINGS_MAX 8U

/* HTTP/2 事务视图，仅在同步回调期间有效。 / HTTP/2 view valid during synchronous emission. */
struct http2_txn {
    struct http_txn_view http;
    uint32_t stream_id;
    uint64_t content_length[2];
    uint8_t has_content_length;
    struct http_str header_json[2];
    struct http_str request_body;
};

/* Worker 只读配置。 / Read-only worker configuration. */
struct http2_config {
    uint16_t field_max[HTTP_F_COUNT]; /* 0 使用字段字典默认值。 / Zero selects schema defaults. */
    uint16_t header_max; /* 0 禁用可选头字段输出。 / Zero disables optional header output. */
    uint16_t request_body_max;
    uint32_t body_detect_max;
    uint64_t tsc_hz;
    struct http_worker *inflate_worker; /* 当前 Worker 的 T31 解压池。 / Local T31 inflate pool. */
    void (*emit)(void *arg, const struct http2_txn *txn);
    http_detect_fn detect;
    void *arg;
};

/* 有界会话统计。 / Bounded session counters. */
struct http2_stats {
    uint64_t evicted;
    uint64_t gaps;
    uint64_t malformed;
    uint64_t limited;
};

struct http2_field {
    uint16_t off;
    uint16_t len;
    bool truncated;
};

struct http2_stream {
    uint32_t id;
    uint32_t seq;
    uint64_t started;
    uint64_t response;
    uint64_t body_len[2];
    uint64_t decoded_len[2];
    uint64_t content_length[2];
    uint32_t uri_flags;
    uint16_t status;
    uint16_t used;
    uint16_t body_saved;
    uint16_t header_len[2];
    uint16_t json_len[2];
    uint8_t ended;
    uint8_t seen;
    uint8_t lengths;
    uint8_t header_cut;
    uint8_t json_cut;
    uint8_t encoding[2];
    int8_t inflate[2];
    bool authority;
    struct http2_field fields[HTTP_F_COUNT];
    uint8_t status_text[3];
    uint8_t normalized_uri[2048];
    uint16_t normalized_len;
    uint8_t hostname[HTTP_HOST_NORM_MAX];
    uint16_t hostname_len;
    uint8_t arena[HTTP2_FIELD_ARENA];
    uint8_t header[2][HTTP2_HEADER_CAP];
    uint8_t json[2][HTTP2_HEADER_CAP];
    uint8_t body[HTTP2_BODY_CAP];
};

struct http2_setting {
    uint32_t table_size, table_min, frame_size;
    bool has_table;
};

struct http2_direction {
    uint32_t stream, left, length;
    uint32_t target, continuation;
    uint32_t max_frame;
    uint32_t skip;
    uint16_t block_len;
    uint16_t upgrade_len;
    uint8_t type, flags, used;
    uint8_t prefix_len, prefix_need;
    uint8_t block_flags;
    bool first, padded, push;
    uint8_t frame[9];
    uint8_t settings_head, settings_count;
    struct http2_setting pending[HTTP2_SETTINGS_MAX];
    struct http2_setting received;
    struct hpack hpack;
    uint8_t upgrade[8192];
    uint8_t block[HPACK_BLOCK_CAP];
};

/* 由调用方从 T11 池取得；不跨 Worker 共用。 / T11 pool storage, owned by one worker. */
struct http2_session {
    const struct http2_config *cfg;
    uint64_t session_id;
    uint32_t next_seq;
    uint32_t largest[2];
    uint32_t upgrade_left;
    uint8_t entry, preface;
    bool upgrade_request, upgrade_response;
    struct http2_stats stats;
    struct http2_stream *latest[2];
    struct http2_setting upgrade_settings;
    struct http2_direction dir[2];
    struct http2_stream streams[HTTP2_STREAM_MAX];
} __rte_cache_aligned;

/* 冻结回调的模块局部扩展。 / Local extension of the frozen parser callbacks. */
struct http2_ops {
    const struct proto_parser *base;
    bool (*probe)(const uint8_t *data, uint32_t length);
    void (*session_init)(struct http2_session *s, const struct http2_config *cfg, uint64_t id);
    void (*gap)(struct proto_parse_ctx *ctx, uint8_t direction, uint32_t seq, uint32_t length);
    void (*session_free)(struct proto_parse_ctx *ctx);
    uint32_t (*buffers)(struct proto_parse_ctx *ctx, uint8_t direction, struct detect_buf *out,
                        uint32_t capacity);
    const struct http_buffer_desc *buffer_descs;
    uint32_t session_size;
};

extern const struct proto_parser http2_registry[1];
extern const struct http2_ops http2_parser_ops;

void http2_init(struct http2_session *s, const struct http2_config *cfg, uint64_t id);
enum proto_parse_status http2_parse(struct http2_session *s, const uint8_t *p, uint32_t n,
                                    uint8_t direction, uint64_t tsc);
void http2_end(struct http2_session *s, enum http_txn_state reason);
void http2_gap(struct http2_session *s, uint32_t length);
uint32_t http2_buffers(struct http2_session *s, uint8_t direction, struct detect_buf *out,
                       uint32_t capacity);
bool http2_encode(const struct http2_txn *txn, uint64_t ts_ns, uint8_t *out, uint32_t capacity,
                  uint32_t *written);

/* 测试或上游已排序载荷的阶段适配。 / Stage adapter for preordered payloads. */
struct http2_stage_ctx {
    struct http2_session *(*lookup)(void *arg, const struct pkt_meta *meta);
    void *arg;
    uint64_t rejected;
} __rte_cache_aligned;

extern const struct dp_stage http2_stage;

#endif
