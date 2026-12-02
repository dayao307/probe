/* 远程访问话单与解析器适配接口。author : devin_ai */
#ifndef PROBE_REMOTE_H
#define PROBE_REMOTE_H

#include <stddef.h>
#include "detect_buf.h"
#include "proto_parser.h"

enum remote_proto { REMOTE_SSH, REMOTE_TELNET, REMOTE_RDP, REMOTE_VNC, REMOTE_COUNT };
enum remote_state { REMOTE_COMPLETE, REMOTE_INCOMPLETE, REMOTE_GAP, REMOTE_TIMEOUT };
enum remote_auth { REMOTE_UNKNOWN, REMOTE_SUCCESS, REMOTE_FAILED };
enum remote_field {
    REMOTE_CLIENT_VER,
    REMOTE_SERVER_VER,
    REMOTE_HASSH,
    REMOTE_HASSH_SERVER,
    REMOTE_USER,
    REMOTE_SECURITY,
    REMOTE_FIELD_COUNT
};

#define REMOTE_TEXT_MAX 256U
#define REMOTE_BUFFER_ID(field) ((uint16_t)(0x3701U + (field)))

/* 可截断的元数据文本。 / Bounded metadata text. */
struct remote_text {
    uint16_t len;
    bool truncated;
    uint8_t bytes[REMOTE_TEXT_MAX];
};

/* 会话内事务恒为 1；两次输出共享该序号。 / Both emissions share transaction 1. */
struct remote_record {
    uint64_t session_id, tsc, resp_time_ms, duration_ms;
    uint32_t txn_seq, attempts;
    enum remote_proto proto;
    enum remote_state state;
    enum remote_auth auth;
    bool has_response, is_final;
    struct remote_text fields[REMOTE_FIELD_COUNT];
};

/* 回调仅同步借用输入指针。 / Callbacks borrow pointers synchronously. */
struct remote_config {
    uint32_t sessions;
    uint64_t tsc_hz;
    uint16_t limits[REMOTE_FIELD_COUNT];
    bool (*emit)(void *, const struct remote_record *);
    void (*inspect)(void *, struct dp_flow *, uint8_t, const struct detect_buf *);
    void *arg;
};

struct remote_stats {
    uint64_t session_full, input_limit, bad_frame, gaps, event_drop;
};

struct remote_worker;
struct remote_session;

/* 模块局部生命周期注册表。 / Module-local parser lifecycle registry. */
struct remote_entry {
    const struct proto_parser *parser;
    bool (*probe)(const uint8_t *, uint32_t, uint8_t);
    struct remote_session *(*session_init)(struct remote_worker *, enum remote_proto,
                                           struct dp_flow *, const struct pkt_meta *);
    void (*gap)(struct remote_session *, uint64_t);
    void (*session_free)(struct remote_session *, enum remote_state, uint64_t);
    const uint16_t *buffers;
    size_t buffer_count;
};

extern const struct remote_entry remote_registry[REMOTE_COUNT];

void remote_config_default(struct remote_config *, uint64_t);
struct remote_worker *remote_worker_create(const struct remote_config *);
void remote_worker_destroy(struct remote_worker *);
const struct remote_stats *remote_worker_stats(const struct remote_worker *);
size_t remote_session_size(void);
struct remote_session *remote_session_init(struct remote_worker *, enum remote_proto,
                                           struct dp_flow *, const struct pkt_meta *);
void remote_gap(struct remote_session *, uint64_t);
void remote_session_free(struct remote_session *, enum remote_state, uint64_t);
size_t remote_record_event(const struct remote_record *, uint64_t, uint16_t, uint8_t *, size_t);

#endif
