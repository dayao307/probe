#ifndef PROBE_MAIL_H
#define PROBE_MAIL_H

/* SMTP/POP3/IMAP 共用的邮件解析模块接口。author : devin_ai */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "detect_buf.h"
#include "proto_parser.h"

/* nDPI 6.0 协议号。 */
#define MAIL_POP3_APP_ID 2U
#define MAIL_SMTP_APP_ID 3U
#define MAIL_IMAP_APP_ID 4U

#define MAIL_LINE_MAX 1024U  /* 单行组装上限，超出部分丢弃并计数 */
#define MAIL_HDR_MAX 3072U   /* 展开折行后的单个信头上限 */
#define MAIL_TXN_MAX 4U      /* 每会话邮件事务表容量 */
#define MAIL_TXN_ARENA 6144U /* 每个事务的字符串存储区 */
#define MAIL_CMD_MAX 16U     /* 待应答命令队列容量 */
#define MAIL_TAG_MAX 24U     /* IMAP tag 最大长度 */
#define MAIL_ADDR_MAX 64U    /* mail_to/mail_cc 列表项上限（schema） */
#define MAIL_USER_MAX 256U   /* auth_user 上限（schema） */
#define MAIL_REASON_MAX 256U /* auth_fail_reason 存储上限 */

enum mail_proto { MAIL_SMTP, MAIL_POP3, MAIL_IMAP, MAIL_PROTO_COUNT };
enum mail_txn_state { MAIL_COMPLETE, MAIL_INCOMPLETE, MAIL_GAP, MAIL_TIMEOUT };

/* 邮件话单中的单值字符串字段。 / Scalar string fields of a mail record. */
enum mail_field {
    MAIL_F_FROM,
    MAIL_F_SUBJECT,
    MAIL_F_MESSAGE_ID,
    MAIL_F_DATE,
    MAIL_F_X_MAILER,
    MAIL_F_STATUS,
    MAIL_F_COUNT,
};

/* 借用的字符串视图。 / Borrowed string view. */
struct mail_str {
    const char *data;
    uint16_t length;
    bool truncated;
};

/* 一封邮件的话单，回调内借用。 / One mail record, borrowed for the callback. */
struct mail_record {
    uint64_t session_id, tsc, resp_time_ms, size;
    uint32_t txn_seq;
    enum mail_proto proto;
    enum mail_txn_state state;
    bool has_resp, starttls, to_truncated, cc_truncated;
    uint8_t to_count, cc_count;
    struct mail_str field[MAIL_F_COUNT];
    struct mail_str to[MAIL_ADDR_MAX], cc[MAIL_ADDR_MAX];
};

/* 一次登录认证的话单，不含口令。 / One authentication record, never carries passwords. */
struct mail_auth_record {
    uint64_t session_id, tsc, resp_time_ms;
    uint32_t txn_seq;
    enum mail_proto proto;
    enum mail_txn_state state;
    bool has_result, success;
    struct mail_str user, fail_reason;
};

struct mail_stats {
    uint64_t lines, long_lines, mails, auths, evicted, gaps, abandoned, pool_full, unpaired,
        starttls, rejected, output_dropped;
};

/* 检测缓冲区编号（模块内定义，接入 T41 前由 inspect 回调推送）。 */
enum mail_buffer_id {
    MAIL_BUF_COMMAND = 1,
    MAIL_BUF_RESPONSE,
    MAIL_BUF_HEADER,
    MAIL_BUF_AUTH_USER,
    MAIL_BUF_COUNT = 4,
};

/* 截断长度均可配置，上限为 schema max_len。 / Truncation limits, capped by schema max_len. */
struct mail_config {
    uint64_t tsc_hz;
    uint32_t sessions;
    uint16_t from_limit, addr_limit, subject_limit, message_id_limit, date_limit, x_mailer_limit,
        status_limit, user_limit, reason_limit;
    uint8_t to_limit, cc_limit;
    int socket_id;
    bool (*emit)(void *arg, const struct mail_record *record);
    bool (*emit_auth)(void *arg, const struct mail_auth_record *record);
    void (*inspect)(void *arg, const struct dp_flow *flow, uint8_t dir,
                    const struct detect_buf *buffer);
    void *arg;
};

struct mail_worker;
struct mail_session;

/* 控制路径预分配；之后由单个解析 Worker 独占。 / Preallocated, then owned by one worker. */
void mail_config_default(struct mail_config *config, uint64_t tsc_hz);
struct mail_worker *mail_worker_create(const struct mail_config *config);
void mail_worker_destroy(struct mail_worker *worker, uint64_t tsc);
const struct mail_stats *mail_worker_stats(const struct mail_worker *worker);
size_t mail_session_bytes(void);

struct mail_buffer_desc {
    const char *name;
    uint16_t id;
};

/* 冻结的 T11 parse/reset 之外的生命周期补充。 / Lifecycle extension to frozen parse/reset. */
struct mail_parser_entry {
    const struct proto_parser *parser;
    enum mail_proto proto;
    bool (*probe)(const uint8_t *data, uint32_t length, uint8_t direction);
    struct mail_session *(*session_init)(struct mail_worker *worker, struct dp_flow *flow);
    void (*gap)(struct mail_session *session, uint8_t direction, uint32_t length, uint64_t tsc);
    void (*session_free)(struct mail_session *session, uint64_t tsc);
    const struct mail_buffer_desc *buffers;
    uint32_t buffer_count;
};

const struct mail_parser_entry *mail_parser_lookup(uint16_t app_id);

/* TCP 重组输出接线。 / TCP reassembly delivery hooks. */
enum proto_parse_status mail_tcp_stream(struct mail_worker *worker, struct dp_flow *flow,
                                        uint16_t app_id, const uint8_t *data, uint32_t length,
                                        uint8_t direction, uint64_t tsc);
void mail_tcp_gap(struct mail_worker *worker, struct dp_flow *flow, uint8_t direction,
                  uint32_t length, uint64_t tsc);
void mail_flow_close(struct mail_worker *worker, struct dp_flow *flow, uint64_t tsc);

/* 调用者预分配事件与暂存区。 / Caller preallocates event and scratch. */
size_t mail_record_event(const struct mail_record *record, uint64_t ts_ns, uint16_t lcore_id,
                         uint8_t *event, size_t event_capacity, uint8_t *scratch,
                         size_t scratch_capacity);
size_t mail_auth_event(const struct mail_auth_record *record, uint64_t ts_ns, uint16_t lcore_id,
                       uint8_t *event, size_t event_capacity, uint8_t *scratch,
                       size_t scratch_capacity);

/* 文本工具（供各协议与测试使用）。 / Text helpers shared by protocols and tests. */
uint32_t mail_base64_decode(const uint8_t *in, uint32_t length, uint8_t *out, uint32_t capacity);
uint32_t mail_decode_words(const uint8_t *in, uint32_t length, uint8_t *out, uint32_t capacity);

#endif
