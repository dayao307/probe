#ifndef PROBE_MAIL_INT_H
#define PROBE_MAIL_INT_H

/* 邮件解析模块内部结构与核心工具，仅本模块使用。author : devin_ai */

#include "mail.h"

#include <rte_common.h>

#define MAIL_NO_TXN (-1)
#define MAIL_POOL_LIMIT 65536U
#define MAIL_TSC_HZ_MAX (UINT64_C(1) << 40U)

/* 方向上的数据模式。 / Per-direction framing mode. */
enum mail_mode {
    MAIL_MODE_CMD,   /* 命令或应答行 */
    MAIL_MODE_DOT,   /* 以单独一行 "." 结束的多行内容（含 dot-stuffing） */
    MAIL_MODE_COUNT, /* 按字节计数的内容（IMAP literal、SMTP BDAT） */
};

/* 单方向行组装状态。 / Per-direction line assembly state. */
struct mail_dir {
    uint64_t remaining; /* COUNT 模式剩余字节 */
    uint64_t content;   /* 当前内容已收字节（解除 dot-stuffing 后） */
    uint32_t len;       /* line 中已组装字节 */
    uint32_t raw;       /* 当前行实际总长度 */
    uint8_t mode;       /* enum mail_mode */
    int8_t txn;         /* 内容所属事务；MAIL_NO_TXN 表示只计数不解析 */
    bool resync;        /* gap 后丢弃到下一个 LF */
    bool headers;       /* 内容仍处于信头区 */
    bool mime_enabled; /* 本段内容是否允许进入 MIME 正文解析（IMAP 仅信头字面量为 false） */
    bool line_stuffed; /* DOT 模式下当前超长行首已去除了透明点 */
    char line[MAIL_LINE_MAX];
};

/* 事务内单个附件的存储槽位。 / Per-attachment slot inside a transaction. */
struct mail_attach_slot {
    uint64_t size;
    uint64_t file_id;
    uint16_t name_off, name_len;
    uint16_t mime_off, mime_len;
    uint16_t md5_off, md5_len;
    uint16_t sha_off, sha_len;
    bool name_trunc, mime_trunc;
};

/* 一封邮件事务。 / One mail transaction. */
struct mail_txn {
    uint64_t start_tsc, size;
    uint32_t seq;
    uint16_t cmd_id; /* IMAP：所属 FETCH 命令编号 */
    uint16_t used;   /* arena 已用字节 */
    bool active, gap, starttls, to_env, body_done, started, hdr_open;
    uint8_t to_count, cc_count, attach_count;
    bool to_trunc, cc_trunc, attach_trunc;
    uint16_t off[MAIL_F_COUNT], len[MAIL_F_COUNT];
    bool trunc[MAIL_F_COUNT], set[MAIL_F_COUNT];
    uint16_t to_off[MAIL_ADDR_MAX], to_len[MAIL_ADDR_MAX];
    uint16_t cc_off[MAIL_ADDR_MAX], cc_len[MAIL_ADDR_MAX];
    struct mail_attach_slot attach[MAIL_ATTACH_MAX];
    char arena[MAIL_TXN_ARENA];
};

/* MIME 解析阶段。 / MIME parser phase. */
enum mail_mime_phase {
    MIME_IDLE = 0,
    MIME_PREAMBLE,
    MIME_HEADERS,
    MIME_BODY,
    MIME_EPILOGUE,
};

/* MIME 嵌套栈条目（multipart 或 message/rfc822）。 / MIME nesting stack entry. */
struct mail_mime_level {
    uint8_t boundary_len;
    bool is_rfc822;
    char boundary[MAIL_BOUNDARY_MAX];
};

/* 当前正在解析的 MIME part 状态。 / Active MIME part state. */
struct mail_mime_part {
    uint8_t cte; /* enum mail_cte */
    uint8_t mime_len;
    uint8_t boundary_len;
    uint8_t b64_bits;
    uint16_t name_len;
    uint16_t file_flags;
    uint32_t b64_acc;
    uint64_t decoded_bytes;
    uint64_t file_id;
    int8_t attach_idx;
    bool name_trunc, mime_trunc;
    bool is_attachment, disp_attachment, has_filename, has_name;
    bool is_multipart, is_rfc822, is_text;
    bool file_open, file_accepted, limit_hit;
    bool pending_crlf, prev_had_cr, b64_pad;
    char mime[MAIL_MIME_TYPE_MAX];
    char name[MAIL_FILENAME_MAX];
    char boundary[MAIL_BOUNDARY_MAX];
};

#define MAIL_MIME_PARTIAL_MAX 256U

/* 每会话 MIME 流式解析状态。 / Per-session streaming MIME state. */
struct mail_mime {
    bool active;
    bool in_long_line;
    uint8_t dir;
    int8_t txn;
    uint8_t phase; /* enum mail_mime_phase */
    uint8_t depth;
    uint16_t partial_len;
    uint32_t body_detected;
    struct mail_mime_level stack[MAIL_MIME_DEPTH_MAX];
    struct mail_mime_part part;
    char partial[MAIL_MIME_PARTIAL_MAX]; /* BDAT 块边界切开的半行暂存 */
};

/* 待应答命令。 / Command awaiting its response. */
struct mail_cmd {
    uint64_t tsc;
    uint16_t id;
    uint8_t type;
    int8_t txn;
    uint8_t tag_len;
    bool flag;
    uint8_t repeat; /* 合并的同类命令数（不含本条） */
    char tag[MAIL_TAG_MAX];
};

/* SASL 机制。 / SASL mechanisms. */
enum mail_sasl {
    MAIL_SASL_NONE,
    MAIL_SASL_PLAIN,
    MAIL_SASL_LOGIN,
    MAIL_SASL_CRAM,
    MAIL_SASL_XOAUTH2,
    MAIL_SASL_OAUTHBEARER,
    MAIL_SASL_OTHER
};

/* 进行中的认证；口令从不保存。 / In-progress authentication; passwords are never stored. */
struct mail_auth {
    uint64_t tsc;
    uint32_t seq;
    bool active, awaiting, gap, user_trunc;
    uint8_t mech, step;
    uint16_t user_len;
    char user[MAIL_USER_MAX];
};

/* 当前信头组装。 / Header being unfolded. */
struct mail_hdr {
    uint16_t len;
    uint8_t id;
    bool overflow, partial;
    char buf[MAIL_HDR_MAX];
};

struct mail_session {
    /* 第一缓存行：热字段。 */
    struct mail_worker *worker;
    struct dp_flow *flow;
    struct mail_session *next_free;
    uint8_t proto;
    bool abandoned, tls, greeted, in_fetch, client_cont, server_cont, client_lit_wait;
    uint8_t lit_kind, lit_tag_len;
    int8_t cur; /* SMTP 当前信封事务 / IMAP 当前 FETCH 事务 */
    uint8_t cmd_head, cmd_count;
    uint16_t cmd_next_id, cmd_lost;
    uint64_t last_tsc;
    uint64_t client_lit; /* 等待服务器许可的同步字面量长度 */
    struct mail_auth auth;
    struct mail_hdr hdr;
    struct mail_mime mime;
    struct mail_cmd cmd[MAIL_CMD_MAX];
    char lit_tag[MAIL_TAG_MAX];
    struct mail_dir dir[2];
    struct mail_txn txn[MAIL_TXN_MAX];
} __rte_cache_aligned;

struct mail_worker {
    struct mail_config cfg;
    struct mail_stats stats;
    struct mail_session *pool, *free;
    struct mail_record record;
};

/* 协议状态机回调。 / Protocol state machine callbacks. */
struct mail_proto_ops {
    void (*line)(struct mail_session *s, uint8_t dir, const char *line, uint32_t length,
                 bool overflow, uint64_t tsc);
    void (*content_end)(struct mail_session *s, uint8_t dir, int idx, uint8_t mode, uint64_t tsc);
    void (*gap)(struct mail_session *s, uint8_t dir);
};

extern const struct mail_proto_ops mail_smtp_ops, mail_pop3_ops, mail_imap_ops;

/* 核心：事务、认证、命令队列。 */
int mail_txn_new(struct mail_session *s, uint64_t tsc);
void mail_txn_set(struct mail_session *s, int idx, enum mail_field field, const char *data,
                  uint32_t length);
void mail_txn_addr(struct mail_session *s, int idx, bool cc, const char *data, uint32_t length);
void mail_txn_emit(struct mail_session *s, int idx, enum mail_txn_state state, const char *status,
                   uint32_t status_len, uint64_t tsc);
void mail_txn_drop(struct mail_session *s, int idx);
void mail_auth_begin(struct mail_session *s, uint8_t mech, uint64_t tsc);
void mail_auth_user(struct mail_session *s, const char *data, uint32_t length);
void mail_auth_finish(struct mail_session *s, bool success, const char *reason, uint32_t length,
                      uint64_t tsc);
void mail_auth_sasl(struct mail_session *s, const char *line, uint32_t length);
uint8_t mail_sasl_mech(const char *name, uint32_t length);
bool mail_cmd_push(struct mail_session *s, uint8_t type, int8_t txn, const char *tag,
                   uint32_t tag_len, uint64_t tsc);
bool mail_cmd_pop(struct mail_session *s, struct mail_cmd *out);
bool mail_cmd_take_tag(struct mail_session *s, const char *tag, uint32_t tag_len,
                       struct mail_cmd *out);
void mail_cmd_clear(struct mail_session *s);
bool mail_cmd_repeat(struct mail_session *s, uint8_t type, int8_t txn);
void mail_hdr_join(struct mail_session *s, const char *line, uint32_t length);
void mail_starttls(struct mail_session *s, const char *status, uint32_t length, uint64_t tsc);
void mail_content_begin(struct mail_session *s, uint8_t dir, int idx, enum mail_mode mode,
                        uint64_t count);
void mail_inspect(struct mail_session *s, uint8_t dir, uint16_t id, const char *data,
                  uint32_t length);
void mail_inspect_flags(struct mail_session *s, uint8_t dir, uint16_t id, const uint8_t *data,
                        uint32_t length, uint16_t flags);
uint32_t mail_utf8_copy(char *dst, uint32_t cap, const char *src, uint32_t length, bool *trunc);
int mail_txn_attach_open(struct mail_session *s, int idx, const char *name, uint16_t name_len,
                         bool name_trunc, const char *mime, uint16_t mime_len, bool mime_trunc,
                         uint64_t file_id);
void mail_txn_attach_finish(struct mail_session *s, int idx, int attach_idx, uint64_t size,
                            const struct mail_file_hashes *hashes);
uint64_t mail_ticks_ms(const struct mail_session *s, uint64_t start, uint64_t end);

/* MIME 流式解析（mail_mime.c）。 */
enum mail_mime_hdr_kind {
    MAIL_MIME_HDR_CT = 1,
    MAIL_MIME_HDR_CTE,
    MAIL_MIME_HDR_CD,
};
void mail_mime_reset(struct mail_session *s);
void mail_mime_begin(struct mail_session *s, uint8_t dir, int idx);
void mail_mime_header(struct mail_session *s, int idx, enum mail_mime_hdr_kind kind,
                      const char *value, uint32_t length);
void mail_mime_headers_end(struct mail_session *s, uint8_t dir, int idx);
void mail_mime_line(struct mail_session *s, uint8_t dir, int idx, const char *line, uint32_t length,
                    bool had_cr, bool has_lf);
void mail_mime_chunk(struct mail_session *s, uint8_t dir, int idx, const char *data,
                     uint32_t length);
void mail_mime_gap(struct mail_session *s, uint8_t dir);
void mail_mime_finish(struct mail_session *s, int idx, bool truncated);

/* 文本工具。 */
void mail_hdr_line(struct mail_session *s, int idx, const char *line, uint32_t length);
void mail_hdr_finish(struct mail_session *s, int idx);
bool mail_word_eq(const char *data, uint32_t length, const char *word);
uint32_t mail_trim(const char **data, uint32_t length);
uint32_t mail_token(const char *data, uint32_t length, uint32_t *pos, const char **token);
uint32_t mail_angle_addr(const char *data, uint32_t length, const char **addr);

#endif
