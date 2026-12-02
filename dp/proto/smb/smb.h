#ifndef PROBE_SMB_H
#define PROBE_SMB_H

/* SMB2/3 解析模块接口（T36 第 1 部分）。author : devin_ai */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "detect_buf.h"
#include "proto_parser.h"

#define SMB_APP_ID 41U /* nDPI 6.0 NDPI_PROTOCOL_SMBV23 */
#define SMB_MSG_MAX 8192U /* 每方向缓存的单条消息前缀上限 / per-direction message prefix */
#define SMB_TXN_MAX 4U      /* 每会话待应答事务表容量 / pending transaction table size */
#define SMB_CHAIN_MAX 16U   /* 复合请求链最多处理的消息数 / compound chain bound */
#define SMB_USER_MAX 256U   /* smb_user/smb_domain/smb_host 上限（schema） */
#define SMB_SHARE_MAX 1024U /* smb_share 上限（schema） */

/* 事务状态，与 schema txn_state 枚举一致。 / Transaction state (schema txn_state). */
enum smb_state { SMB_COMPLETE, SMB_INCOMPLETE, SMB_GAP, SMB_TIMEOUT };
/* 话单事件，与 schema smb_event 枚举一致。 / Record event (schema smb_event). */
enum smb_event { SMB_LOGIN, SMB_TREE_CONNECT };
/* 模块局部检测缓冲区 ID。 / Module-local detection buffer IDs. */
enum smb_buffer { SMB_BUF_USER = 0x3601, SMB_BUF_DOMAIN, SMB_BUF_HOST, SMB_BUF_SHARE };

/* 截断后的文本长度。 / Bounded text length. */
struct smb_text {
    uint16_t len;
    bool truncated;
};

/* 一条 SMB 协议话单；字符串均为 UTF-8。 / One SMB record; strings are UTF-8. */
struct smb_record {
    uint64_t session_id;     /* 探针会话 ID / probe session id */
    uint64_t smb_session_id; /* SMB2 SessionId，不输出 / SMB2 SessionId, not emitted */
    uint64_t tsc, start, resp_ms;
    uint32_t txn_seq;
    uint32_t status; /* NT 状态码 / NTSTATUS */
    uint16_t dialect;
    bool has_status, encrypted;
    enum smb_event event;
    enum smb_state state;
    struct smb_text user, domain, host, share;
    uint8_t user_b[SMB_USER_MAX], domain_b[SMB_USER_MAX], host_b[SMB_USER_MAX];
    uint8_t share_b[SMB_SHARE_MAX];
};

/* Worker 级配置。 / Per-worker configuration. */
struct smb_config {
    uint32_t sessions; /* 上下文内存池容量 / context pool capacity */
    uint64_t tsc_hz;
    uint16_t user_limit, domain_limit, host_limit, share_limit; /* 截断长度（字节） */
    bool (*emit)(void *, const struct smb_record *);
    void (*inspect)(void *, struct dp_flow *, uint8_t, const struct detect_buf *);
    void *arg;
};

/* 降级与异常计数。 / Degradation counters. */
struct smb_stats {
    uint64_t session_full, txn_full, msg_oversize, bad_frame, resync, gaps, event_drop,
        encrypted_msgs, compressed_msgs, smb1_msgs, bad_message;
};

struct smb_worker;
struct smb_session;

/* 补齐冻结接口缺少的生命周期回调。 / Lifecycle hooks missing from the frozen interface. */
struct smb_parser_entry {
    const struct proto_parser *parser;
    bool (*probe)(const uint8_t *, uint32_t, uint8_t);
    struct smb_session *(*session_init)(struct smb_worker *, struct dp_flow *,
                                        const struct pkt_meta *);
    void (*gap)(struct smb_session *, uint64_t);
    void (*session_free)(struct smb_session *, enum smb_state, uint64_t);
    const uint16_t *buffers;
    size_t buffer_count;
};

extern const struct smb_parser_entry smb_parser_registry[1];

void smb_config_default(struct smb_config *, uint64_t);
struct smb_worker *smb_worker_create(const struct smb_config *);
void smb_worker_destroy(struct smb_worker *);
const struct smb_stats *smb_worker_stats(const struct smb_worker *);
size_t smb_session_size(void);

bool smb_probe(const uint8_t *, uint32_t, uint8_t);
struct smb_session *smb_session_init(struct smb_worker *, struct dp_flow *,
                                     const struct pkt_meta *);
void smb_session_free(struct smb_session *, enum smb_state, uint64_t);
void smb_gap(struct smb_session *, uint64_t);
/* dir：0 为客户端到服务器。 / dir 0 is client to server. */
enum proto_parse_status smb_process(struct smb_session *, const uint8_t *, uint32_t, uint8_t,
                                    uint64_t);
struct smb_session *smb_attach_packet(struct smb_worker *, struct pkt_meta *);
size_t smb_record_event(const struct smb_record *, uint64_t, uint16_t, uint8_t *, size_t);

#endif
