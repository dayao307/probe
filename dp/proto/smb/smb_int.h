#ifndef PROBE_SMB_INT_H
#define PROBE_SMB_INT_H

/* SMB 模块内部结构。author : devin_ai */

#include <sys/types.h>

#include <rte_common.h>
#include <rte_mempool.h>

#include "smb.h"

#define SMB2_HDR 64U
#define SMB2_NEGOTIATE 0x0000U
#define SMB2_SESSION_SETUP 0x0001U
#define SMB2_TREE_CONNECT 0x0003U
#define SMB2_FLAG_RESPONSE 0x00000001U
#define SMB2_FLAG_ASYNC 0x00000002U
#define NT_STATUS_PENDING 0x00000103U
#define NT_STATUS_MORE_PROCESSING 0xC0000016U
#define SMB_SESSION_ENCRYPT 0x0004U
#define SMB_SHARE_ENCRYPT 0x00008000U
#define SMB_CAP_ENCRYPTION 0x00000040U

/* 单方向 NetBIOS/SMB 分帧状态。 / Per-direction framing state. */
struct smb_dir {
    uint32_t need;  /* 当前消息剩余未读字节 / remaining bytes of current frame */
    uint32_t total; /* 当前消息总长 / current frame length */
    uint16_t used;  /* buf 已缓存字节 / buffered prefix bytes */
    uint8_t hdr_used;
    uint8_t type;
    bool resync, done;
    uint64_t start;
    uint8_t hdr[4];
    uint8_t buf[SMB_MSG_MAX];
};

/* 待应答事务。 / Pending transaction. */
struct smb_txn {
    uint64_t message_id;
    uint16_t command;
    bool used, awaiting; /* awaiting：请求已发出、尚无最终应答 */
    uint32_t age;
    struct smb_record rec;
};

/* 当前已认证身份，用于后续 tree_connect 话单。 / Current identity. */
struct smb_identity {
    uint64_t smb_session_id;
    bool valid, encrypted;
    struct smb_text user, domain, host;
    uint8_t user_b[SMB_USER_MAX], domain_b[SMB_USER_MAX], host_b[SMB_USER_MAX];
};

struct smb_worker {
    struct smb_config cfg;
    struct smb_stats stats;
    struct rte_mempool *pool;
} __rte_cache_aligned;

struct smb_session {
    /* 热字段 / hot fields */
    struct smb_worker *worker;
    struct dp_flow *flow;
    uint32_t txn_seq, age;
    uint16_t dialect, client_port, server_port;
    bool stopped, cap_encrypt, saw_encrypted, emitted_encrypted;
    uint64_t encrypted_session;
    struct smb_dir dir[2];
    struct smb_txn txn[SMB_TXN_MAX];
    struct smb_identity id;
} __rte_cache_aligned;

void smb_message(struct smb_session *, uint8_t, const uint8_t *, uint32_t, uint64_t);
void smb_flush(struct smb_session *, enum smb_state, uint64_t);
struct smb_text smb_utf16(uint8_t *, uint16_t, const uint8_t *, uint32_t);
struct smb_text smb_bytes(uint8_t *, uint16_t, const uint8_t *, uint32_t);

static inline uint16_t smb_le16(const uint8_t *p) { return (uint16_t)(p[0] | p[1] << 8U); }
static inline uint32_t smb_le32(const uint8_t *p)
{
    return (uint32_t)p[0] | (uint32_t)p[1] << 8U | (uint32_t)p[2] << 16U | (uint32_t)p[3] << 24U;
}
static inline uint64_t smb_le64(const uint8_t *p)
{
    return (uint64_t)smb_le32(p) | (uint64_t)smb_le32(p + 4U) << 32U;
}

#endif
