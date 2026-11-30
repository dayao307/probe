/* author : devin_ai */
#ifndef PROBE_QUIC_H
#define PROBE_QUIC_H

#include "tls.h"

#define QUIC_CID_MAX 20U
#define QUIC_DATAGRAM_MAX UINT16_MAX

/* RFC 9001 Initial 密钥 / RFC 9001 Initial keys. */
struct quic_keys {
    uint8_t key[16], iv[12], hp[16];
};

/* Initial 事务元数据 / Initial transaction metadata. */
struct quic_record {
    struct tls_text sni, alpn[TLS_ALPN_MAX];
    uint64_t start_ns, end_ns;
    uint32_t version, txn_seq;
    enum tls_txn_state txn_state;
    uint8_t alpn_count;
    bool sni_cut, alpn_cut;
};

typedef bool (*quic_emit_fn)(void *arg, const struct quic_record *record);
struct quic_worker;

/* 有界 Initial 状态，每会话单槽 / Bounded single-slot Initial state. */
struct quic_session {
    struct quic_worker *worker;
    struct tls_stats *stats;
    quic_emit_fn emit;
    void *arg;
    struct quic_keys keys[2];
    uint64_t largest_pn[2];
    uint64_t now_ns;
    struct tls_limits limits;
    uint32_t contiguous;
    bool have_keys, have_pn[2], active, stopped;
    struct quic_record record;
    uint8_t crypto[TLS_HANDSHAKE_MAX + 4];
    uint8_t present[(TLS_HANDSHAKE_MAX + 4 + 7) / 8];
} __rte_cache_aligned;

/* 模块内生命周期适配 / Module-local parser lifecycle adapter. */
struct quic_parser_entry {
    const struct proto_parser *parser;
    enum proto_parse_status (*probe)(const uint8_t *data, uint32_t length);
    struct quic_session *(*session_init)(struct rte_mempool *pool, struct quic_worker *worker,
                                         const struct tls_limits *limits, struct tls_stats *stats,
                                         quic_emit_fn emit, void *arg);
    void (*session_free)(struct rte_mempool *pool, struct quic_session *session, bool timeout);
    const char *sni_buffer;
};

extern const struct quic_parser_entry quic_parser_registry[];
extern const size_t quic_parser_registry_count;

/* 冷路径创建/释放，每 Worker 独占 / Cold-path allocation, exclusive to one worker. */
struct quic_worker *quic_worker_create(void);
void quic_worker_destroy(struct quic_worker *worker);

/* 初始化预分配会话，输入为完整 UDP 载荷 / Init preallocated session; input is a UDP payload. */
void quic_session_init(struct quic_session *session, struct quic_worker *worker,
                       const struct tls_limits *limits, struct tls_stats *stats, quic_emit_fn emit,
                       void *arg);

/* 设置报文/关闭时间；冲刷一次 / Set packet/close time; flush once. */
void quic_session_time(struct quic_session *session, uint64_t utc_ns);
void quic_session_end(struct quic_session *session, bool timeout);

/* SNI 视图借用话单内存 / SNI view borrows record storage. */
bool quic_detect_sni(const struct quic_record *record, struct detect_buf *buffer);

/* 编码已冻结的 QUIC 话单 / Encode a record using the frozen QUIC schema. */
bool quic_event_encode(const struct quic_record *record, uint64_t session_id,
                       const struct pkt_meta *meta, uint16_t lcore, uint8_t *out, size_t capacity,
                       size_t *written);

#endif
