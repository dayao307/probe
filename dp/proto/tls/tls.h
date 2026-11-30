#ifndef PROBE_TLS_H
#define PROBE_TLS_H

#include "detect_buf.h"
#include "proto_parser.h"

#define TLS_HANDSHAKE_MAX 32768U
#define TLS_ALPN_MAX 16U
#define TLS_SAN_MAX 32U
#define TLS_TEXT_MAX 255U
#define TLS_NAME_MAX 2048U

enum tls_txn_state { TLS_COMPLETE, TLS_INCOMPLETE, TLS_GAP, TLS_TIMEOUT };
enum tls_result { TLS_OK, TLS_ALERT, TLS_UNFINISHED };
enum tls_buffer {
    TLS_BUF_SNI,
    TLS_BUF_JA3,
    TLS_BUF_JA3S,
    TLS_BUF_JA4,
    TLS_BUF_SUBJECT,
    TLS_BUF_ISSUER,
    TLS_BUF_SHA1,
    TLS_BUF_SHA256,
    TLS_BUF_COUNT
};

struct tls_text {
    uint16_t len;
    uint8_t data[TLS_TEXT_MAX];
};

struct tls_limits {
    uint16_t sni, alpn_entries, alpn_bytes, name, serial, san_entries, san_bytes;
};

struct tls_cert {
    uint64_t not_before, not_after;
    char subject[TLS_NAME_MAX + 1], issuer[TLS_NAME_MAX + 1], serial[257];
    char sha1[41], sha256[65];
    const uint8_t *der;
    uint32_t der_len;
    struct tls_text san[TLS_SAN_MAX];
    uint8_t san_count, chain_len;
    bool present, self_signed, self_signed_known, expired, expiry_known;
    bool subject_cut, issuer_cut, serial_cut, san_cut;
};

struct tls_record {
    struct tls_cert cert;
    struct tls_text sni, alpn[TLS_ALPN_MAX];
    char ja3[33], ja3s[33], ja4[37];
    uint64_t start_ns, end_ns;
    uint32_t txn_seq;
    uint16_t version, cipher, alert;
    uint8_t alpn_count;
    enum tls_txn_state txn_state;
    enum tls_result result;
    bool sni_cut, alpn_cut, resumed;
};

struct tls_stats {
    _Atomic uint64_t pool_full, malformed, limit, evicted, emitted, output_dropped;
};

typedef bool (*tls_emit_fn)(void *arg, const struct tls_record *record);

struct tls_stream {
    uint32_t record_left, message_left, used;
    uint8_t record_header[5], message_header[4], alert[2];
    uint8_t rh_used, mh_used, content, alert_used;
    bool ccs, finished;
    uint8_t body[TLS_HANDSHAKE_MAX];
};

struct tls_session {
    tls_emit_fn emit;
    void *arg;
    struct tls_stats *stats;
    uint64_t now_ns;
    uint32_t sequence;
    uint8_t client_dir;
    bool active, have_server, retry, stopped;
    uint8_t session_id[32], session_id_len;
    struct tls_limits limits;
    struct tls_stream stream[2];
    struct tls_record record;
} __rte_cache_aligned;

struct rte_mempool;
struct tls_parser_entry {
    const struct proto_parser *parser;
    enum proto_parse_status (*probe)(const uint8_t *data, uint32_t length);
    struct tls_session *(*session_init)(struct rte_mempool *pool, const struct tls_limits *limits,
                                        struct tls_stats *stats, tls_emit_fn emit, void *arg);
    void (*gap)(struct tls_session *session);
    void (*session_free)(struct rte_mempool *pool, struct tls_session *session, bool timeout);
    const char *const *buffers;
};

extern const struct tls_parser_entry tls_parser_registry[];
extern const size_t tls_parser_registry_count;
void tls_session_init(struct tls_session *session, const struct tls_limits *limits,
                      struct tls_stats *stats, tls_emit_fn emit, void *arg);
void tls_session_time(struct tls_session *session, uint64_t utc_ns);
void tls_session_end(struct tls_session *session, bool timeout);
bool tls_cert_verify_signature(struct tls_cert *cert);
bool tls_detect_buffer(const struct tls_record *record, enum tls_buffer which,
                       struct detect_buf *buffer);

#endif
