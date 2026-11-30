#ifndef PROBE_DNS_H
#define PROBE_DNS_H

#include "detect_buf.h"
#include "dp_stage.h"
#include "proto_parser.h"

#define DNS_HEADER_SIZE 12U
#define DNS_MESSAGE_MAX UINT16_MAX
#define DNS_TXN_MAX 8U
#define DNS_ANSWER_MAX 32U
#define DNS_NAME_WIRE_MAX 255U
#define DNS_RDATA_TEXT_MAX 1024U
#define DNS_APP_ID 5U
#define DNS_QUERY_BUFFER_ID 1U

enum dns_transport { DNS_UDP = 17, DNS_TCP = 6 };
enum dns_txn_state { DNS_COMPLETE, DNS_INCOMPLETE, DNS_GAP, DNS_TIMEOUT };

struct dns_question {
    uint16_t type, class, length;
    uint8_t name[DNS_NAME_WIRE_MAX];
};

struct dns_answer {
    uint32_t ttl;
    uint16_t type;
    char data[DNS_RDATA_TEXT_MAX + 1U];
};

/* 回调内借用；销毁前复制。 / Borrowed for callback; copy before retaining. */
struct dns_record {
    uint64_t session_id, tsc, resp_time_ms;
    uint32_t txn_seq, dns_retrans;
    uint16_t dns_trans_id, flags, qtype, qclass, rcode;
    enum dns_transport transport;
    enum dns_txn_state state;
    bool qname_truncated, answers_truncated, ips_truncated;
    char dns_qname[254];
    uint8_t answer_count, ip_count;
    const struct dns_answer *answers;
    const char (*ips)[46];
};

struct dns_stats {
    uint64_t messages, malformed, unpaired, evicted, gaps, pool_full, seq_full, output_dropped;
};

struct dns_config {
    uint64_t tsc_hz;
    uint32_t udp_sessions, tcp_sessions;
    uint16_t qname_limit, rdata_limit;
    uint8_t answer_limit, ip_limit;
    uint16_t timeout_ms;
    int socket_id;
    bool (*emit)(void *arg, const struct dns_record *record);
    void (*inspect)(void *arg, const struct dp_flow *flow, const struct detect_buf *query);
    void *arg;
};

struct dns_worker;
struct dns_session;

/* 控制路径分配；随后由一个解析 Worker 独占。 / Preallocated, then owned by one parser worker. */
void dns_config_default(struct dns_config *config, uint64_t tsc_hz);
struct dns_worker *dns_worker_create(const struct dns_config *config);
void dns_worker_destroy(struct dns_worker *worker, uint64_t tsc);
const struct dns_stats *dns_worker_stats(const struct dns_worker *worker);
size_t dns_session_bytes(enum dns_transport transport);

struct dns_buffer_desc {
    const char *name;
    uint16_t id;
};

/* 冻结的 T11 parse/reset 外置生命周期补充。 / Lifecycle extension to frozen T11 parse/reset. */
struct dns_parser_entry {
    const struct proto_parser *parser;
    bool (*probe)(enum dns_transport transport, const uint8_t *data, uint32_t length);
    struct dns_session *(*session_init)(struct dns_worker *worker, struct dp_flow *flow,
                                        enum dns_transport transport);
    void (*gap)(struct dns_session *session, uint64_t tsc);
    void (*session_free)(struct dns_session *session, uint64_t tsc);
    struct dns_buffer_desc buffers[1];
};

const struct dns_parser_entry *dns_parser_lookup(uint16_t app_id);
extern const struct dp_stage dp_dns_stage;
enum proto_parse_status dns_tcp_stream(struct dns_worker *worker, struct dp_flow *flow,
                                       const uint8_t *data, uint32_t length, uint8_t direction,
                                       uint64_t tsc);
void dns_tcp_gap(struct dns_worker *worker, struct dp_flow *flow, uint64_t tsc);
void dns_flow_close(struct dns_worker *worker, struct dp_flow *flow, uint64_t tsc);
void dns_worker_timer(struct dns_worker *worker, uint64_t tsc);

/* 调用者预分配事件和编码暂存区。 / Caller preallocates event and encoding scratch. */
size_t dns_record_event(const struct dns_record *record, uint64_t ts_ns, uint16_t lcore_id,
                        uint8_t *event, size_t event_capacity, uint8_t *scratch,
                        size_t scratch_capacity);

#endif
