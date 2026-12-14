#ifndef PROBE_AUTH_H
#define PROBE_AUTH_H

#include <stddef.h>

#include "detect_buf.h"
#include "dp_stage.h"
#include "proto_parser.h"

#define AUTH_TXN_MAX 4U
#define AUTH_APP_NTLM 0x3901U
#define AUTH_BUFFER_USER 0x3902U
#define AUTH_BUFFER_DOMAIN 0x3903U
#define AUTH_BUFFER_SERVICE 0x3904U
#define AUTH_BUFFER_CALLING 0x3905U

enum auth_proto { AUTH_LDAP, AUTH_KERBEROS, AUTH_NTLM, AUTH_RADIUS, AUTH_COUNT };
enum auth_state { AUTH_COMPLETE, AUTH_INCOMPLETE, AUTH_GAP, AUTH_TIMEOUT };
enum auth_result { AUTH_UNKNOWN, AUTH_SUCCESS, AUTH_FAILED };
enum auth_field { AUTH_USER, AUTH_DOMAIN, AUTH_SERVICE, AUTH_ETYPE, AUTH_CALLING, AUTH_FIELDS };

struct auth_text {
    const uint8_t *bytes;
    uint16_t len;
    bool truncated;
};

struct auth_record {
    uint64_t session_id, tsc, resp_time_ms;
    uint32_t txn_seq;
    enum auth_proto proto;
    enum auth_state state;
    enum auth_result result;
    struct auth_text fields[AUTH_FIELDS];
    const char *reason;
    uint8_t src[16], dst[16], addr_len, l4;
    uint16_t src_port, dst_port;
    uint8_t framed_ip[4];
    bool has_ip;
};

struct auth_config {
    uint32_t sessions;
    uint64_t tsc_hz;
    uint16_t field_max[AUTH_FIELDS];
    bool (*emit)(void *, const struct auth_record *);
    void (*inspect)(void *, struct dp_flow *, uint8_t, const struct detect_buf *);
    void *arg;
};

struct auth_stats {
    uint64_t session_full, txn_full, gaps, bad_frame, input_limit, event_drop;
};

struct auth_worker;
struct auth_session;

struct auth_entry {
    const struct proto_parser *parser;
    bool (*probe)(const uint8_t *, uint32_t, uint8_t);
    struct auth_session *(*session_init)(struct auth_worker *, enum auth_proto, struct dp_flow *,
                                         const struct pkt_meta *);
    void (*gap)(struct auth_session *, uint64_t);
    void (*session_free)(struct auth_session *, enum auth_state, uint64_t);
    const uint16_t *buffers;
    size_t buffer_count;
};

extern const struct auth_entry auth_registry[AUTH_COUNT];
extern const struct dp_stage auth_stage;
void auth_config_default(struct auth_config *, uint64_t);
struct auth_worker *auth_worker_create(const struct auth_config *);
void auth_worker_destroy(struct auth_worker *);
const struct auth_stats *auth_worker_stats(const struct auth_worker *);
size_t auth_session_size(void);
struct auth_session *auth_ntlm_open(struct auth_worker *, struct dp_flow *,
                                    const struct pkt_meta *);
enum proto_parse_status auth_feed(struct auth_session *, struct pkt_meta *, uint8_t,
                                  const uint8_t *, uint32_t);
size_t auth_record_event(const struct auth_record *, uint64_t, uint16_t, uint8_t *, size_t);

#endif
