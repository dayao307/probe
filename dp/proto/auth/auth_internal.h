#ifndef PROBE_AUTH_INTERNAL_H
#define PROBE_AUTH_INTERNAL_H

#include <string.h>
#include <sys/types.h>
#include <rte_mempool.h>

#include "auth.h"
#include "../common/ber.h"

#define AUTH_FRAME_MAX 16384U
#define AUTH_RADIUS_CHALLENGES 4U

struct auth_txn {
    uint64_t id, tsc, order;
    uint32_t nonce;
    bool active, continuation;
    uint16_t len[AUTH_FIELDS];
    bool cut[AUTH_FIELDS];
    uint8_t user[256], domain[256], service[512], etype[64], calling[256];
    uint8_t state_token[253], state_len;
    uint8_t request_authenticator[16];
    uint8_t framed_ip[4];
    bool has_ip;
};

struct auth_frame {
    uint32_t used, need, skip;
    uint8_t skip_tag;
    bool skip_tag_pending;
    uint8_t data[AUTH_FRAME_MAX];
};

struct auth_worker {
    struct auth_config cfg;
    struct auth_stats stats;
    struct rte_mempool *pool;
};

struct auth_radius_challenge {
    uint8_t id, authenticator[16];
};

struct auth_session {
    struct auth_worker *worker;
    struct dp_flow *flow;
    uint64_t now, order;
    enum auth_proto proto;
    bool stopped, tcp, attached;
    uint8_t src[16], dst[16], addr_len;
    uint16_t src_port, dst_port;
    uint8_t radius_challenge_next, radius_challenge_count;
    struct auth_txn tx[AUTH_TXN_MAX];
    struct auth_frame frame[2];
    struct auth_radius_challenge radius_challenges[AUTH_RADIUS_CHALLENGES];
} __rte_cache_aligned;

static inline uint32_t auth_be(const uint8_t *p, unsigned width)
{
    uint32_t n = 0U;
    for (unsigned i = 0U; i < width; ++i) {
        n = (n << 8U) | p[i];
    }
    return n;
}

static inline uint64_t auth_le(const uint8_t *p, unsigned width)
{
    uint64_t n = 0U;
    for (unsigned i = width; i != 0U; --i) {
        n = (n << 8U) | p[i - 1U];
    }
    return n;
}

struct auth_txn *auth_find(struct auth_session *, uint64_t);
struct auth_txn *auth_begin(struct auth_session *, uint64_t);
void auth_finish(struct auth_session *, struct auth_txn *, enum auth_result, const char *);
void auth_abandon(struct auth_session *, struct auth_txn *);
void auth_set(struct auth_session *, struct auth_txn *, enum auth_field, struct ber_view, bool);
void auth_qualified(struct auth_session *, struct auth_txn *, struct ber_view);
void auth_inspect(struct auth_session *, const struct auth_txn *, uint8_t);

#define AUTH_HANDLER(name)                                                                         \
    bool name##_probe(const uint8_t *, uint32_t, uint8_t);                                         \
    bool name##_message(struct auth_session *, struct ber_view, uint8_t)
AUTH_HANDLER(ldap);
AUTH_HANDLER(kerberos);
AUTH_HANDLER(ntlm);
AUTH_HANDLER(radius);
#undef AUTH_HANDLER
void kerberos_skip_reply(struct auth_session *, uint8_t);

#endif
