/* T37 模块间流式状态。author : devin_ai */
#ifndef PROBE_REMOTE_INTERNAL_H
#define PROBE_REMOTE_INTERNAL_H

#include <string.h>
#include <sys/types.h>
#include <rte_mempool.h>
#include "remote.h"

#define REMOTE_SSH_FRAME_MAX 8192U
#define REMOTE_TELNET_MAX 65536U

/* 两方向独立的分帧上下文。 / Independent directional framing state. */
struct remote_dir {
    uint16_t used, need;
    uint8_t phase, lines;
    bool done, overflow;
    uint8_t bytes[REMOTE_SSH_FRAME_MAX];
};

struct remote_worker {
    struct remote_config cfg;
    struct remote_stats stats;
    struct rte_mempool *pool;
} __rte_cache_aligned;

struct remote_session {
    struct remote_worker *worker;
    struct dp_flow *flow;
    uint64_t started;
    bool stopped, complete, observed, notified, gap;
    uint8_t phase, security, minor;
    uint32_t budget;
    bool expect_user, expect_result;
    enum remote_proto proto;
    uint8_t vnc_offered[32];
    struct remote_record rec;
    struct remote_dir dir[2];
} __rte_cache_aligned;

static inline uint16_t remote_be16(const uint8_t *p)
{
    return (uint16_t)((uint16_t)p[0] << 8U | p[1]);
}

static inline uint32_t remote_be32(const uint8_t *p)
{
    return (uint32_t)p[0] << 24U | (uint32_t)p[1] << 16U | (uint32_t)p[2] << 8U | p[3];
}

static inline uint32_t remote_le32(const uint8_t *p)
{
    return (uint32_t)p[3] << 24U | (uint32_t)p[2] << 16U | (uint32_t)p[1] << 8U | p[0];
}

static inline uint32_t remote_take(struct remote_dir *d, const uint8_t *p, uint32_t len)
{
    const uint32_t n = RTE_MIN((uint32_t)(d->need - d->used), len);
    memcpy(d->bytes + d->used, p, n);
    d->used = (uint16_t)(d->used + n);
    return n;
}

void remote_text_set(struct remote_session *, enum remote_field, uint8_t, const uint8_t *, uint16_t,
                     bool);
void remote_auth_result(struct remote_session *, enum remote_auth);
bool ssh_probe(const uint8_t *, uint32_t, uint8_t);
bool telnet_probe(const uint8_t *, uint32_t, uint8_t);
bool rdp_probe(const uint8_t *, uint32_t, uint8_t);
bool vnc_probe(const uint8_t *, uint32_t, uint8_t);
enum proto_parse_status ssh_parse(struct remote_session *, uint8_t, const uint8_t *, uint32_t);
enum proto_parse_status telnet_parse(struct remote_session *, uint8_t, const uint8_t *, uint32_t);
enum proto_parse_status rdp_parse(struct remote_session *, uint8_t, const uint8_t *, uint32_t);
enum proto_parse_status vnc_parse(struct remote_session *, uint8_t, const uint8_t *, uint32_t);

#endif
