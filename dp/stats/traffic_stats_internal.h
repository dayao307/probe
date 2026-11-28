#ifndef PROBE_TRAFFIC_STATS_INTERNAL_H
#define PROBE_TRAFFIC_STATS_INTERNAL_H

#include <string.h>

#include "traffic_stats.h"

/* tag=0 表示槽由 Worker 持有；否则 tag-1 为已发布窗序号。
 * A zero tag belongs to the worker; otherwise tag-1 is the published window. */
struct traffic_slot {
    _Atomic uint64_t tag;
    uint64_t index;
    bool open;
} __rte_cache_aligned;

/* 单生产者窗口环；active 为 -1 表示无打开窗口。 / Single-producer window ring; -1 = none open. */
struct traffic_ring {
    int32_t active;
    uint64_t closed_before;
    uint64_t origin_tsc;
    uint64_t cycles;
    _Alignas(RTE_CACHE_LINE_SIZE) _Atomic uint64_t watermark;
    struct traffic_slot slots[TRAFFIC_STATS_SLOTS];
};

/* Worker 本地摘要窗口：源表 + HLL 寄存器 + CMS。 / Worker-local summary window. */
static inline void traffic_cms_rows(uint64_t hash, uint32_t rows[TRAFFIC_CMS_DEPTH])
{
    uint32_t a = (uint32_t)hash, b = (uint32_t)(hash >> 32U) | 1U;

    for (uint32_t i = 0; i < TRAFFIC_CMS_DEPTH; ++i) {
        rows[i] = (a + i * b) & (TRAFFIC_CMS_WIDTH - 1U);
    }
}

static inline void traffic_hll_add(uint8_t registers[TRAFFIC_HLL_REGISTERS], uint64_t hash)
{
    uint64_t rest = hash << TRAFFIC_HLL_PRECISION;
    uint8_t rank =
        rest == 0U ? (uint8_t)(65U - TRAFFIC_HLL_PRECISION) : (uint8_t)(__builtin_clzll(rest) + 1);
    uint8_t *r = &registers[hash >> (64U - TRAFFIC_HLL_PRECISION)];

    if (rank > *r) {
        *r = rank;
    }
}

struct traffic_sketch {
    uint64_t evicted;
    uint64_t hll_packets;
    struct traffic_table table;
    struct traffic_hll_source sources[TRAFFIC_HLL_SOURCES];
    struct traffic_cms cms;
} __rte_cache_aligned;

struct traffic_stats_worker {
    struct traffic_ring minute_ring;
    struct traffic_ring sketch_ring;
    uint64_t origin_unix_s;
    uint32_t sketch_s;
    struct dp_stats health;
    struct dp_stats sketch_health;
    struct traffic_minute minutes[TRAFFIC_STATS_SLOTS];
    struct traffic_sketch sketches[TRAFFIC_STATS_SLOTS];
} __rte_cache_aligned;

bool traffic_stats_init(struct traffic_stats_worker *w, uint64_t origin_tsc, uint64_t hz,
                        uint64_t origin_unix_s, uint32_t sketch_s);

/* 环：返回槽号或 -1；tick 封口早于 now 的窗口。 / Ring: slot number or -1; tick seals windows. */
int traffic_ring_window(struct traffic_ring *ring, uint64_t now, struct dp_stats *health);
void traffic_ring_tick(struct traffic_ring *ring, uint64_t now);

enum traffic_table_state {
    TRAFFIC_TABLE_HIT,
    TRAFFIC_TABLE_NEW,
    TRAFFIC_TABLE_EVICTED,
};

/* 键表：返回槽号；淘汰时槽内原键被替换，score 保留为被淘汰键的值（索引必有空位）。
 * Table: returns the slot; on eviction the old key is replaced and its score kept. */
uint32_t traffic_table_slot(struct traffic_table *t, const struct traffic_topn_key *key,
                            enum traffic_table_state *state);
void traffic_table_raise(struct traffic_table *t, uint32_t slot, uint64_t delta);
bool traffic_table_contains(const struct traffic_table *t, const struct traffic_topn_key *key);
uint64_t traffic_table_min(const struct traffic_table *t);
int traffic_key_cmp(const struct traffic_topn_key *a, const struct traffic_topn_key *b);

void traffic_topn_add(struct traffic_topn *t, const struct traffic_topn_key *key, uint64_t weight,
                      uint64_t packets);
/* 管理线程合并各 Worker 摘要。 / Merge worker summaries on management. */
bool traffic_topn_merge(struct traffic_topn *out, const struct traffic_topn *const in[],
                        size_t count);
void traffic_write_topn(FILE *f, const struct traffic_minute *m, uint32_t limit);

void traffic_sketch_packet(struct traffic_sketch *s, const struct traffic_topn_key *src,
                           const struct traffic_topn_key *dst, const struct traffic_topn_key *port,
                           uint32_t bytes, uint8_t tcp_flags);
void traffic_sketch_failure(struct traffic_sketch *s, const struct traffic_topn_key *src);

static inline uint64_t traffic_add(uint64_t a, uint64_t b)
{
    return b > UINT64_MAX - a ? UINT64_MAX : a + b;
}

static inline uint64_t traffic_fmix64(uint64_t k)
{
    k ^= k >> 33U;
    k *= UINT64_C(0xff51afd7ed558ccd);
    k ^= k >> 33U;
    k *= UINT64_C(0xc4ceb9fe1a85ec53);
    k ^= k >> 33U;
    return k;
}

/* 8 字节小端分块链式 fmix64，probe-ana 按 README 复现。 / Chained fmix64 over LE 8-byte words. */
static inline uint64_t traffic_hash(const uint8_t *data, size_t len)
{
    uint64_t h = TRAFFIC_HASH_SEED ^ ((uint64_t)len * UINT64_C(0x9e3779b97f4a7c15));

    for (size_t off = 0; off < len && off < 256U; off += 8U) {
        uint64_t word = 0U;
        for (size_t i = 0; i < 8U && off + i < len; ++i) {
            word |= (uint64_t)data[off + i] << (8U * i);
        }
        h = traffic_fmix64(h ^ word);
    }
    return h;
}

static inline void traffic_key_ip(struct traffic_topn_key *k, uint8_t version, const void *addr)
{
    uint8_t n = version == 4U ? 4U : 16U;

    k->data[0] = version;
    memcpy(&k->data[1], addr, n);
    k->len = (uint8_t)(n + 1U);
    k->truncated = 0U;
    k->hash = traffic_hash(k->data, k->len);
}

static inline void traffic_key_port(struct traffic_topn_key *k, uint8_t proto, uint16_t port_be)
{
    const uint8_t *p = (const uint8_t *)&port_be;

    k->data[0] = proto;
    k->data[1] = p[0];
    k->data[2] = p[1];
    k->len = 3U;
    k->truncated = 0U;
    k->hash = traffic_hash(k->data, k->len);
}

static inline void traffic_add_volume(struct traffic_volume *to, struct traffic_volume from)
{
    to->packets = traffic_add(to->packets, from.packets);
    to->bytes = traffic_add(to->bytes, from.bytes);
    to->sessions = traffic_add(to->sessions, from.sessions);
}

static inline void traffic_key_add(struct traffic_distribution *dist, uint32_t key,
                                   struct traffic_volume value)
{
    const uint32_t mask = TRAFFIC_STATS_KEYS - 1U;
    uint32_t start = ((key ^ (key >> 16U)) * UINT32_C(2654435761)) >> 22U;

    for (uint32_t i = 0; i < 8U; ++i) {
        struct traffic_key_count *slot = &dist->keys[(start + i) & mask];

        if (!slot->used || slot->key == key) {
            slot->key = key;
            slot->used = true;
            traffic_add_volume(&slot->volume, value);
            return;
        }
    }
    traffic_add_volume(&dist->other, value);
}

#endif
