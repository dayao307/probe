#ifndef PROBE_PKT_META_H
#define PROBE_PKT_META_H

#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

#include <rte_mbuf.h>

#include "dp_common.h"

#define PKT_META_PRIV_SIZE 128U
#define PKT_META_RESERVED_SIZE 32U

#define PKT_META_F_FRAGMENT (1U << 0)
#define PKT_META_F_TUNNEL (1U << 1)
#define PKT_META_F_DUPLICATE (1U << 2)
#define PKT_META_F_TRUNCATED (1U << 3)
#define PKT_META_F_CKSUM_ERROR (1U << 4)
#define PKT_META_F_PCAP_CANDIDATE (1U << 5)

enum pkt_direction {
    PKT_DIR_C2S = 0,
    PKT_DIR_S2C = 1,
};

struct dp_flow;

struct pkt_offsets {
    uint16_t outer_l2;
    uint16_t outer_l3;
    uint16_t outer_l4;
    uint16_t inner_l2;
    uint16_t inner_l3;
    uint16_t inner_l4;
};

struct pkt_flow_key {
    union {
        struct {
            uint32_t src;
            uint32_t dst;
        } ipv4;
        struct {
            uint8_t src[16];
            uint8_t dst[16];
        } ipv6;
    } address;
    uint16_t src_port;
    uint16_t dst_port;
    uint8_t ip_version;
    uint8_t l4_proto;
    uint8_t reserved[2];
};

struct pkt_meta {
    struct pkt_offsets offsets;
    uint32_t payload_offset;
    uint32_t payload_length;
    uint32_t symmetric_hash;
    struct dp_flow *flow;
    struct pkt_flow_key key;
    uint64_t timestamp_tsc;
    uint32_t flags;
    uint16_t port_id;
    uint16_t queue_id;
    uint16_t drop_reason;
    uint16_t app_proto_id;
    uint8_t direction;
    uint8_t tunnel_type;
    uint8_t tunnel_depth;
    uint8_t next_stage;
    uint8_t reserved[PKT_META_RESERVED_SIZE];
} __rte_cache_aligned;

_Static_assert(sizeof(struct pkt_meta) == PKT_META_PRIV_SIZE,
               "pkt_meta must match the mbuf private-area ABI");
_Static_assert(_Alignof(struct pkt_meta) == RTE_CACHE_LINE_SIZE,
               "pkt_meta alignment must match the DPDK cache-line size");

void pkt_meta_init(struct pkt_meta *meta);

static inline struct pkt_meta *pkt_meta_from_mbuf(struct rte_mbuf *mbuf)
{
    return (struct pkt_meta *)rte_mbuf_to_priv(mbuf);
}

static inline const struct pkt_meta *pkt_meta_from_mbuf_const(const struct rte_mbuf *mbuf)
{
    return (const struct pkt_meta *)rte_mbuf_to_priv((struct rte_mbuf *)mbuf);
}

static inline uint64_t pkt_tsc_to_ns(uint64_t tsc, uint64_t tsc_hz)
{
    if (tsc_hz == 0U) {
        return 0U;
    }
    return (tsc / tsc_hz) * UINT64_C(1000000000) + ((tsc % tsc_hz) * UINT64_C(1000000000)) / tsc_hz;
}

#define PKT_TSC_TO_NS(tsc, tsc_hz) pkt_tsc_to_ns((tsc), (tsc_hz))

#endif
