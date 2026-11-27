#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE
#endif

#include "decode.h"

#include <string.h>

#include <rte_hash_crc.h>

#define ETH_IPV4 0x0800U
#define ETH_IPV6 0x86ddU
#define ETH_VLAN 0x8100U
#define ETH_QINQ 0x88a8U
#define ETH_MPLS 0x8847U
#define ETH_MPLS_MC 0x8848U
#define ETH_PPPOE_DISC 0x8863U
#define ETH_PPPOE 0x8864U
#define ETH_TEB 0x6558U
#define ETH_ERSPAN2 0x88beU
#define ETH_ERSPAN3 0x22ebU
#define UDP_VXLAN 4789U
#define UDP_GENEVE 6081U
#define UDP_GTPU 2152U
#define GTPU_MAX_EXT 16U

/* 解析视图，end 可由封装长度缩小。 / Parse view; encapsulation lengths may shrink end. */
struct decode_view {
    const struct rte_mbuf *mbuf;
    uint32_t pos;
    uint32_t end;
    uint32_t l3;
    uint32_t l4;
    const struct dp_decode_resume *resume;
    struct dp_decode_detail *detail;
    uint8_t scratch[40];
};

/* 隧道头解析结果。 / Tunnel header parse outcome. */
enum tunnel_result {
    TUNNEL_OPAQUE = 0,
    TUNNEL_INNER,
    TUNNEL_ERROR,
};

static uint16_t be16(const uint8_t *p) { return (uint16_t)((uint16_t)p[0] << 8 | p[1]); }

static uint32_t be32(const uint8_t *p)
{
    return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3];
}

static bool resuming(const struct decode_view *v)
{
    return v->resume != NULL && v->pos == v->resume->l3_offset;
}

static uint32_t tunnel_context(const struct dp_decode_detail *d)
{
    return rte_hash_crc_1byte(d->tunnel_count, d->context);
}

static void record_fragment(struct decode_view *v, uint8_t version, uint32_t ident, uint32_t offset,
                            bool more, uint32_t data_offset)
{
    struct dp_decode_detail *d = v->detail;
    if (d->fragmented) {
        return;
    }
    d->fragmented = true;
    d->frag.ident = ident;
    d->frag.context = tunnel_context(d);
    d->frag.offset = offset;
    d->frag.data_offset = data_offset;
    d->frag.data_length = v->end - data_offset;
    d->frag.l3_offset = (uint16_t)v->l3;
    d->frag.more = more ? 1U : 0U;
    d->frag.version = version;
}

static const uint8_t *peek(struct decode_view *v, uint32_t n)
{
    if (n > sizeof(v->scratch) || n > v->end - v->pos) {
        return NULL;
    }
    return rte_pktmbuf_read(v->mbuf, v->pos, n, v->scratch);
}

static bool frame_valid(const struct rte_mbuf *m)
{
    uint32_t length = 0U;
    const struct rte_mbuf *seg = m;

    if (m == NULL || m->nb_segs == 0U || m->nb_segs > DP_DECODE_MAX_SEGS) {
        return false;
    }
    for (uint16_t i = 0; i < m->nb_segs; ++i) {
        if (seg == NULL || seg->buf_addr == NULL || seg->data_off > seg->buf_len ||
            seg->data_len > seg->buf_len - seg->data_off) {
            return false;
        }
        length += seg->data_len;
        seg = seg->next;
    }
    return seg == NULL && length == m->pkt_len;
}

static enum dp_decode_drop parse_llc(struct decode_view *v, uint16_t *type)
{
    if (*type > v->end - v->pos) {
        return DP_DECODE_DROP_TRUNCATED;
    }
    v->end = v->pos + *type;
    *type = 0U;
    const uint8_t *p = peek(v, 3U);
    if (p == NULL) {
        return DP_DECODE_DROP_L2;
    }
    if (p[0] != 0xaaU || p[1] != 0xaaU || p[2] != 3U) {
        uint32_t n = (p[2] & 3U) == 3U ? 3U : 4U;
        if (n > v->end - v->pos) {
            return DP_DECODE_DROP_L2;
        }
        v->pos += n;
        return DP_DECODE_OK;
    }
    p = peek(v, 8U);
    if (p == NULL) {
        return DP_DECODE_DROP_L2;
    }
    if (p[3] == 0U && p[4] == 0U && p[5] == 0U) {
        *type = be16(p + 6U);
    }
    v->pos += 8U;
    return DP_DECODE_OK;
}

static enum dp_decode_drop parse_mpls(struct decode_view *v, uint16_t *type,
                                      struct dp_decode_l2 *l2)
{
    for (uint8_t i = 0; i < DP_DECODE_MAX_MPLS; ++i) {
        const uint8_t *p = peek(v, 4U);
        if (p == NULL) {
            return DP_DECODE_DROP_TRUNCATED;
        }
        bool bottom = (p[2] & 1U) != 0U;
        v->pos += 4U;
        if (l2 != NULL) {
            l2->mpls_count++;
        }
        if (bottom) {
            p = peek(v, 1U);
            if (p == NULL) {
                return DP_DECODE_DROP_TRUNCATED;
            }
            unsigned version = p[0] >> 4;
            *type = version == 4U ? ETH_IPV4 : version == 6U ? ETH_IPV6 : 0U;
            return DP_DECODE_OK;
        }
    }
    return DP_DECODE_DROP_LIMIT;
}

static enum dp_decode_drop parse_pppoe(struct decode_view *v, uint16_t *type)
{
    const uint8_t *p = peek(v, 6U);
    if (p == NULL) {
        return DP_DECODE_DROP_TRUNCATED;
    }
    bool session = *type == ETH_PPPOE;
    uint16_t id = be16(p + 2U);
    if (p[0] != 0x11U || (session && (p[1] != 0U || id == 0U || id == UINT16_MAX))) {
        return DP_DECODE_DROP_L2;
    }
    uint16_t plen = be16(p + 4U);
    v->pos += 6U;
    if (plen > v->end - v->pos) {
        return DP_DECODE_DROP_TRUNCATED;
    }
    v->end = v->pos + plen;
    *type = 0U;
    if (!session) {
        return DP_DECODE_OK;
    }
    p = peek(v, 1U);
    if (p == NULL) {
        return DP_DECODE_DROP_L2;
    }
    uint32_t proto_len = (p[0] & 1U) != 0U ? 1U : 2U;
    uint16_t proto = p[0];
    if (proto_len == 2U) {
        p = peek(v, proto_len);
        if (p == NULL || (p[1] & 1U) == 0U) {
            return DP_DECODE_DROP_L2;
        }
        proto = be16(p);
    }
    *type = proto == 0x21U ? ETH_IPV4 : proto == 0x57U ? ETH_IPV6 : 0U;
    v->pos += proto_len;
    return DP_DECODE_OK;
}

static enum dp_decode_drop parse_l2(struct decode_view *v, uint16_t *type, struct dp_decode_l2 *l2,
                                    uint8_t macs[12])
{
    const uint8_t *p = peek(v, 14U);
    if (p == NULL) {
        return DP_DECODE_DROP_TRUNCATED;
    }
    memcpy(macs, p, 12U);
    *type = be16(p + 12U);
    v->pos += 14U;
    for (uint8_t i = 0; *type == ETH_VLAN || *type == ETH_QINQ || *type == 0x9100U; ++i) {
        if (i == DP_DECODE_MAX_VLANS) {
            return DP_DECODE_DROP_LIMIT;
        }
        p = peek(v, 4U);
        if (p == NULL) {
            return DP_DECODE_DROP_TRUNCATED;
        }
        if (l2 != NULL) {
            l2->vlan_id[i] = be16(p) & 0x0fffU;
            l2->vlan_count++;
        }
        *type = be16(p + 2U);
        v->pos += 4U;
    }
    if (*type <= 1500U) {
        enum dp_decode_drop result = parse_llc(v, type);
        if (result != DP_DECODE_OK) {
            return result;
        }
    } else if (*type < 1536U) {
        return DP_DECODE_DROP_L2;
    }
    if (*type == ETH_MPLS || *type == ETH_MPLS_MC) {
        return parse_mpls(v, type, l2);
    }
    if (*type == ETH_PPPOE || *type == ETH_PPPOE_DISC) {
        return parse_pppoe(v, type);
    }
    return DP_DECODE_OK;
}

static enum dp_decode_drop parse_ipv4(struct decode_view *v, struct pkt_meta *meta)
{
    const uint8_t *p = peek(v, 20U);
    if (p == NULL) {
        return DP_DECODE_DROP_TRUNCATED;
    }
    uint32_t ihl = (p[0] & 15U) * 4U;
    uint32_t total = be16(p + 2U);
    uint16_t frag = be16(p + 6U);
    if (p[0] >> 4 != 4U || ihl < 20U || total < ihl || (frag & 0x8000U) != 0U) {
        return DP_DECODE_DROP_IPV4;
    }
    if (resuming(v)) {
        if (ihl > v->resume->end - v->pos) {
            return DP_DECODE_DROP_IPV4;
        }
        total = v->resume->end - v->pos;
        frag = 0U;
    } else if (total > v->end - v->pos) {
        return DP_DECODE_DROP_TRUNCATED;
    }
    if ((frag & 0x3fffU) != 0U) {
        uint32_t length = total - ihl;
        if (length == 0U || ((frag & 0x2000U) != 0U && length % 8U != 0U) ||
            (frag & 0x1fffU) * 8U + length > UINT16_MAX - 20U) {
            return DP_DECODE_DROP_IPV4;
        }
        meta->flags |= PKT_META_F_FRAGMENT;
    }
    meta->key.ip_version = 4U;
    meta->key.l4_proto = p[9];
    memcpy(&meta->key.address.ipv4.src, p + 12U, 4U);
    memcpy(&meta->key.address.ipv4.dst, p + 16U, 4U);
    uint16_t ident = be16(p + 4U);
    v->end = v->pos + total;
    v->pos += ihl;
    if ((frag & 0x3fffU) != 0U) {
        record_fragment(v, 4U, ident, (frag & 0x1fffU) * 8U, (frag & 0x2000U) != 0U, v->pos);
    }
    return DP_DECODE_OK;
}

static bool ipv6_extension(uint8_t proto)
{
    return proto == 0U || proto == 43U || proto == 44U || proto == 51U || proto == 60U;
}

static bool ipv6_options(struct decode_view *v, uint32_t size)
{
    uint32_t end = v->pos + size;
    v->pos += 2U;
    for (uint32_t i = 0; i < 2046U && v->pos < end; ++i) {
        const uint8_t *p = peek(v, 1U);
        if (p == NULL) {
            return false;
        }
        if (p[0] == 0U) {
            v->pos++;
        } else {
            if (end - v->pos < 2U) {
                return false;
            }
            p = peek(v, 2U);
            if (p == NULL || p[0] == 0xc2U || p[1] > end - v->pos - 2U) {
                return false;
            }
            v->pos += 2U + p[1];
        }
    }
    return v->pos == end;
}

static enum dp_decode_drop parse_ipv6_extensions(struct decode_view *v, struct pkt_meta *meta,
                                                 uint8_t proto, bool resumed)
{
    bool seen_fragment = false;
    for (uint8_t i = 0; ipv6_extension(proto); ++i) {
        if (i == DP_DECODE_MAX_IPV6_EXT) {
            return DP_DECODE_DROP_LIMIT;
        }
        const uint8_t *p = peek(v, 2U);
        if (p == NULL) {
            return DP_DECODE_DROP_IPV6;
        }
        uint8_t next = p[0];
        uint32_t size = proto == 51U ? (p[1] + 2U) * 4U : (p[1] + 1U) * 8U;
        if (proto == 44U) {
            p = peek(v, 8U);
            if (p == NULL || seen_fragment) {
                return DP_DECODE_DROP_IPV6;
            }
            seen_fragment = true;
            uint16_t fragment = be16(p + 2U);
            size = 8U;
            if ((fragment & 0xfff9U) != 0U && !resumed) {
                if (size > v->end - v->pos) {
                    return DP_DECODE_DROP_IPV6;
                }
                uint32_t length = v->end - v->pos - size;
                uint32_t unfragmentable = v->pos - v->l3 - 40U;
                if (length == 0U || ((fragment & 1U) != 0U && length % 8U != 0U) ||
                    (fragment & 0xfff8U) + length + unfragmentable > UINT16_MAX) {
                    return DP_DECODE_DROP_IPV6;
                }
                meta->flags |= PKT_META_F_FRAGMENT;
                v->pos += size;
                record_fragment(v, 6U, be32(p + 4U), fragment & 0xfff8U, (fragment & 1U) != 0U,
                                v->pos);
                proto = next;
                break;
            }
        }
        if (size > v->end - v->pos || (proto == 51U && size < 12U) || (proto == 0U && i != 0U)) {
            return DP_DECODE_DROP_IPV6;
        }
        if (proto == 0U || proto == 60U) {
            if (!ipv6_options(v, size)) {
                return DP_DECODE_DROP_IPV6;
            }
        } else {
            v->pos += size;
        }
        proto = next;
    }
    meta->key.l4_proto = proto;
    return DP_DECODE_OK;
}

static enum dp_decode_drop parse_ipv6(struct decode_view *v, struct pkt_meta *meta)
{
    const uint8_t *p = peek(v, 40U);
    if (p == NULL) {
        return DP_DECODE_DROP_TRUNCATED;
    }
    uint32_t length = be16(p + 4U);
    if (p[0] >> 4 != 6U || (length == 0U && p[6] != 59U)) {
        return DP_DECODE_DROP_IPV6;
    }
    bool resumed = resuming(v);
    if (resumed) {
        if (v->resume->end - v->pos < 40U) {
            return DP_DECODE_DROP_IPV6;
        }
        length = v->resume->end - v->pos - 40U;
    } else if (length > v->end - v->pos - 40U) {
        return DP_DECODE_DROP_TRUNCATED;
    }
    meta->key.ip_version = 6U;
    memcpy(meta->key.address.ipv6.src, p + 8U, 16U);
    memcpy(meta->key.address.ipv6.dst, p + 24U, 16U);
    v->pos += 40U;
    v->end = v->pos + length;
    return parse_ipv6_extensions(v, meta, p[6], resumed);
}

static enum dp_decode_drop parse_l4(struct decode_view *v, struct pkt_meta *meta)
{
    uint32_t size;
    bool ports = true;
    uint8_t proto = meta->key.l4_proto;
    switch (proto) {
    case 6:
        size = 20U;
        break;
    case 17:
        size = 8U;
        break;
    case 132:
        size = 12U;
        break;
    case 1:
    case 58:
        if ((proto == 1U) != (meta->key.ip_version == 4U)) {
            return DP_DECODE_OK;
        }
        ports = false;
        size = 4U;
        break;
    case 50:
        return v->end - v->pos < 8U ? DP_DECODE_DROP_L4 : DP_DECODE_OK;
    case 59:
        if (meta->key.ip_version == 6U) {
            v->end = v->pos;
        }
        return DP_DECODE_OK;
    default:
        return DP_DECODE_OK;
    }
    const uint8_t *p = peek(v, size);
    if (p == NULL) {
        return DP_DECODE_DROP_L4;
    }
    if (proto == 6U) {
        size = (p[12] >> 4) * 4U;
        if (size < 20U || size > v->end - v->pos) {
            return DP_DECODE_DROP_L4;
        }
    } else if (proto == 17U) {
        uint16_t length = be16(p + 4U);
        if (length < size || length > v->end - v->pos) {
            return DP_DECODE_DROP_L4;
        }
        v->end = v->pos + length;
    } else if (!ports) {
        bool echo = proto == 1U ? (p[0] == 0U || p[0] == 8U) : (p[0] == 128U || p[0] == 129U);
        if (echo && v->end - v->pos < 8U) {
            return DP_DECODE_DROP_L4;
        }
    }
    if (ports) {
        memcpy(&meta->key.src_port, p, 2U);
        memcpy(&meta->key.dst_port, p + 2U, 2U);
    }
    if (v->pos > UINT16_MAX) {
        return DP_DECODE_DROP_LIMIT;
    }
    v->l4 = v->pos;
    v->pos += size;
    return DP_DECODE_OK;
}

static uint32_t symmetric_hash(const struct pkt_flow_key *key, const uint8_t macs[12])
{
    _Alignas(uint64_t) uint8_t sorted[36] = {0};
    if (key->ip_version == 0U) {
        bool reverse = memcmp(macs, macs + 6U, 6U) > 0;
        memcpy(sorted, macs + (reverse ? 6U : 0U), 6U);
        memcpy(sorted + 6U, macs + (reverse ? 0U : 6U), 6U);
        return rte_hash_crc(sorted, 12U, 0U);
    }
    unsigned addr_len = key->ip_version == 4U ? 4U : 16U;
    const uint8_t *src =
        key->ip_version == 4U ? (const uint8_t *)&key->address.ipv4.src : key->address.ipv6.src;
    const uint8_t *dst =
        key->ip_version == 4U ? (const uint8_t *)&key->address.ipv4.dst : key->address.ipv6.dst;
    int order = memcmp(src, dst, addr_len);
    bool reverse = order > 0 || (order == 0 && key->src_port > key->dst_port);
    memcpy(sorted, reverse ? dst : src, addr_len);
    memcpy(sorted + addr_len, reverse ? src : dst, addr_len);
    uint16_t lo = reverse ? key->dst_port : key->src_port;
    uint16_t hi = reverse ? key->src_port : key->dst_port;
    memcpy(sorted + 2U * addr_len, &lo, 2U);
    memcpy(sorted + 2U * addr_len + 2U, &hi, 2U);
    return rte_hash_crc(sorted, 2U * addr_len + 4U,
                        ((uint32_t)key->ip_version << 8) | key->l4_proto);
}

static void checksum_flags(const struct rte_mbuf *mbuf, struct pkt_meta *meta, uint8_t version,
                           uint8_t proto)
{
    bool ip_bad = version == 4U &&
                  (mbuf->ol_flags & RTE_MBUF_F_RX_IP_CKSUM_MASK) == RTE_MBUF_F_RX_IP_CKSUM_BAD;
    bool l4_bad = meta->offsets.outer_l4 != 0U && (proto == 6U || proto == 17U) &&
                  (mbuf->ol_flags & RTE_MBUF_F_RX_L4_CKSUM_MASK) == RTE_MBUF_F_RX_L4_CKSUM_BAD;
    if (ip_bad || l4_bad) {
        meta->flags |= PKT_META_F_CKSUM_ERROR;
    }
}

static uint16_t ip_type(struct decode_view *v)
{
    const uint8_t *p = peek(v, 1U);
    if (p == NULL) {
        return 0U;
    }
    return p[0] >> 4 == 4U ? ETH_IPV4 : p[0] >> 4 == 6U ? ETH_IPV6 : 0U;
}

static enum tunnel_result erspan(struct decode_view *v, uint16_t proto, bool seq,
                                 struct dp_decode_tunnel *t, uint16_t *type)
{
    t->type = DP_TUNNEL_ERSPAN;
    *type = ETH_TEB;
    if (proto == ETH_ERSPAN2 && !seq) {
        return TUNNEL_INNER;
    }
    uint32_t size = proto == ETH_ERSPAN2 ? 8U : 12U;
    const uint8_t *p = peek(v, size);
    if (p == NULL || p[0] >> 4 != (proto == ETH_ERSPAN2 ? 1U : 2U)) {
        return TUNNEL_ERROR;
    }
    t->id = be16(p + 2U) & 0x03ffU;
    t->has_id = 1U;
    if (proto == ETH_ERSPAN3) {
        unsigned frame = (p[10] >> 2) & 0x1fU;
        if ((p[11] & 1U) != 0U) {
            size += 8U;
        }
        if (frame != 0U && frame != 2U) {
            return TUNNEL_OPAQUE;
        }
        if (size > v->end - v->pos) {
            return TUNNEL_ERROR;
        }
        v->pos += size;
        if (frame == 2U) {
            *type = ip_type(v);
            return *type == 0U ? TUNNEL_ERROR : TUNNEL_INNER;
        }
        return TUNNEL_INNER;
    }
    v->pos += size;
    return TUNNEL_INNER;
}

static enum tunnel_result parse_gre(struct decode_view *v, struct dp_decode_tunnel *t,
                                    uint16_t *type)
{
    const uint8_t *p = peek(v, 4U);
    if (p == NULL) {
        return TUNNEL_ERROR;
    }
    uint16_t flags = be16(p);
    uint16_t proto = be16(p + 2U);
    if ((flags & 7U) == 1U) {
        return TUNNEL_OPAQUE;
    }
    if ((flags & 0x4fffU) != 0U) {
        return TUNNEL_ERROR;
    }
    bool csum = (flags & 0x8000U) != 0U;
    bool key = (flags & 0x2000U) != 0U;
    bool seq = (flags & 0x1000U) != 0U;
    uint32_t size = 4U + (csum ? 4U : 0U) + (key ? 4U : 0U) + (seq ? 4U : 0U);
    p = peek(v, size);
    if (p == NULL) {
        return TUNNEL_ERROR;
    }
    t->type = DP_TUNNEL_GRE;
    if (key) {
        t->id = be32(p + (csum ? 8U : 4U));
        t->has_id = 1U;
    }
    v->pos += size;
    switch (proto) {
    case ETH_IPV4:
    case ETH_IPV6:
    case ETH_TEB:
        *type = proto;
        return TUNNEL_INNER;
    case ETH_MPLS:
    case ETH_MPLS_MC:
        return parse_mpls(v, type, NULL) == DP_DECODE_OK && *type != 0U ? TUNNEL_INNER
                                                                        : TUNNEL_ERROR;
    case ETH_ERSPAN2:
    case ETH_ERSPAN3:
        return erspan(v, proto, seq, t, type);
    default:
        return TUNNEL_OPAQUE;
    }
}

static enum tunnel_result parse_gtpu(struct decode_view *v, struct dp_decode_tunnel *t,
                                     uint16_t *type)
{
    const uint8_t *p = peek(v, 8U);
    if (p == NULL || p[0] >> 5 != 1U || (p[0] & 0x10U) == 0U || p[1] != 0xffU) {
        return TUNNEL_OPAQUE;
    }
    uint32_t length = be16(p + 2U);
    bool optional = (p[0] & 7U) != 0U;
    t->type = DP_TUNNEL_GTPU;
    t->id = be32(p + 4U);
    t->has_id = 1U;
    if (length > v->end - v->pos - 8U || (optional && length < 4U)) {
        return TUNNEL_ERROR;
    }
    v->pos += 8U;
    v->end = v->pos + length;
    if (optional) {
        p = peek(v, 4U);
        uint8_t next = p[3];
        v->pos += 4U;
        for (uint8_t i = 0; next != 0U; ++i) {
            if (i == GTPU_MAX_EXT) {
                return TUNNEL_ERROR;
            }
            p = peek(v, 1U);
            uint32_t size = p == NULL ? 0U : p[0] * 4U;
            if (size == 0U || size > v->end - v->pos) {
                return TUNNEL_ERROR;
            }
            v->pos += size - 1U;
            next = peek(v, 1U)[0];
            v->pos++;
        }
    }
    *type = ip_type(v);
    return *type == 0U ? TUNNEL_ERROR : TUNNEL_INNER;
}

static enum tunnel_result parse_udp_tunnel(struct decode_view *v, struct dp_decode_tunnel *t,
                                           uint16_t port, uint16_t *type)
{
    if (port == UDP_GTPU) {
        return parse_gtpu(v, t, type);
    }
    const uint8_t *p = peek(v, 8U);
    if (p == NULL) {
        return TUNNEL_OPAQUE;
    }
    t->id = be32(p + 4U) >> 8;
    t->has_id = 1U;
    if (port == UDP_VXLAN) {
        if ((p[0] & 0x08U) == 0U) {
            return TUNNEL_OPAQUE;
        }
        t->type = DP_TUNNEL_VXLAN;
        v->pos += 8U;
        *type = ETH_TEB;
        return TUNNEL_INNER;
    }
    uint16_t proto = be16(p + 2U);
    uint32_t size = 8U + (p[0] & 0x3fU) * 4U;
    if (p[0] >> 6 != 0U || (proto != ETH_TEB && proto != ETH_IPV4 && proto != ETH_IPV6)) {
        return TUNNEL_OPAQUE;
    }
    t->type = DP_TUNNEL_GENEVE;
    if (size > v->end - v->pos) {
        return TUNNEL_ERROR;
    }
    v->pos += size;
    *type = proto;
    return TUNNEL_INNER;
}

/* 识别当前层携带的隧道；不透明时恢复视图。 / Detect a tunnel; restore the view when opaque. */
static enum tunnel_result parse_tunnel(struct decode_view *v, struct pkt_meta *meta,
                                       struct dp_decode_tunnel *t, uint16_t *type)
{
    uint32_t pos = v->pos;
    uint32_t end = v->end;
    enum tunnel_result result = TUNNEL_OPAQUE;
    uint8_t proto = meta->key.l4_proto;
    memset(t, 0, sizeof(*t));
    t->offset = (uint16_t)pos;
    if (proto == 4U || proto == 41U) {
        t->type = proto == 4U ? DP_TUNNEL_IPIP : DP_TUNNEL_IP6IP;
        *type = proto == 4U ? ETH_IPV4 : ETH_IPV6;
        result = TUNNEL_INNER;
    } else if (proto == 47U) {
        result = parse_gre(v, t, type);
    } else if (proto == 17U && v->l4 != 0U) {
        uint16_t port = rte_be_to_cpu_16(meta->key.dst_port);
        if (port == UDP_VXLAN || port == UDP_GENEVE || port == UDP_GTPU) {
            result = parse_udp_tunnel(v, t, port, type);
        }
    }
    if (result == TUNNEL_OPAQUE) {
        v->pos = pos;
        v->end = end;
    }
    return result;
}

static enum dp_decode_drop parse_frame(const struct rte_mbuf *mbuf, struct pkt_meta *meta,
                                       struct decode_view *v)
{
    uint32_t limit = v->resume != NULL ? DP_DECODE_MAX_FRAME * 2U : DP_DECODE_MAX_FRAME;
    if (mbuf != NULL && (mbuf->pkt_len > limit || mbuf->nb_segs > DP_DECODE_MAX_SEGS)) {
        return DP_DECODE_DROP_LIMIT;
    }
    if (!frame_valid(mbuf)) {
        return DP_DECODE_DROP_TRUNCATED;
    }
    struct dp_decode_detail *d = v->detail;
    v->mbuf = mbuf;
    v->end = mbuf->pkt_len;
    uint8_t macs[12];
    uint8_t outer_version = 0U;
    uint8_t outer_proto = 0U;
    uint16_t type;
    enum dp_decode_drop result = parse_l2(v, &type, &d->l2, macs);
    for (uint8_t layer = 0; result == DP_DECODE_OK && (type == ETH_IPV4 || type == ETH_IPV6);
         ++layer) {
        if (v->pos > UINT16_MAX) {
            return DP_DECODE_DROP_LIMIT;
        }
        v->l3 = v->pos;
        v->l4 = 0U;
        if (layer == 0U) {
            meta->offsets.outer_l3 = (uint16_t)v->pos;
        } else {
            meta->offsets.inner_l3 = (uint16_t)v->pos;
        }
        memset(&meta->key, 0, sizeof(meta->key));
        result = type == ETH_IPV4 ? parse_ipv4(v, meta) : parse_ipv6(v, meta);
        if (layer == 0U) {
            outer_version = meta->key.ip_version;
            outer_proto = meta->key.l4_proto;
        }
        if (result != DP_DECODE_OK || (meta->flags & PKT_META_F_FRAGMENT) != 0U) {
            break;
        }
        result = parse_l4(v, meta);
        if (result != DP_DECODE_OK) {
            break;
        }
        if (layer == 0U) {
            meta->offsets.outer_l4 = (uint16_t)v->l4;
        } else {
            meta->offsets.inner_l4 = (uint16_t)v->l4;
        }
        struct dp_decode_tunnel tunnel;
        enum tunnel_result found = parse_tunnel(v, meta, &tunnel, &type);
        if (found == TUNNEL_OPAQUE) {
            break;
        }
        if (found == TUNNEL_ERROR) {
            result = DP_DECODE_DROP_TUNNEL;
            break;
        }
        if (d->tunnel_count == DP_DECODE_MAX_TUNNELS) {
            result = DP_DECODE_DROP_LIMIT;
            break;
        }
        d->context = rte_hash_crc(
            &meta->key.address, sizeof(meta->key.address),
            rte_hash_crc_4byte(tunnel.id, rte_hash_crc_1byte(tunnel.type, d->context)));
        d->tunnels[d->tunnel_count++] = tunnel;
        meta->offsets.inner_l3 = 0U;
        meta->offsets.inner_l4 = 0U;
        if (type == ETH_TEB) {
            if (v->pos > UINT16_MAX) {
                return DP_DECODE_DROP_LIMIT;
            }
            meta->offsets.inner_l2 = (uint16_t)v->pos;
            memset(&meta->key, 0, sizeof(meta->key));
            result = parse_l2(v, &type, NULL, macs);
        }
    }
    if (result != DP_DECODE_OK) {
        return result;
    }
    meta->payload_offset = v->pos;
    meta->payload_length = v->end - v->pos;
    meta->symmetric_hash = symmetric_hash(&meta->key, macs);
    if (d->tunnel_count != 0U) {
        meta->flags |= PKT_META_F_TUNNEL;
        meta->tunnel_type = d->tunnels[0].type;
        meta->tunnel_depth = d->tunnel_count;
    }
    checksum_flags(mbuf, meta, outer_version, outer_proto);
    return DP_DECODE_OK;
}

enum dp_decode_drop dp_decode_packet_detail(const struct rte_mbuf *mbuf, struct pkt_meta *meta,
                                            struct dp_decode_detail *detail,
                                            const struct dp_decode_resume *resume)
{
    struct dp_decode_detail local;
    if (meta == NULL) {
        return DP_DECODE_DROP_L2;
    }
    memset(&meta->offsets, 0, sizeof(meta->offsets));
    memset(&meta->key, 0, sizeof(meta->key));
    meta->payload_offset = 0U;
    meta->payload_length = 0U;
    meta->symmetric_hash = 0U;
    meta->tunnel_type = DP_TUNNEL_NONE;
    meta->tunnel_depth = 0U;
    meta->flags &= ~(PKT_META_F_FRAGMENT | PKT_META_F_TRUNCATED | PKT_META_F_DUPLICATE |
                     PKT_META_F_CKSUM_ERROR | PKT_META_F_TUNNEL);
    struct decode_view v = {.resume = resume, .detail = detail != NULL ? detail : &local};
    memset(v.detail, 0, sizeof(*v.detail));
    enum dp_decode_drop result = parse_frame(mbuf, meta, &v);
    if (result == DP_DECODE_DROP_TRUNCATED) {
        meta->flags |= PKT_META_F_TRUNCATED;
    }
    meta->drop_reason = (uint16_t)result;
    return result;
}

enum dp_decode_drop dp_decode_packet(const struct rte_mbuf *mbuf, struct pkt_meta *meta,
                                     struct dp_decode_l2 *l2)
{
    struct dp_decode_detail detail;
    enum dp_decode_drop result = dp_decode_packet_detail(mbuf, meta, &detail, NULL);
    if (l2 != NULL) {
        *l2 = detail.l2;
    }
    return result;
}
