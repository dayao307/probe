#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE
#endif

#include "dp_symhash.h"

#include <string.h>

#include <rte_hash_crc.h>

#include "pkt_meta.h"

#define SYMHASH_ETH_LEN 14U
#define SYMHASH_VLAN_LEN 4U
#define SYMHASH_IPV4_MIN 20U
#define SYMHASH_IPV6_LEN 40U
#define SYMHASH_MAC_LEN 6U

/* 定长哈希输入：低端 (地址, 端口) 在前，保证两个方向得到相同字节序列。 */
struct symhash_key {
    uint8_t lo_addr[16];
    uint8_t hi_addr[16];
    uint16_t lo_port;
    uint16_t hi_port;
    uint8_t proto;
    uint8_t family;
    uint8_t pad[2];
};

const struct dp_stage dp_symhash_stage = {
    .name = "symhash",
    .process = dp_symhash_stage_process,
    .flags = 0U,
};

static inline uint16_t load_be16(const uint8_t *p) { return (uint16_t)((p[0] << 8) | p[1]); }

static inline bool has_ports(uint8_t proto) { return proto == 6U || proto == 17U || proto == 132U; }

static uint32_t mac_hash(const uint8_t *data, uint32_t length)
{
    uint8_t key[SYMHASH_MAC_LEN * 2U];
    uint8_t first[SYMHASH_MAC_LEN];

    if (length < SYMHASH_MAC_LEN * 2U) {
        return rte_hash_crc(data, length, 0U);
    }
    /* 先拷入定长局部数组再排序，避免对 mbuf 数据指针做越界推断（GCC 加 ASan 时误报）。 */
    memcpy(key, data, sizeof(key));
    if (memcmp(key, key + SYMHASH_MAC_LEN, SYMHASH_MAC_LEN) > 0) {
        memcpy(first, key, SYMHASH_MAC_LEN);
        memmove(key, key + SYMHASH_MAC_LEN, SYMHASH_MAC_LEN);
        memcpy(key + SYMHASH_MAC_LEN, first, SYMHASH_MAC_LEN);
    }
    return rte_hash_crc(key, sizeof(key), 0U);
}

static uint32_t tuple_hash(struct symhash_key *key, const uint8_t *src, const uint8_t *dst,
                           uint32_t addr_len, uint16_t sport, uint16_t dport)
{
    int order = memcmp(src, dst, addr_len);

    if (order < 0 || (order == 0 && sport <= dport)) {
        memcpy(key->lo_addr, src, addr_len);
        memcpy(key->hi_addr, dst, addr_len);
        key->lo_port = sport;
        key->hi_port = dport;
    } else {
        memcpy(key->lo_addr, dst, addr_len);
        memcpy(key->hi_addr, src, addr_len);
        key->lo_port = dport;
        key->hi_port = sport;
    }
    return rte_hash_crc(key, sizeof(*key), 0U);
}

uint32_t dp_symhash_compute(const struct rte_mbuf *mbuf)
{
    struct symhash_key key;
    const uint8_t *data;
    uint32_t length;
    uint32_t offset = SYMHASH_ETH_LEN;
    uint16_t ether_type;
    uint32_t vlans = 0U;

    if (mbuf == NULL) {
        return 0U;
    }
    data = rte_pktmbuf_mtod(mbuf, const uint8_t *);
    length = rte_pktmbuf_data_len(mbuf);
    if (length < SYMHASH_ETH_LEN) {
        return rte_hash_crc(data, length, 0U);
    }
    ether_type = load_be16(data + 12U);
    while ((ether_type == 0x8100U || ether_type == 0x88a8U) && vlans < DP_SYMHASH_MAX_VLAN) {
        if (length < offset + SYMHASH_VLAN_LEN) {
            return mac_hash(data, length);
        }
        ether_type = load_be16(data + offset + 2U);
        offset += SYMHASH_VLAN_LEN;
        vlans++;
    }
    memset(&key, 0, sizeof(key));
    if (ether_type == 0x0800U) {
        const uint8_t *ip = data + offset;
        uint32_t ihl;
        uint16_t frag;
        uint16_t sport = 0U;
        uint16_t dport = 0U;

        if (length < offset + SYMHASH_IPV4_MIN || (ip[0] >> 4) != 4U) {
            return mac_hash(data, length);
        }
        ihl = (uint32_t)(ip[0] & 0x0fU) * 4U;
        if (ihl < SYMHASH_IPV4_MIN || length < offset + ihl) {
            return mac_hash(data, length);
        }
        key.family = 4U;
        key.proto = ip[9];
        frag = load_be16(ip + 6U);
        if ((frag & 0x3fffU) == 0U && has_ports(key.proto) && length >= offset + ihl + 4U) {
            sport = load_be16(ip + ihl);
            dport = load_be16(ip + ihl + 2U);
        }
        return tuple_hash(&key, ip + 12U, ip + 16U, 4U, sport, dport);
    }
    if (ether_type == 0x86ddU) {
        const uint8_t *ip = data + offset;
        uint16_t sport = 0U;
        uint16_t dport = 0U;

        if (length < offset + SYMHASH_IPV6_LEN || (ip[0] >> 4) != 6U) {
            return mac_hash(data, length);
        }
        key.family = 6U;
        key.proto = ip[6];
        if (has_ports(key.proto) && length >= offset + SYMHASH_IPV6_LEN + 4U) {
            sport = load_be16(ip + SYMHASH_IPV6_LEN);
            dport = load_be16(ip + SYMHASH_IPV6_LEN + 2U);
        }
        return tuple_hash(&key, ip + 8U, ip + 24U, 16U, sport, dport);
    }
    return mac_hash(data, length);
}

uint16_t dp_symhash_stage_process(struct dp_stage_ctx *ctx, struct rte_mbuf **packets,
                                  uint16_t count, uint8_t *next)
{
    uint16_t i;

    (void)ctx;
    if (packets == NULL || next == NULL || count > DP_MAX_BURST) {
        return 0U;
    }
    for (i = 0U; i < count; i++) {
        pkt_meta_from_mbuf(packets[i])->symmetric_hash = dp_symhash_compute(packets[i]);
        next[i] = DP_NEXT_CONTINUE;
    }
    return count;
}
