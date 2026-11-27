#ifndef PROBE_DECODE_TEST_MBUF_H
#define PROBE_DECODE_TEST_MBUF_H

#include <stddef.h>

#include "decode.h"

/* 无 EAL 的测试对象，复现 mbuf 私有区布局。 / EAL-free fixture with the mbuf private layout. */
struct decode_test_packet {
    struct rte_mbuf mbuf;
    struct pkt_meta meta;
} __rte_cache_aligned;

_Static_assert(offsetof(struct decode_test_packet, meta) == sizeof(struct rte_mbuf),
               "Test metadata must match the DPDK private-area layout");

static inline void decode_test_mbuf(struct rte_mbuf *mbuf, const uint8_t *data, uint16_t length)
{
    *mbuf = (struct rte_mbuf){
        .buf_addr = (void *)data,
        .buf_len = length,
        .data_len = length,
        .pkt_len = length,
        .nb_segs = 1U,
    };
}

#endif
