#ifndef PROBE_TEST_STATS_SUPPORT_H
#define PROBE_TEST_STATS_SUPPORT_H

#include <string.h>

#include "pkt_meta.h"
#include "traffic_stats_internal.h"

struct test_stats_frame {
    struct rte_mbuf mbuf;
    struct pkt_meta meta;
    uint8_t data[1600];
} __rte_cache_aligned;

_Static_assert(offsetof(struct test_stats_frame, meta) == sizeof(struct rte_mbuf),
               "test frame must reproduce mbuf private data offset");

static inline void test_stats_frame_init(struct test_stats_frame *f, uint16_t length)
{
    memset(f, 0, sizeof(*f));
    f->mbuf.buf_addr = f->data;
    f->mbuf.buf_len = sizeof(f->data);
    f->mbuf.priv_size = sizeof(f->meta);
    f->mbuf.nb_segs = 1U;
    f->mbuf.data_len = length;
    f->mbuf.pkt_len = length;
    f->meta.key.ip_version = 4U;
    f->meta.key.l4_proto = 6U;
    f->meta.offsets.outer_l4 = 34U;
    f->data[12] = 8U;
    f->data[47] = 2U;
}

#endif
