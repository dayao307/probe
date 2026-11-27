#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE
#endif

#include "test_mbuf.h"

#include <stdlib.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 4U || size - 4U > UINT16_MAX) {
        return 0;
    }
    uint16_t length = (uint16_t)(size - 4U);
    uint16_t split = (uint16_t)(((uint16_t)data[0] << 8 | data[1]) % (length + 1U));
    uint64_t flags = (data[2] & 1U ? RTE_MBUF_F_RX_IP_CKSUM_BAD : 0U) |
                     (data[2] & 2U ? RTE_MBUF_F_RX_L4_CKSUM_BAD : 0U);
    struct decode_test_packet linear = {0};
    struct decode_test_packet scatter = {0};
    struct rte_mbuf tail;
    decode_test_mbuf(&linear.mbuf, data + 4U, length);
    decode_test_mbuf(&scatter.mbuf, data + 4U, split);
    decode_test_mbuf(&tail, data + 4U + split, length - split);
    linear.mbuf.ol_flags = flags;
    scatter.mbuf.ol_flags = flags;
    scatter.mbuf.pkt_len = length;
    scatter.mbuf.next = &tail;
    scatter.mbuf.nb_segs = 2U;

    struct dp_decode_dedup_entry entries[DP_DECODE_DEDUP_WAYS];
    struct dp_decode_worker worker;
    struct dp_stage_ctx ctx = {.user_data = &worker};
    struct rte_mbuf *packets[] = {&linear.mbuf, &scatter.mbuf};
    uint8_t next[2];
    if (!dp_decode_worker_init(&worker, entries, DP_DECODE_DEDUP_WAYS, 10U, 1000U, false) ||
        dp_decode_stage.process(&ctx, packets, 2U, next) != 2U) {
        abort();
    }
    uint16_t expected = linear.meta.drop_reason;
    if (next[0] == DP_NEXT_CONTINUE && (linear.meta.flags & PKT_META_F_CKSUM_ERROR) == 0U) {
        expected = DP_DECODE_DROP_DUPLICATE;
    }
    if (scatter.meta.drop_reason != expected ||
        scatter.meta.payload_offset != linear.meta.payload_offset ||
        scatter.meta.payload_length != linear.meta.payload_length ||
        scatter.meta.symmetric_hash != linear.meta.symmetric_hash ||
        (next[0] == DP_NEXT_CONTINUE &&
         (linear.meta.payload_offset > length ||
          linear.meta.payload_length > length - linear.meta.payload_offset))) {
        abort();
    }
    return 0;
}
