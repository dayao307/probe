#include "mempool_limits.h"

#include <stddef.h>

void dp_mempool_limits_default(struct dp_mempool_limits *limits)
{
    if (limits == NULL) {
        return;
    }
    limits->mbufs = 2400000U;
    limits->flows = 20000000U;
    limits->event_ring_size = 4096U;
    limits->max_event_bytes = DP_MEMPOOL_MAX_EVENT_BYTES;
    limits->max_flow_reassembly_bytes = DP_MEMPOOL_MAX_FLOW_BYTES;
    limits->max_reassembly_bytes = UINT64_C(16) * 1024U * 1024U * 1024U;
    limits->max_detect_bytes = UINT64_C(3) * 1024U * 1024U * 1024U;
}

bool dp_mempool_limits_valid(const struct dp_mempool_limits *limits)
{
    return limits != NULL && limits->mbufs > 0U && limits->mbufs <= DP_MEMPOOL_MAX_MBUFS &&
           limits->flows > 0U && limits->flows <= DP_MEMPOOL_MAX_FLOWS &&
           limits->event_ring_size >= 2U && limits->event_ring_size <= DP_MEMPOOL_MAX_RING_SIZE &&
           (limits->event_ring_size & (limits->event_ring_size - 1U)) == 0U &&
           limits->max_event_bytes >= 32U &&
           limits->max_event_bytes <= DP_MEMPOOL_MAX_EVENT_BYTES &&
           limits->max_flow_reassembly_bytes > 0U &&
           limits->max_flow_reassembly_bytes <= DP_MEMPOOL_MAX_FLOW_BYTES &&
           limits->max_reassembly_bytes > 0U &&
           limits->max_reassembly_bytes <= DP_MEMPOOL_MAX_REASSEMBLY_BYTES &&
           limits->max_detect_bytes > 0U && limits->max_detect_bytes <= DP_MEMPOOL_MAX_DETECT_BYTES;
}
