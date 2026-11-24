#ifndef PROBE_MEMPOOL_LIMITS_H
#define PROBE_MEMPOOL_LIMITS_H

#include <stdbool.h>
#include <stdint.h>

#define DP_MEMPOOL_MAX_EVENT_BYTES (64U * 1024U)
#define DP_MEMPOOL_MAX_FLOW_BYTES (1024U * 1024U)
#define DP_MEMPOOL_MAX_RING_SIZE 4096U
#define DP_MEMPOOL_MAX_MBUFS 4000000U
#define DP_MEMPOOL_MAX_FLOWS 20000000U
#define DP_MEMPOOL_MAX_REASSEMBLY_BYTES (UINT64_C(16) * 1024U * 1024U * 1024U)
#define DP_MEMPOOL_MAX_DETECT_BYTES (UINT64_C(8) * 1024U * 1024U * 1024U)

struct dp_mempool_limits {
    uint32_t mbufs;
    uint32_t flows;
    uint32_t event_ring_size;
    uint32_t max_event_bytes;
    uint32_t max_flow_reassembly_bytes;
    uint64_t max_reassembly_bytes;
    uint64_t max_detect_bytes;
};

void dp_mempool_limits_default(struct dp_mempool_limits *limits);
bool dp_mempool_limits_valid(const struct dp_mempool_limits *limits);

#endif
